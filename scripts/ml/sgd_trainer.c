#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CV_ML_NUM_BUCKETS 65536u
#define CV_ML_BUCKET_MASK 0xFFFFu
#define CV_ML_MAX_URL_BYTES 512
#define CV_ML_MAX_TITLE_BYTES 300
#define CV_ML_MAX_TEXT_BYTES 1500
#define CV_ML_MAX_URL_TOKENS 20
#define CV_ML_MAX_TOKENS 160
#define CV_ML_MAX_TOKEN_LEN 32
#define CV_ML_MAX_CHAR_TOK_BYTES 20
#define CV_ML_MAX_URL_CHAR_NGRAMS 300
#define CV_ML_MAX_BODY_CHAR_NGRAMS 1200
#define CV_ML_MAX_FEATS 2400

typedef struct {
    uint32_t bucket;
    int8_t sign;
} cv_feat_t;

typedef struct {
    uint8_t data[CV_ML_MAX_TOKEN_LEN];
    uint8_t len;
    uint8_t is_title;
} cv_tok_t;

static inline uint32_t cv_ml_hash(const uint8_t *data, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint32_t)data[i];
        h *= 16777619u;
    }
    h ^= h >> 16;
    h *= 0x85ebca6bu;
    h ^= h >> 13;
    h *= 0xc2b2ae35u;
    h ^= h >> 16;
    return h;
}

static inline uint8_t cv_ascii_lower(uint8_t b) {
    return (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32) : b;
}

static inline int cv_is_url_tok_byte(uint8_t b) {
    return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b >= 0x80u;
}

static inline int cv_is_body_tok_byte(uint8_t b) {
    return cv_is_url_tok_byte(b) || b == '@' || b == '$';
}

static inline int cv_is_ascii_alpha(uint8_t b) {
    return b >= 'a' && b <= 'z';
}

static inline uint8_t cv_deobf_byte(uint8_t b, int *changed) {
    switch (b) {
        case '0': *changed = 1; return 'o';
        case '1': *changed = 1; return 'i';
        case '3': *changed = 1; return 'e';
        case '4': *changed = 1; return 'a';
        case '5': *changed = 1; return 's';
        case '7': *changed = 1; return 't';
        case '@': *changed = 1; return 'a';
        case '$': *changed = 1; return 's';
        default: return b;
    }
}

static inline void cv_push_feat(cv_feat_t *feats, int *count, const uint8_t *buf, size_t len) {
    if (*count >= CV_ML_MAX_FEATS) return;
    uint32_t h = cv_ml_hash(buf, len);
    feats[*count].bucket = h & CV_ML_BUCKET_MASK;
    feats[*count].sign = ((h >> 16) & 1u) == 0 ? 1 : -1;
    (*count)++;
}

static void cv_emit_char_ngrams(
    cv_feat_t *feats,
    int *feat_count,
    const char *prefix,
    size_t prefix_len,
    const uint8_t *tok,
    size_t tok_len,
    int *ngram_counter,
    int ngram_cap
) {
    if (tok_len < 3 || *ngram_counter >= ngram_cap) return;
    size_t capped = tok_len > CV_ML_MAX_CHAR_TOK_BYTES ? CV_ML_MAX_CHAR_TOK_BYTES : tok_len;
    uint8_t padded[CV_ML_MAX_CHAR_TOK_BYTES + 2];
    padded[0] = '<';
    memcpy(padded + 1, tok, capped);
    padded[capped + 1] = '>';
    size_t plen = capped + 2;

    uint8_t buf[64];
    memcpy(buf, prefix, prefix_len);
    for (int n = 3; n <= 5; n++) {
        if (plen < (size_t)n) continue;
        for (size_t i = 0; i + (size_t)n <= plen; i++) {
            if (*ngram_counter >= ngram_cap) return;
            memcpy(buf + prefix_len, padded + i, (size_t)n);
            cv_push_feat(feats, feat_count, buf, prefix_len + (size_t)n);
            (*ngram_counter)++;
        }
    }
}

static void cv_flush_spaced(cv_tok_t *tokens, int *tok_count, uint8_t *spaced, int *spaced_len, uint8_t is_title) {
    if (*spaced_len >= 3 && *spaced_len <= 10 && *tok_count < CV_ML_MAX_TOKENS) {
        cv_tok_t *t = &tokens[*tok_count];
        memcpy(t->data, spaced, (size_t)(*spaced_len));
        t->len = (uint8_t)(*spaced_len);
        t->is_title = is_title;
        (*tok_count)++;
    }
    *spaced_len = 0;
}

static void cv_extract_body_tokens(
    const uint8_t *src,
    size_t len,
    uint8_t is_title,
    cv_tok_t *tokens,
    int *tok_count
) {
    uint8_t spaced[16];
    int spaced_len = 0;
    size_t i = 0;
    while (i < len && *tok_count < CV_ML_MAX_TOKENS) {
        while (i < len && !cv_is_body_tok_byte(src[i])) i++;
        if (i >= len) break;
        size_t start = i;
        while (i < len && cv_is_body_tok_byte(src[i])) i++;
        size_t end = i;

        while (start < end && (src[start] == '@' || src[start] == '$')) start++;
        while (end > start && (src[end - 1] == '@' || src[end - 1] == '$')) end--;
        size_t tlen = end - start;
        if (tlen == 0) {
            cv_flush_spaced(tokens, tok_count, spaced, &spaced_len, is_title);
            continue;
        }
        if (tlen == 1 && cv_is_ascii_alpha(src[start])) {
            if (spaced_len < 10) {
                spaced[spaced_len++] = src[start];
            } else {
                spaced_len = 11; /* overflow marker: too long to collapse */
            }
            continue;
        }
        cv_flush_spaced(tokens, tok_count, spaced, &spaced_len, is_title);
        if (tlen >= 2 && tlen <= CV_ML_MAX_TOKEN_LEN && *tok_count < CV_ML_MAX_TOKENS) {
            cv_tok_t *t = &tokens[*tok_count];
            memcpy(t->data, src + start, tlen);
            t->len = (uint8_t)tlen;
            t->is_title = is_title;
            (*tok_count)++;
        }
    }
    cv_flush_spaced(tokens, tok_count, spaced, &spaced_len, is_title);
}

static int cv_extract_features(
    const char *url,
    const char *title,
    const char *text,
    cv_feat_t *feats
) {
    int feat_count = 0;
    uint8_t buf[128];

    /* 1. URL features */
    if (url && url[0]) {
        size_t ulen = strlen(url);
        if (ulen > CV_ML_MAX_URL_BYTES) ulen = CV_ML_MAX_URL_BYTES;
        uint8_t ulow[CV_ML_MAX_URL_BYTES];
        for (size_t i = 0; i < ulen; i++) ulow[i] = cv_ascii_lower((uint8_t)url[i]);
        size_t off = 0;
        if (ulen >= 8 && memcmp(ulow, "https://", 8) == 0) off = 8;
        else if (ulen >= 7 && memcmp(ulow, "http://", 7) == 0) off = 7;

        int url_toks = 0;
        int url_ngrams = 0;
        size_t i = off;
        while (i < ulen && url_toks < CV_ML_MAX_URL_TOKENS) {
            while (i < ulen && !cv_is_url_tok_byte(ulow[i])) i++;
            if (i >= ulen) break;
            size_t start = i;
            while (i < ulen && cv_is_url_tok_byte(ulow[i])) i++;
            size_t tlen = i - start;
            if (tlen >= 2 && tlen <= CV_ML_MAX_TOKEN_LEN) {
                buf[0] = 'u';
                buf[1] = ':';
                memcpy(buf + 2, ulow + start, tlen);
                cv_push_feat(feats, &feat_count, buf, 2 + tlen);
                cv_emit_char_ngrams(
                    feats, &feat_count, "uc:", 3,
                    ulow + start, tlen, &url_ngrams, CV_ML_MAX_URL_CHAR_NGRAMS
                );
                url_toks++;
            }
        }
    }

    /* 2. Title & Body tokens */
    cv_tok_t tokens[CV_ML_MAX_TOKENS];
    int tok_count = 0;

    if (title && title[0]) {
        size_t tlen = strlen(title);
        if (tlen > CV_ML_MAX_TITLE_BYTES) tlen = CV_ML_MAX_TITLE_BYTES;
        uint8_t tlow[CV_ML_MAX_TITLE_BYTES];
        for (size_t i = 0; i < tlen; i++) tlow[i] = cv_ascii_lower((uint8_t)title[i]);
        cv_extract_body_tokens(tlow, tlen, 1, tokens, &tok_count);
    }

    if (text && text[0]) {
        size_t blen = strlen(text);
        if (blen > CV_ML_MAX_TEXT_BYTES) blen = CV_ML_MAX_TEXT_BYTES;
        uint8_t blow[CV_ML_MAX_TEXT_BYTES];
        for (size_t i = 0; i < blen; i++) blow[i] = cv_ascii_lower((uint8_t)text[i]);
        cv_extract_body_tokens(blow, blen, 0, tokens, &tok_count);
    }

    int body_ngrams = 0;
    for (int i = 0; i < tok_count; i++) {
        const cv_tok_t *t = &tokens[i];
        if (t->is_title) {
            buf[0] = 't';
            buf[1] = ':';
            memcpy(buf + 2, t->data, t->len);
            cv_push_feat(feats, &feat_count, buf, 2 + t->len);
        }
        buf[0] = 'w';
        buf[1] = ':';
        memcpy(buf + 2, t->data, t->len);
        cv_push_feat(feats, &feat_count, buf, 2 + t->len);

        if (i > 0) {
            const cv_tok_t *p = &tokens[i - 1];
            buf[0] = 'b';
            buf[1] = ':';
            memcpy(buf + 2, p->data, p->len);
            buf[2 + p->len] = '_';
            memcpy(buf + 3 + p->len, t->data, t->len);
            cv_push_feat(feats, &feat_count, buf, 3 + p->len + t->len);
        }

        cv_emit_char_ngrams(
            feats, &feat_count, "c:", 2,
            t->data, t->len, &body_ngrams, CV_ML_MAX_BODY_CHAR_NGRAMS
        );

        int has_alpha = 0;
        int changed = 0;
        uint8_t deobf[CV_ML_MAX_TOKEN_LEN];
        for (size_t j = 0; j < t->len; j++) {
            uint8_t b = t->data[j];
            if (cv_is_ascii_alpha(b)) has_alpha = 1;
            deobf[j] = cv_deobf_byte(b, &changed);
        }
        if (has_alpha && changed) {
            buf[0] = 'w';
            buf[1] = ':';
            memcpy(buf + 2, deobf, t->len);
            cv_push_feat(feats, &feat_count, buf, 2 + t->len);
            cv_emit_char_ngrams(
                feats, &feat_count, "c:", 2,
                deobf, t->len, &body_ngrams, CV_ML_MAX_BODY_CHAR_NGRAMS
            );
        }
    }

    return feat_count;
}

typedef struct {
    int label;
    double weight;
    char *url;
    char *title;
    char *text;
} sample_t;

static void unescape_tsv(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '\\' && r[1]) {
            if (r[1] == 't') { *w++ = '\t'; r += 2; continue; }
            if (r[1] == 'n') { *w++ = '\n'; r += 2; continue; }
            if (r[1] == 'r') { *w++ = '\r'; r += 2; continue; }
            if (r[1] == '\\') { *w++ = '\\'; r += 2; continue; }
        }
        *w++ = *r++;
    }
    *w = '\0';
}

static sample_t *load_tsv(const char *path, size_t *out_n) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "Failed to open %s\n", path);
        exit(1);
    }
    size_t cap = 4096, n = 0;
    sample_t *arr = (sample_t *)malloc(cap * sizeof(sample_t));
    char *line = NULL;
    size_t lcap = 0;
    ssize_t llen;
    while ((llen = getline(&line, &lcap, fp)) > 0) {
        while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r')) {
            line[--llen] = '\0';
        }
        if (llen == 0) continue;
        char *p1 = strchr(line, '\t');
        if (!p1) continue;
        *p1++ = '\0';
        char *p2 = strchr(p1, '\t');
        if (!p2) continue;
        *p2++ = '\0';
        char *p3 = strchr(p2, '\t');
        if (!p3) continue;
        *p3++ = '\0';
        char *p4 = strchr(p3, '\t');
        if (!p4) continue;
        *p4++ = '\0';

        unescape_tsv(p2);
        unescape_tsv(p3);
        unescape_tsv(p4);

        if (n == cap) {
            cap *= 2;
            arr = (sample_t *)realloc(arr, cap * sizeof(sample_t));
        }
        arr[n].label = atoi(line) ? 1 : 0;
        arr[n].weight = atof(p1);
        arr[n].url = strdup(p2);
        arr[n].title = strdup(p3);
        arr[n].text = strdup(p4);
        n++;
    }
    free(line);
    fclose(fp);
    *out_n = n;
    return arr;
}

static void free_samples(sample_t *arr, size_t n) {
    for (size_t i = 0; i < n; i++) {
        free(arr[i].url);
        free(arr[i].title);
        free(arr[i].text);
    }
    free(arr);
}

static double sigmoid(double x) {
    if (x < -20.0) x = -20.0;
    if (x > 20.0) x = 20.0;
    return 1.0 / (1.0 + exp(-x));
}

static double score_quantized(
    const int8_t *qweights,
    double bias,
    double scale,
    const char *url,
    const char *title,
    const char *text,
    int *out_feat_count,
    double *out_logit
) {
    cv_feat_t feats[CV_ML_MAX_FEATS];
    int n = cv_extract_features(url, title, text, feats);
    if (out_feat_count) *out_feat_count = n;
    if (n == 0) {
        if (out_logit) *out_logit = -10.0;
        return 0.0;
    }
    int32_t acc = 0;
    for (int i = 0; i < n; i++) {
        acc += (int32_t)feats[i].sign * (int32_t)qweights[feats[i].bucket];
    }
    double logit = bias + ((double)acc * scale) / sqrt((double)n);
    if (out_logit) *out_logit = logit;
    return sigmoid(logit);
}

static void save_model(const char *path, const int8_t *qw, double bias, double scale) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        fprintf(stderr, "Failed to write %s\n", path);
        exit(1);
    }
    const char magic[8] = {'C','V','M','L','0','0','0','1'};
    fwrite(magic, 1, 8, fp);
    fwrite(&bias, sizeof(double), 1, fp);
    fwrite(&scale, sizeof(double), 1, fp);
    fwrite(qw, 1, CV_ML_NUM_BUCKETS, fp);
    fclose(fp);
}

static void load_model(const char *path, int8_t *qw, double *bias, double *scale) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "Failed to read %s\n", path);
        exit(1);
    }
    char magic[8];
    if (fread(magic, 1, 8, fp) != 8 || memcmp(magic, "CVML0001", 8) != 0) {
        fprintf(stderr, "Invalid model magic\n");
        exit(1);
    }
    if (fread(bias, sizeof(double), 1, fp) != 1 ||
        fread(scale, sizeof(double), 1, fp) != 1 ||
        fread(qw, 1, CV_ML_NUM_BUCKETS, fp) != CV_ML_NUM_BUCKETS) {
        fprintf(stderr, "Truncated model file\n");
        exit(1);
    }
    fclose(fp);
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

int main(int argc, char **argv) {
    if (argc >= 4 && strcmp(argv[1], "train") == 0) {
        const char *train_tsv = argv[2];
        const char *model_out = argv[3];
        int epochs = (argc >= 5) ? atoi(argv[4]) : 8;
        double lr = (argc >= 6) ? atof(argv[5]) : 0.45;
        double l2 = (argc >= 7) ? atof(argv[6]) : 1e-5;

        size_t n = 0;
        sample_t *samples = load_tsv(train_tsv, &n);
        fprintf(stderr, "Loaded %zu training samples (epochs=%d lr=%.3f l2=%.2e)\n", n, epochs, lr, l2);

        double *w = (double *)calloc(CV_ML_NUM_BUCKETS, sizeof(double));
        double *g2 = (double *)calloc(CV_ML_NUM_BUCKETS, sizeof(double));
        double bias = 0.0;
        double bias_g2 = 1e-6;
        for (size_t i = 0; i < CV_ML_NUM_BUCKETS; i++) g2[i] = 1e-6;

        size_t *order = (size_t *)malloc(n * sizeof(size_t));
        for (size_t i = 0; i < n; i++) order[i] = i;

        cv_feat_t feats[CV_ML_MAX_FEATS];
        for (int ep = 0; ep < epochs; ep++) {
            for (size_t i = n; i > 1; i--) {
                size_t j = (size_t)(xorshift64() % i);
                size_t tmp = order[i - 1];
                order[i - 1] = order[j];
                order[j] = tmp;
            }
            double loss_sum = 0.0;
            for (size_t k = 0; k < n; k++) {
                const sample_t *s = &samples[order[k]];
                int fn = cv_extract_features(s->url, s->title, s->text, feats);
                if (fn == 0) continue;
                double inv_sqrt = 1.0 / sqrt((double)fn);
                double dot = 0.0;
                for (int i = 0; i < fn; i++) {
                    dot += (double)feats[i].sign * w[feats[i].bucket];
                }
                double z = bias + dot * inv_sqrt;
                double p = sigmoid(z);
                double err = (p - (double)s->label) * s->weight;
                double eps = 1e-12;
                double lp = s->label ? log(p + eps) : log(1.0 - p + eps);
                loss_sum += -lp * s->weight;

                bias_g2 += err * err;
                bias -= (lr / sqrt(bias_g2)) * err;

                double scaled_err = err * inv_sqrt;
                for (int i = 0; i < fn; i++) {
                    uint32_t b = feats[i].bucket;
                    double grad = (double)feats[i].sign * scaled_err + l2 * w[b];
                    g2[b] += grad * grad;
                    w[b] -= (lr / sqrt(g2[b])) * grad;
                }
            }
            fprintf(stderr, "  epoch %d/%d  avg_loss=%.5f  bias=%.5f\n", ep + 1, epochs, loss_sum / (double)(n ? n : 1), bias);
        }

        double max_abs = 0.0;
        for (size_t i = 0; i < CV_ML_NUM_BUCKETS; i++) {
            double a = fabs(w[i]);
            if (a > max_abs) max_abs = a;
        }
        double scale = max_abs > 0.0 ? (max_abs / 127.0) : 1.0;
        int8_t *qw = (int8_t *)malloc(CV_ML_NUM_BUCKETS);
        int nz = 0;
        for (size_t i = 0; i < CV_ML_NUM_BUCKETS; i++) {
            long q = lrint(w[i] / scale);
            if (q > 127) q = 127;
            if (q < -127) q = -127;
            qw[i] = (int8_t)q;
            if (q != 0) nz++;
        }
        fprintf(stderr, "Quantized model: max_abs=%.5f scale=%.7f nonzero=%d/%u\n", max_abs, scale, nz, CV_ML_NUM_BUCKETS);
        save_model(model_out, qw, bias, scale);

        free(qw);
        free(order);
        free(g2);
        free(w);
        free_samples(samples, n);
        return 0;
    }

    if (argc == 4 && strcmp(argv[1], "eval") == 0) {
        const char *model_path = argv[2];
        const char *tsv_path = argv[3];
        int8_t *qw = (int8_t *)malloc(CV_ML_NUM_BUCKETS);
        double bias = 0.0, scale = 1.0;
        load_model(model_path, qw, &bias, &scale);
        size_t n = 0;
        sample_t *samples = load_tsv(tsv_path, &n);
        for (size_t i = 0; i < n; i++) {
            int fc = 0;
            double logit = 0.0;
            double p = score_quantized(qw, bias, scale, samples[i].url, samples[i].title, samples[i].text, &fc, &logit);
            printf("%.8f\t%.8f\t%d\n", p, logit, fc);
        }
        free(qw);
        free_samples(samples, n);
        return 0;
    }

    fprintf(stderr, "Usage:\n  %s train <train.tsv> <model.bin> [epochs] [lr] [l2]\n  %s eval <model.bin> <input.tsv>\n", argv[0], argv[0]);
    return 1;
}
