// SPDX-License-Identifier: Apache-2.0
// Unit tests for CoreVeto in-browser keyword & search-query matcher (`src/keyword-matcher.js`).

import {
  evaluateKeywordPolicy,
  extractDecodedSearchQueries,
  matchKeywordInText
} from "../src/keyword-matcher.js";

export function runKeywordMatcherTests({ test, assert, assertEqual, assertIncludes }) {
  test("keyword-matcher: extracts & 2x URL-decodes search query parameters", () => {
    const res = extractDecodedSearchQueries("https://www.google.com/search?q=bad+search%20term&hl=en");
    assertIncludes(res.queries, "bad search term");

    const yt = extractDecodedSearchQueries("https://www.youtube.com/results?search_query=blocked%2Btopic");
    assertIncludes(yt.queries, "blocked+topic");

    const dbl = extractDecodedSearchQueries("https://www.google.com/search?q=%2570orn");
    assertIncludes(dbl.queries, "porn");
  });

  test("keyword-matcher: enforces Unicode & hyphenated word boundaries so short keywords avoid false positives", () => {
    const safe1 = matchKeywordInText("My chemistry class assignment is due", ["ass"]);
    assertEqual(safe1.matched, false, '"ass" must not match "class" or "assignment"');

    const hit1 = matchKeywordInText("This has badword right here", ["badword"]);
    assertEqual(hit1.matched, true);
    assertEqual(hit1.keyword, "badword");

    const phrase = matchKeywordInText("Searching for explicit phrase today", ["explicit phrase"]);
    assertEqual(phrase.matched, true);

    const hyphSafe = matchKeywordInText("check out free-hentaiz docs", ["e-hentai"]);
    assertEqual(hyphSafe.matched, false, '"e-hentai" must not match substring "free-hentaiz"');

    const hyphHit = matchKeywordInText("visit e-hentai now", ["e-hentai"]);
    assertEqual(hyphHit.matched, true);
  });

  test("keyword-matcher: token-level ignoredKeywords redaction never bypasses the whole page", () => {
    // An unrelated ignored phrase must NOT disable blocking of a separate blocked keyword.
    const stillBlocked = evaluateKeywordPolicy({
      url: "https://example.com/article",
      title: "Medical study on badword",
      fleeKeywords: ["badword"],
      ignoredKeywords: ["medical study"]
    });
    assertEqual(stillBlocked.blocked, true, "ignored phrase elsewhere must not bypass badword");
    assertEqual(stillBlocked.keyword, "badword");

    // When the ignored phrase directly encompasses the match, it IS exempted.
    const exempted = evaluateKeywordPolicy({
      url: "https://example.com/article",
      title: "Reading medical badword guide",
      fleeKeywords: ["badword"],
      ignoredKeywords: ["medical badword"]
    });
    assertEqual(exempted.blocked, false);

    // Explicit allowedDomains exempts the host completely.
    const allowed = evaluateKeywordPolicy({
      url: "https://docs.example.org/search?q=badword",
      allowedDomains: ["example.org"],
      fleeKeywords: ["badword"]
    });
    assertEqual(allowed.blocked, false);
  });

  test("keyword-matcher: resists zero-width chars, diacritics, Cyrillic homoglyphs & conservative leetspeak", () => {
    assertEqual(matchKeywordInText("p\u200Born", ["porn"]).matched, true, "zero-width bypass must be caught");
    assertEqual(matchKeywordInText("pórn", ["porn"]).matched, true, "diacritic bypass must be caught");
    assertEqual(matchKeywordInText("\u0440orn", ["porn"]).matched, true, "Cyrillic homoglyph must be caught");
    assertEqual(matchKeywordInText("p0rn", ["porn"]).matched, true, "4-char leetspeak must be caught");
    assertEqual(matchKeywordInText("token a55 id", ["ass"]).matched, false, "3-char leetspeak must NOT match hex/IDs");
  });

  test("keyword-matcher: applies weighted body scoring and skips trusted work sites & non-HTTP(S) pages", () => {
    const s = evaluateKeywordPolicy({
      url: "https://duckduckgo.com/?q=blocked+query",
      fleeKeywords: ["blocked query"]
    });
    assertEqual(s.blocked, true);
    assertEqual(s.matchedIn, "search_query");

    const typed = evaluateKeywordPolicy({
      url: "https://duckduckgo.com/",
      typedInput: "blocked term",
      fleeKeywords: ["blocked term"]
    });
    assertEqual(typed.blocked, true);
    assertEqual(typed.matchedIn, "typed_input");

    // 1 stray mention in page_body is borderline, NOT an instant tab nuke
    const singleBody = evaluateKeywordPolicy({
      url: "https://news.example/post",
      title: "Normal Title",
      bodySample: "Paragraph mentioning forbiddenword once inside page content.",
      fleeKeywords: ["forbiddenword", "otherbad"]
    });
    assertEqual(singleBody.blocked, false);
    assertEqual(singleBody.borderline, true);

    // 2 distinct blocked keywords in page_body DO block
    const twoDistinct = evaluateKeywordPolicy({
      url: "https://news.example/post",
      title: "Normal Title",
      bodySample: "Contains forbiddenword and also otherbad in the text.",
      fleeKeywords: ["forbiddenword", "otherbad"]
    });
    assertEqual(twoDistinct.blocked, true);
    assertEqual(twoDistinct.matchedIn, "page_body");

    // 3 repeats of the same blocked keyword in page_body DO block
    const threeRepeats = evaluateKeywordPolicy({
      url: "https://news.example/post",
      title: "Normal Title",
      bodySample: "forbiddenword here, forbiddenword there, forbiddenword everywhere.",
      fleeKeywords: ["forbiddenword"]
    });
    assertEqual(threeRepeats.blocked, true);
    assertEqual(threeRepeats.matchedIn, "page_body");

    // Trusted work/docs domains skip incidental body-text nukes...
    const trustedBody = evaluateKeywordPolicy({
      url: "https://github.com/org/repo/issues/1",
      title: "Filter audit",
      bodySample: "forbiddenword forbiddenword forbiddenword otherbad",
      fleeKeywords: ["forbiddenword", "otherbad"]
    });
    assertEqual(trustedBody.blocked, false);

    // ...while still catching explicit search queries/URLs if configured
    const extUrl = evaluateKeywordPolicy({
      url: "chrome-extension://bcbficpjcjpfgfkmbbflkplkdnckimjb/blocked.html?reason=porn",
      fleeKeywords: ["porn"]
    });
    assertEqual(extUrl.blocked, false);

    const edgeUrl = evaluateKeywordPolicy({
      url: "edge://extensions",
      fleeKeywords: ["porn"]
    });
    assertEqual(edgeUrl.blocked, false);
  });
}
