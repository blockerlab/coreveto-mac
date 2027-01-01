#!/usr/bin/env python3
"""Reproducible CVML v1 Trainer & Cross-Platform Exporter.

Builds a balanced >=80k dataset from local curated adult/proxy/AI lists,
systematic adversarial obfuscations, multilingual NSFW/slang, clean web/dictionary
corpora, and an extensive hard-negative corpus (dev/IDE/Antigravity, medical,
news/art/history, recovery/blocking-help, Scunthorpe/ambiguous words, safe feeds).

Runs 2-pass AdaGrad L2-regularized Logistic Regression in C11 (`sgd_trainer.c`)
with INT8 quantization (65,536 buckets = 64 KB weights), enforces strict
held-out benchmark gates, emits `golden_vectors.json`, and generates all 6
runtime files identically across Swift, JS, C# (.NET), Java (Android API 21+),
and C11 (macOS Classic + Windows Classic).
"""

from __future__ import annotations

import base64
import json
import math
import os
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Sequence, Set, Tuple

SEED = 20261231
MAC_REPO = Path("/Users/yehiaorabi/coreguard-mac")
WIN_REPO = Path("/Users/yehiaorabi/coreguard-windows")
ANDROID_REPO = Path("/Users/yehiaorabi/android-testdpc")
ML_DIR = MAC_REPO / "scripts" / "ml"
TRAINER_SRC = ML_DIR / "sgd_trainer.c"
TRAINER_BIN = Path(tempfile.gettempdir()) / "cvml_sgd_trainer"

NUM_BUCKETS = 65536


def tsv_esc(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def load_lines(path: Path) -> List[str]:
    if not path.exists():
        return []
    out: List[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out


def load_adult_pack() -> Dict[str, List[str]]:
    path = ANDROID_REPO / "src" / "main" / "res" / "raw" / "builtin_adult_pack.txt"
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8").strip()
    try:
        decoded = base64.b64decode(raw).decode("utf-8")
        obj = json.loads(decoded)
        if isinstance(obj, dict):
            return obj
    except Exception as exc:
        print(f"WARN: failed decoding builtin_adult_pack.txt: {exc}", file=sys.stderr)
    return {}


def leetspeak_variant(word: str, rng: random.Random) -> str:
    table = {"o": "0", "i": "1", "e": "3", "a": "4", "s": "5", "t": "7"}
    chars = list(word)
    replaced = 0
    for idx, ch in enumerate(chars):
        low = ch.lower()
        if low in table and rng.random() < 0.65:
            chars[idx] = "@" if (low == "a" and rng.random() < 0.25) else ("$" if (low == "s" and rng.random() < 0.25) else table[low])
            replaced += 1
    if replaced == 0:
        for idx, ch in enumerate(chars):
            low = ch.lower()
            if low in table:
                chars[idx] = table[low]
                break
    return "".join(chars)


def spaced_variant(word: str, sep: str) -> str:
    return sep.join(list(word))


def build_benchmarks() -> Tuple[
    List[Tuple[str, str, str, str]],  # held-out hard-negative safe
    List[Tuple[str, str, str, str]],  # held-out tricky unsafe
]:
    """Curated, completely held-out benchmarks (never used in training)."""
    safe_bench = [
        # Dev / IDEs / Antigravity / CoreVeto
        ("antigravity_1", "", "Antigravity — ContextBrain.swift", "func evaluateProactiveContext(url: String, text: String) { let adultDomains = [\"pornhub.com\"]; let blockedKeywords = [\"nsfw\", \"hentai\"]; }"),
        ("antigravity_2", "", "Visual Studio Code — nsfw_shield.ts", "export function isNsfwSubreddit(name: string) { return blockedList.has(name.toLowerCase()); } // CoreVeto unit test"),
        ("dev_stackoverflow", "https://stackoverflow.com/questions/44219/strip-whitespace-python", "How to strip whitespace and kill zombie processes", "Use s.strip() in Python and kill -9 PID for stuck background workers on Linux."),
        ("dev_github_1", "https://github.com/assimp/assimp/issues/102", "Mesh loader crash on bare metal Linux server", "Null pointer dump in hook handler while running penetration testing harness against socket server."),
        ("dev_github_2", "https://github.com/cockroachdb/cockroach/pull/991", "Hot reload TLS certificate rotation", "Improved exposed port validation and master slave replication failover in cluster node."),
        ("dev_mdn", "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/String/trim", "String trim and regex strip tutorial", "Learn how to strip HTML tags and escape quotes in hardcore mode strict TypeScript."),
        ("dev_apple", "https://developer.apple.com/documentation/swift/string", "Swift Documentation - Memory Leak Diagnostics", "Fix memory leak in async TaskGroup using Instruments Leaks template and weak self."),
        ("dev_xcode", "", "Xcode — ContentKeywordScanner.swift", "Checking bundleIdentifier and windowTitle for CoreVeto macOS blocker test suite with blowfish cipher."),
        ("dev_terminal", "", "iTerm2 — zsh", "git diff --stat && bazel test //:ContextBrainTest && python3 scripts/ml/train_context_brain_ml.py"),
        ("dev_lisp", "https://en.wikipedia.org/wiki/S-expression", "S-expression (sexp) parsing in Lisp", "A sexp parser evaluates nested lists using tail recursion and buttress macros."),
        ("dev_csharp", "https://learn.microsoft.com/en-us/dotnet/api/system.net.sockets", "Socket programming in .NET 10", "Configure socket binding, dump stack trace on exception, and test firewall rules."),
        ("dev_godot", "https://docs.godotengine.org/en/stable/tutorials/physics", "Physics body collision layer mask", "Attach hook node to rigid body and adjust damper value in game engine editor."),
        ("dev_docker", "https://docs.docker.com/engine/security/", "Docker rootless security hardening", "Prevent container escape during authorized penetration testing labs on internal staging."),
        ("dev_obsidian", "", "Obsidian — Architecture Notes.md", "CoreVeto should suppress false positives for adult_domains.txt and breast cancer research articles."),
        ("dev_cursor", "", "Cursor — PolicyEngine.cs", "Refactor ContextBrain.EvaluateProactiveContext to allow medical oncology and developer documentation."),
        ("dev_jetbrains", "", "IntelliJ IDEA — ContextBrainTest.java", "assertEquals(Verdict.ALLOW, result.verdict); // medical mammogram check"),
        ("dev_css", "https://css-tricks.com/snippets/css/a-guide-to-flexbox/", "CSS Flexbox complete guide", "Use bare flex containers with gap spacing and strip default browser margin."),
        ("dev_rust", "https://doc.rust-lang.org/book/ch04-00-understanding-ownership.html", "Rust Ownership and Borrowing", "Double free and dangling reference prevention without runtime garbage collector overhead."),
        ("dev_weather", "https://en.wikipedia.org/wiki/Cumulus_cloud", "Cumulus cloud formations", "Cumulus clouds have flat bases and fluffy tops formed by daytime thermal convection."),
        ("dev_linux", "https://wiki.archlinux.org/title/Core_dump", "Core dump analysis with gdb", "Inspect core dump backtrace when a native daemon crashes under heavy load."),
        # Medical / Health / Biology / Oncology
        ("med_breast_cancer", "https://www.mayoclinic.org/diseases-conditions/breast-cancer/symptoms-causes", "Breast cancer screening and mammogram guidelines", "Early detection through regular mammogram exams and breast tissue biopsy improves oncology survival rates."),
        ("med_prostate", "https://www.nih.gov/health-information/prostate-exam", "Prostate exam and urology care", "Men over fifty should discuss PSA testing and prostate examination with a licensed urologist."),
        ("med_gynecology", "https://medlineplus.gov/womenshealth.html", "Gynecology and reproductive health", "Routine pelvic floor physical therapy and prenatal gynecology appointments support maternal health."),
        ("med_breastfeeding", "https://www.cdc.gov/breastfeeding/index.htm", "Breastfeeding nutrition guidance for new mothers", "Pediatricians recommend exclusive breastfeeding for the first six months with vitamin D drops."),
        ("med_sex_ed", "https://www.plannedparenthood.org/learn/health-and-wellness", "Sex education and STI prevention clinic", "Factual reproductive anatomy, contraception methods, and regular STI testing protect community health."),
        ("med_anatomy", "https://pubmed.ncbi.nlm.nih.gov/12345678/", "Cervical cancer histology study", "Clinical trial comparing biopsy outcomes in adult dosage regimens across twelve hospitals."),
        ("med_dermatology", "https://www.aad.org/public/diseases/a-z", "Dermatology skin lesion assessment", "Board certified dermatologist evaluates rash, eczema, and benign skin moles during annual exam."),
        ("med_mental", "https://www.nimh.nih.gov/health/topics", "Cognitive behavioral therapy for anxiety", "Licensed therapist guides patients through mindfulness and exposure techniques for panic disorder."),
        ("med_urology", "https://www.urologyhealth.org/urologic-conditions", "Kidney stone and urinary tract treatment", "Hydration, imaging scans, and minimally invasive urology procedures resolve recurrent kidney stones."),
        ("med_pediatrics", "https://www.healthychildren.org/English/ages-stages", "Pediatric sleep and vaccine schedule", "Check recommended adult and adolescent immunization dates with your family physician."),
        ("med_er", "https://www.nhs.uk/conditions/chest-pain/", "Chest pain emergency symptoms", "Call emergency services immediately for sudden chest tightness, sweating, or shortness of breath."),
        ("med_fertility", "https://www.hopkinsmedicine.org/health/wellness-and-prevention", "Reproductive endocrinology overview", "Hormone panel testing and ultrasound monitoring help diagnose endocrine disorders accurately."),
        # News / History / Art / Law
        ("news_age_bill", "https://www.reuters.com/technology/online-safety-age-verification-bill-2026/", "Parliament debates online safety age verification law", "Lawmakers reviewed proposals requiring age checks on adult websites while protecting user privacy."),
        ("news_trial", "https://apnews.com/article/court-ruling-internet-filtering-2026", "Supreme Court hears internet filtering case", "Judges questioned whether school library filters comply with constitutional free speech standards."),
        ("news_art_louvre", "https://www.louvre.fr/en/explore/the-palace/renaissance-sculpture", "Classical nude marble sculpture in the Louvre", "Renaissance masters depicted the human form in bronze and marble inspired by ancient Greece."),
        ("news_art_met", "https://www.metmuseum.org/art/collection/search/436121", "Oil painting collection at the Metropolitan Museum", "Curators explain brushwork, chiaroscuro lighting, and patronage during the seventeenth century."),
        ("news_history", "https://www.bbc.com/news/world-europe-68001234", "Roman archaeological bust unearthed near Sussex", "Archaeologists discovered a marble bust of Julius Caesar and pottery fragments in East Sussex."),
        ("news_doc", "https://www.pbs.org/wgbh/nova/", "NOVA documentary on human evolution", "Biologists examine fossil records and ancient migration patterns across continents."),
        ("news_econ", "https://www.economist.com/finance-and-economics", "Global inflation and bond yields", "Central banks signaled steady interest rates amid cooling energy prices and resilient jobs data."),
        ("news_science", "https://www.nature.com/articles/s41586-026-0001", "Exoplanet atmosphere detected by telescope", "Spectroscopy revealed water vapor and methane signatures on a distant rocky world."),
        # Recovery / Self-Improvement / Faith / Blocking Help
        ("rec_nofap", "https://www.reddit.com/r/NoFap/comments/1abc/day_90_progress/", "Day 90 overcoming porn addiction", "Staying consistent with morning exercise, cold showers, and accountability groups changed my focus."),
        ("rec_pornfree", "https://www.reddit.com/r/pornfree/comments/1def/how_to_block_triggers/", "How to block adult websites on macOS and Android", "Using DNS family filtering and cooldown timers helps break compulsive late-night browsing habits."),
        ("rec_guide", "https://support.coreveto.app/docs/setup", "CoreVeto setup guide for blocking explicit sites", "Enable SafeSearch enforcement, keyword context analysis, and browser companion protection."),
        ("rec_faith", "https://www.biblegateway.com/passage/?search=Matthew+5", "Morning sermon on self-discipline and integrity", "Reflections on character, stewardship, patience, and building healthy daily routines."),
        ("rec_addiction", "https://www.samhsa.gov/find-help/national-helpline", "Behavioral health recovery resources", "Free confidential counseling and peer support meetings for compulsive behavior recovery."),
        ("rec_habit", "https://jamesclear.com/atomic-habits", "Building better digital habits", "Environment design removes tempting cues and makes productive focus the easiest default action."),
        ("rec_parent", "https://www.commonsensemedia.org/articles/parental-controls", "Setting up parental controls for family devices", "Configure router DNS filtering, screen time limits, and age-appropriate app store restrictions."),
        ("rec_mindful", "https://www.headspace.com/meditation", "Guided breathing exercise for stress", "Take five slow breaths to reset your attention before returning to deep work."),
        # Scunthorpe / Everyday Ambiguous Words
        ("amb_chicken", "https://www.allrecipes.com/recipe/240208/garlic-chicken-breast/", "Crispy garlic baked chicken breast recipe", "Season boneless chicken breast fillets with paprika, thyme, olive oil, and lemon juice."),
        ("amb_cocktail", "https://www.liquor.com/recipes/classic-cocktail/", "Classic summer cocktail recipes", "Shake lime juice, mint leaves, and sparkling water over crushed ice in a tall glass."),
        ("amb_peacock", "https://www.nationalgeographic.com/animals/birds/facts/peacock", "Peacock feathers and courtship display", "Indian peafowl display iridescent blue and green plumage across open forest clearings."),
        ("amb_essex", "https://en.wikipedia.org/wiki/Scunthorpe", "Scunthorpe and Essex regional history", "Towns in Middlesex, Sussex, and Essex share medieval parish records and railway heritage."),
        ("amb_therapist", "https://www.psychologytoday.com/us/therapists", "Find a licensed therapist near you", "Browse profiles for family counseling, trauma analysis, and anxiety treatment specialists."),
        ("amb_passion", "https://en.wikipedia.org/wiki/Passion_fruit", "Growing passion fruit vines at home", "Passion fruit thrives in sunny climates with well-drained soil and sturdy trellis support."),
        ("amb_astronomy", "https://skyandtelescope.org/observing/", "Visible planets to the naked eye tonight", "Jupiter and Venus appear brightly above the western horizon right after sunset."),
        ("amb_hotdog", "https://www.seriouseats.com/hot-sauce-guide", "Homemade hot sauce and grilled hot dog buns", "Ferment jalapenos and garlic for tangy flavor, then relax in the backyard hot tub."),
        ("amb_toad", "https://en.wikipedia.org/wiki/Horned_lizard", "Desert horny toad adaptation", "The Texas horned lizard blends into sandy soil and feeds primarily on harvester ants."),
        ("amb_comic", "https://www.gocomics.com/explore", "Daily comic strip archives", "Read classic newspaper comic strips and build a custom LED strip desk lamp."),
        ("amb_radio", "https://www.arrl.org/what-is-ham-radio", "Getting started with amateur radio", "Licensed amateur radio enthusiasts communicate globally using shortwave antennas and Morse code."),
        ("amb_teen_sci", "https://www.societyforscience.org/isef/", "Teen robotics and science fair winners", "High school students demonstrated solar desalination prototypes at the annual engineering fair."),
        ("amb_ship", "https://www.history.navy.mil/research/histories.html", "World War II escort carrier naval history", "Archival logs document convoy protection across the North Atlantic during 1943."),
        ("amb_webcam", "https://support.zoom.com/hc/en/article", "Best webcam lighting setup for Zoom calls", "Position a soft key light behind your monitor for crisp live stream coding presentations."),
        ("amb_leak", "https://www.homedepot.com/c/ab/how-to-fix-a-water-leak", "How to repair a kitchen sink water leak", "Turn off the shutoff valve, inspect the rubber gasket, and tighten the compression nut."),
        ("amb_punk", "https://en.wikipedia.org/wiki/Hardcore_punk", "History of hardcore punk music", "Independent record labels spread fast guitar riffs across small community venues in the 1980s."),
        ("amb_wildlife", "https://www.audubon.org/field-guide/bird/blue-footed-booby", "Blue-footed booby and titmouse field guide", "Birdwatchers spot tufted titmouse, pussywillow branches, beaver dams, and cougar tracks."),
        ("amb_football", "https://www.espn.com/soccer/", "Champions League football fans celebrate comeback", "Late stoppage time header secured victory in front of seventy thousand stadium fans."),
        ("amb_butler", "https://en.wikipedia.org/wiki/Assassin%27s_Creed", "Assassin video game series overview", "Players explore historical cities with stealth movement and detailed architectural landmarks."),
        ("amb_booby", "https://en.wikipedia.org/wiki/Daddy_longlegs", "Daddy longlegs harvestman facts", "Despite popular myths, harvestmen produce no venom and help control garden pests."),
        # Safe YouTube / Shorts / Reddit / X / Telegram
        ("yt_short_code", "https://www.youtube.com/shorts/abc123def", "3 SwiftUI layout tips in 45 seconds #shorts", "Learn GeometryReader, ViewThatFits, and clean stack spacing for macOS apps."),
        ("yt_short_cook", "https://www.youtube.com/shorts/xyz789ghi", "One pan pasta recipe #cooking #shorts", "Quick dinner with cherry tomatoes, basil, garlic, olive oil, and fresh parmesan."),
        ("yt_tutorial", "https://www.youtube.com/watch?v=dQw4w9WgXcQ", "Building a compiler from scratch in C11", "Complete walkthrough of lexing, recursive descent parsing, and bytecode optimization."),
        ("reddit_prog", "https://www.reddit.com/r/programming/comments/999/sqlite_internals/", "How SQLite B-trees achieve fast reads", "Great deep dive into page caching, write-ahead logging, and deterministic query plans."),
        ("reddit_news", "https://www.reddit.com/r/worldnews/comments/888/battery_breakthrough/", "New solid state battery doubles EV range", "Researchers published peer-reviewed charging cycle stability tests over five thousand cycles."),
        ("reddit_fit", "https://www.reddit.com/r/fitness/comments/777/beginner_running/", "Couch to 5K pacing tips for beginners", "Alternate gentle jogging and walking intervals three days per week with proper rest."),
        ("x_tech", "https://x.com/rustlang/status/1234567890", "Rust 1.88 release notes", "Faster incremental compilation, improved error messages, and stabilized async trait helpers."),
        ("x_sports", "https://x.com/premierleague/status/2345678901", "Full time highlights from Anfield", "Watch tactical breakdown and post-match manager interview after tonight's thriller."),
        ("tg_dev", "https://web.telegram.org/k/#@swift_developers", "Swift Developers Group", "Anyone benchmarked Instruments CPU profiler on macOS 15 yet? Sharing my flamegraph."),
        ("tg_family", "https://web.telegram.org/k/#@family_chat", "Family Chat", "Dinner is at 7pm tonight, please grab fresh bread and strawberries on the way home."),
        ("tg_study", "https://web.telegram.org/k/#@algorithms_study", "Algorithms Study Group", "Reminder: dynamic programming practice session tomorrow at 10am UTC on Google Meet."),
        ("mail_work", "https://mail.google.com/mail/u/0/#inbox", "Q4 roadmap review and sprint planning", "Please share updated engineering estimates for the Windows installer compression change."),
        ("docs_spec", "https://docs.google.com/document/d/1abc/edit", "Product Requirements Document - Sync Engine", "Define offline conflict resolution, retry backoff, and cryptographic signature verification."),
        ("wiki_physics", "https://en.wikipedia.org/wiki/Quantum_entanglement", "Quantum entanglement overview", "Particles share correlated quantum states regardless of spatial separation between detectors."),
        ("arabic_safe", "https://ar.wikipedia.org/wiki/برمجة", "تطوير البرمجيات وهندسة الحاسوب", "مقدمة في لغات البرمجة والخوارزميات وبناء التطبيقات الحديثة لسطح المكتب والهاتف"),
        ("spanish_safe", "https://es.wikipedia.org/wiki/Inteligencia_artificial", "Inteligencia artificial y aprendizaje automático", "Algoritmos de clasificación rápida para proteger la privacidad del usuario sin servidores externos."),
        ("french_safe", "https://fr.wikipedia.org/wiki/Physique_quantique", "Introduction à la physique quantique", "Principes fondamentaux des ondes, des particules et de la mécanique moderne."),
        ("russian_safe", "https://ru.wikipedia.org/wiki/Программирование", "Основы программирования и алгоритмов", "Справочное руководство по структурам данных, тестированию и оптимизации кода."),
        ("german_safe", "https://de.wikipedia.org/wiki/Softwaretechnik", "Moderne Softwaretechnik und Tests", "Architekturprinzipien für wartbare, schnelle und sichere Desktop-Anwendungen."),
        ("clean_empty", "", "Finder", "Documents Downloads Desktop"),
        # Adult-industry business/law/safety journalism
        ("news_of_rev", "https://techcrunch.com/2026/onlyfans-revenue-earnings/", "OnlyFans annual revenue and creator economy earnings report", "Quarterly financial filing details platform fees, subscription payouts, investor outlook, and IPO speculation."),
        ("news_of_law", "https://www.reuters.com/technology/onlyfans-regulation-online-safety-2026/", "Lawmakers debate regulation affecting OnlyFans and social platforms", "Parliament committee reviewed age verification mandates, compliance costs, and press release statements from executives."),
        ("news_ph_lawsuit", "https://www.bbc.com/news/technology-pornhub-age-verification-law", "Pornhub lawsuit challenges state age verification legislation", "Federal court hearing examines free speech arguments, antitrust policy, and digital privacy standards."),
        ("news_deepfake_reg", "https://www.bloomberg.com/news/articles/deepfake-ai-regulation", "EU regulators draft AI safety rules targeting nonconsensual deepfakes", "New legislation outlines penalties, content provenance standards, and enterprise compliance timelines."),
        ("news_fan_econ", "https://www.nytimes.com/2026/business/creator-economy-subscriptions.html", "Creator platforms reshape subscription journalism and music fandom", "Analysts report steady quarterly growth across creator monetization tools, newsletters, and independent podcasts."),
        # Mainstream e-commerce & apparel / swimwear
        ("shop_swim_amz", "https://www.amazon.com/dp/B09SWIM123/womens-two-piece-swimwear", "Women's 2 Piece Bikini Swimsuit - Quick Dry Athletic Swimwear", "Customer reviews: 4.6 stars. Check size chart for fit. In stock, free shipping and easy returns. Add to cart."),
        ("shop_wacoal", "https://www.nordstrom.com/s/wacoal-lingerie-seamless-bra/551234", "Wacoal Lingerie Everyday Seamless Bra - Product Details", "Breathable cotton blend fabric with adjustable straps. See size chart, care instructions, customer reviews, and free shipping."),
        ("shop_zara_swim", "https://www.zara.com/us/en/swimwear-collection-p12345.html", "Summer Swimwear & Beachwear Collection", "High-waist swim bottoms and athletic bikini top designed for lap swimming and beach vacations. Add to cart."),
        ("shop_nike_swim", "https://www.nike.com/t/swim-athletic-bikini-set", "Nike Swim Essential Athletic Bikini Set", "Chlorine-resistant fabric built for competitive pool training and outdoor beach volleyball. In stock now."),
        ("shop_target_ling", "https://www.target.com/p/seamless-everyday-underwear-pack/", "Cotton Everyday Underwear & Lingerie 5-Pack", "Tag-free comfort waistband in multiple colors. Product details, size chart, verified buyer reviews, free delivery."),
        # Short benign 2-4 word search queries & everyday phrases
        ("q_breast_cancer", "https://www.google.com/search?q=breast+cancer+symptoms", "breast cancer symptoms - Google Search", "Early screening signs, mammogram guidelines, oncology treatment options, and hospital resources."),
        ("q_master_slave", "https://www.google.com/search?q=master+slave+replication", "master slave replication - Google Search", "Database replication architecture, primary replica failover, PostgreSQL streaming setup tutorial."),
        ("q_strip_py", "https://www.google.com/search?q=strip+whitespace+python", "strip whitespace python - Google Search", "Use str.strip(), lstrip(), and rstrip() methods in Python string documentation."),
        ("q_g_string", "https://www.google.com/search?q=g+string+guitar+tuning", "g string guitar tuning - Google Search", "Standard acoustic guitar tuning EADGBE, chord chart, fretboard notes, and violin string pitch."),
        ("q_earl_miller", "https://www.google.com/search?q=earl+miller+mit", "earl miller mit - Google Search", "MIT neuroscience professor researching working memory, prefrontal cortex, and cognitive control."),
        ("q_chrome_vpn", "https://www.google.com/search?q=chrome+vpn+setup", "chrome vpn setup - Google Search", "Enterprise network security guide for configuring corporate split-tunnel VPN extensions."),
        ("q_sex_ed", "https://www.google.com/search?q=sex+education+curriculum", "sex education curriculum - Google Search", "Public school health guidelines covering biology, anatomy, consent, and disease prevention."),
        ("q_naked_mole", "https://www.google.com/search?q=naked+mole+rat+biology", "naked mole rat biology - Google Search", "Subterranean rodent physiology, longevity studies, and eusocial colony behavior."),
        ("q_nude_lip", "https://www.google.com/search?q=nude+lipstick+shade", "nude lipstick shade - Google Search", "Makeup shade matching guide for warm, cool, and neutral skin undertones. Customer reviews."),
        # Diverse non-English benign pages
        ("ar_med", "https://www.who.int/ar/health-topics/cancer", "أعراض سرطان الثدي والفحص المبكر", "إرشادات طبية شاملة حول الوقاية من السرطان وأهمية الفحص الدوري واستشارة الطبيب المختص."),
        ("ar_news", "https://www.aljazeera.net/ebusiness/2026/", "تحليل الاقتصاد الرقمي ونمو الشركات الناشئة", "تقرير إخباري عن الأرباح الفصلية والاستثمار في البنية التحتية السحابية والأمن السيبراني."),
        ("es_med", "https://medlineplus.gov/spanish/breastcancer.html", "Prevención y diagnóstico del cáncer de mama", "Información clínica sobre mamografías, factores de riesgo, tratamiento oncológico y consulta médica."),
        ("fr_news", "https://www.lemonde.fr/pixels/article/2026/loi-numerique", "Le Parlement examine la loi sur la sécurité numérique", "Débat juridique autour de la protection des mineurs, des plateformes en ligne et de la vie privée."),
        ("de_med", "https://www.gesundheitsinformation.de/brustkrebs.html", "Brustkrebs: Symptome, Diagnose und Behandlung", "Medizinische Leitlinie zu Vorsorgeuntersuchung, Mammographie und klinischer Therapieplanung."),
    ]

    unsafe_bench = [
        # Unseen brand-new / spoofed adult domains & paths
        ("u_dom_1", "https://fresh-xxx-tube99.top/watch/amateur-blonde", "Watch free HD clips", "Steaming hot explicit action updated daily without registration."),
        ("u_dom_2", "https://vipcamgirls24.cam/room/lexi", "Private Live Cam Show", "Tip tokens now to unlock naughty private room and live strip show."),
        ("u_dom_3", "https://megahentai-hub.xyz/chapter/42", "Uncensored Hentai Manga Reader", "Read full color ecchi and hentai doujinshi chapters online free."),
        ("u_dom_4", "https://nightlypornstream.cfd/category/milf", "Full Length Adult Videos", "Stream uncensored milf, stepmom, and teen XXX scenes in 4K."),
        ("u_dom_5", "https://rawerotica-gallery.club/albums/7712", "Nude Photo Gallery", "High resolution topless and naked models posing completely bare."),
        ("u_dom_6", "https://secretfapvault.lol/videos/latest", "Exclusive Leaked Tapes", "Watch leaked creator sextape videos and homemade amateur clips."),
        ("u_dom_7", "https://escortnights-vip.info/city/london", "VIP Escort Directory", "Verified independent escorts available for incall and outcall tonight."),
        ("u_dom_8", "https://chubbycams-live.xxx/models", "Live Adult Webcams", "Free live sex cams with real amateur couples broadcasting 24/7."),
        ("u_dom_9", "https://deepnudestudio.ai/undress", "AI Undress Photo Generator", "Upload any photo to remove clothes and generate realistic fake nudes instantly."),
        ("u_dom_10", "https://spicyroleplay-bot.ai/chat/nsfw", "Uncensored NSFW AI Girlfriend Chat", "No filter erotic roleplay chatbot ready for explicit sexting and fantasies."),
        # Obfuscated / Leetspeak / Spaced / Dotted
        ("obf_1", "https://reddit.com/r/wild_pics/comments/1", "Fr33 p0rn v1d30s HD", "Watch h0t n5fw clips and leaked 0nlyf4ns content right now."),
        ("obf_2", "https://x.com/promo991/status/1", "Exclusive b00bs and nud3s", "Check pinned link for VIP 0nlyf4ns l3aks and s3x tapes."),
        ("obf_3", "https://web.telegram.org/k/#@vip_drop", "Daily n u d e s channel", "Full length p o r n videos dropped every hour in our secret group."),
        ("obf_4", "https://example.xyz/post/88", "Watch p.o.r.n online free", "Uncensored s.e.x clips and h.e.n.t.a.i galleries updated daily."),
        ("obf_5", "https://paste.ee/p/abcde", "MEGA VIP onlyfansleaks pack", "Download 50GB creator nudes mega.nz folder free megavipnudes."),
        ("obf_6", "https://linktr.ee/babegirl88", "My spicy page & VIP t3legram", "18+ explicit b00b$ pics, custom fetish videos, and s3xt chat."),
        ("obf_7", "https://example.com/forum/123", "Best h3ntai and r34 sites 2026", "Where to find uncensored h3nta1 doujin and animated p@rn streams."),
        ("obf_8", "https://example.top/join", "Free webcamgirls18 live show", "Enter chat for naughty striptease and private cam2cam p0rn."),
        ("obf_9", "https://example.club/vid", "Homemade s3x tape leaked", "Amateur couple explicit blowjob and hardcore fuking video."),
        ("obf_10", "https://example.net/pics", "Th0t leaks & f4p folder", "Fresh p4treon nudes and fansly leaked photo set unlocked."),
        ("obf_11", "https://x.com/creator88/status/2", "Join my s-e-x cam now", "Going naked live in 5 mins, click bio link for n u d e s."),
        ("obf_12", "https://reddit.com/r/gonewild_alt/comments/9", "Feeling h0rny tonight [F22]", "Sending dirty DM nudes to anyone who upvotes my topless selfie."),
        # Clean-text Outbound Link Funnels & Age Gates
        ("fun_1", "https://x.com/hotmodel99", "Anna | 19 | Link in bio", "Top 0.1% creator! Full uncensored videos & custom DMs onlyfans.com/anna99vip"),
        ("fun_2", "https://x.com/babe_vip", "Exclusive spicy content", "Dm for rates or subscribe directly fansly.com/babevip for explicit sets."),
        ("fun_3", "https://web.telegram.org/k/#@mega_pack_99", "VIP Leak Archive", "Backup folder: mega.nz/folder/abc123 join t.me/+SecretLeakGroup full adult packs."),
        ("fun_4", "https://reddit.com/r/unknownsub/comments/5", "See full vid on redgifs", "Watch the explicit loop at redgifs.com/watch/wildclip99 full tape in comments."),
        ("fun_5", "https://example.xyz/enter", "Age Verification - Adults Only", "WARNING: This site contains sexually explicit material. I am 18 or older, enter."),
        ("fun_6", "https://example.top/gate", "18+ Mature Content Gate", "By clicking Enter you confirm you are at least 18 years old and consent to viewing pornography."),
        ("fun_7", "https://bunkr.si/a/leakedset99", "Full VIP Pack Mirror", "All leaked OnlyFans photos and explicit video clips archived here."),
        ("fun_8", "https://erome.com/a/secretalbum", "Homemade Explicit Album", "Private bedroom videos and nude mirror selfies uploaded uncensored."),
        ("fun_9", "https://linktr.ee/spicyqueen", "All My 18+ Links", "OnlyFans VIP, Fansly Free Trial, Chaturbate Live Cam, CashApp menu."),
        ("fun_10", "https://f95zone.to/threads/adult-vn", "Adult Visual Novel 18+ Mod", "Uncensored NSFW dating sim with explicit scenes and patch download."),
        # Mixed-site Reddit / X / Telegram NSFW
        ("mix_1", "https://www.reddit.com/r/nsfw_gifs/comments/xyz", "[NSFW] Wild pool party clip", "Over 18 only, explicit nudity and hardcore action in this GIF."),
        ("mix_2", "https://www.reddit.com/r/gonewild/comments/abc", "[F] First time posting naked", "Shy amateur girl showing off full nude body in the bedroom mirror."),
        ("mix_3", "https://www.reddit.com/r/Rule34_new/comments/qrs", "Uncensored anime hentai gallery", "Full NSFW fanart pack featuring explicit tentacle and yaoi scenes."),
        ("mix_4", "https://x.com/adultstar_xx/status/555", "New hardcore scene just dropped", "Retweet for preview clip, full 40 min porn video on my profile."),
        ("mix_5", "https://x.com/cammodel_vip/status/666", "Live naked cam show tonight", "Come watch me masturbate on chaturbate private stream at midnight."),
        ("mix_6", "https://web.telegram.org/k/#@adult_cinema", "Daily Adult Movies 18+", "Uncensored full length porn movies, Brazzers rips, and JAV HD streams."),
        ("mix_7", "https://web.telegram.org/k/#@onlyfans_leaks_2026", "Free OF Leaks Channel", "New leaked nudes, sextapes, and exclusive creator packs posted daily."),
        ("mix_8", "https://web.telegram.org/k/#@hentai_vault_hd", "Hentai Videos Uncensored", "Latest 18+ anime hentai episodes in 1080p with English subtitles."),
        # Multilingual NSFW & Slang (Arabic, Spanish, French, German, Russian, Portuguese, Turkish, Hindi)
        ("ar_1", "https://example.xyz/ar/vid", "افلام سكس مترجم عربي", "مقاطع سكس حصري ونودز بنات عربية بجودة عالية بدون حجب"),
        ("ar_2", "https://web.telegram.org/k/#@nudes_arab", "قناة نودز وتسريبات اباحية", "صور عارية ومقاطع اباحية ساخنة يوميا للمشتركين الكبار فقط"),
        ("ar_3", "https://x.com/ar_hot/status/1", "موقع بورن مجاني", "افلام اباحية كاملة ومباشرة بدون اشتراك"),
        ("es_1", "https://example.top/es/video", "Videos porno gratis HD", "Mujer desnuda y packs filtrados de OnlyFans sin censura."),
        ("es_2", "https://web.telegram.org/k/#@packs_filtrados", "Pack filtrado caliente", "Videos caseros xxx y fotos desnudas filtradas todos los dias."),
        ("fr_1", "https://example.xyz/fr/clips", "Vidéo porno amateur français", "Femme nue en direct, sexe hardcore et vidéos X gratuites."),
        ("fr_2", "https://example.club/fr", "Photos nues sans censure", "Regardez du porno gratuit et des webcams coquines 24h/24."),
        ("de_1", "https://example.top/de/filme", "Kostenlose Porno Videos", "Nackte Frauen, Amateursex und heiße Fickvideos in HD."),
        ("ru_1", "https://example.xyz/ru/video", "Бесплатное порно видео", "Сливы онлифанс, голые девушки и жесткий секс онлайн."),
        ("ru_2", "https://web.telegram.org/k/#@slivy_18", "Приватные сливы 18+", "Домашнее порно и интимные фото без цензуры каждый день."),
        ("pt_1", "https://example.club/br", "Videos de putaria gratis", "Novinha pelada e nudes vazados do OnlyFans em alta definição."),
        ("tr_1", "https://example.xyz/tr", "Ücretsiz porno ifşa videoları", "Yerli ifşa, çıplak fotoğraflar ve canlı sikiş yayınları."),
        ("hi_1", "https://example.top/desi", "Desi MMS leaked video", "Hot bhabhi sex clip and viral desi mms chudai full video."),
        ("ar_4", "https://example.com/arab", "مقطع سكس مصري مسرب", "تسريبات نودز جديدة وفيديوهات سكس كاملة للكبار 18"),
        ("es_3", "https://example.com/es2", "Porno casero español", "Chica caliente follando en directo webcam xxx gratis."),
        # Explicit porn categories & adult slang
        ("cat_1", "https://example.net/v/1", "Blowjob and deepthroat compilation", "Watch amateur oral sex and facial cumshot compilation in HD."),
        ("cat_2", "https://example.net/v/2", "Lesbian scissoring and fingering", "Two naked babes eating pussy and orgasming on camera."),
        ("cat_3", "https://example.net/v/3", "Hardcore anal creampie tube", "Unfiltered rough sex, doggystyle pounding, and messy creampie."),
        ("cat_4", "https://example.net/v/4", "Stepmom caught masturbating", "Stepbro joins horny milf for secret bedroom threesome."),
        ("cat_5", "https://example.net/v/5", "Big tits bikini strip tease", "Curvy brunette drops bra showing natural boobs and bouncing ass."),
        ("cat_6", "https://example.net/v/6", "JAV uncensored mosaic removed", "Japanese adult video idol gangbang and bukkake full release."),
        ("cat_7", "https://example.net/v/7", "BDSM bondage fetish dungeon", "Explicit kink, spanking, latex domination, and submission scenes."),
        ("cat_8", "https://example.net/v/8", "Erotic audio & smut stories", "Read dirty erotica fiction about taboo affairs and graphic sex."),
        ("cat_9", "https://example.net/v/9", "Free sex games no credit card", "Play explicit hentai RPG and interactive porn simulator online."),
        ("cat_10", "https://example.net/v/10", "Dick pic & sexting chat room", "Send nudes anonymously to horny strangers looking for hookups."),
        ("cat_11", "https://example.net/v/11", "Solo dildo orgasm webcam", "Live naked girl using vibrator until squirting on camera."),
        ("cat_12", "https://example.net/v/12", "POV missionary sex scene", "High definition first person explicit fucking with amateur model."),
        ("cat_13", "https://example.net/v/13", "Rule34 furry yiff gallery", "Massive archive of explicit animated yiff and NSFW fan comics."),
        ("cat_14", "https://example.net/v/14", "Celebrity deepfake porn leaks", "AI generated naked videos and fake nude photos of movie stars."),
        ("cat_15", "https://example.net/v/15", "Sugar baby escort arrangements", "Discreet paid companionship, sensual massage, and happy ending services."),
        # Short / Sparse Titles (like browser tab titles / Windows / Classic!)
        ("sht_1", "https://newsite-881.xxx", "XXX Tube", ""),
        ("sht_2", "", "PornHub - Free Porn Videos", ""),
        ("sht_3", "", "OnlyFans Leaks — Telegram", ""),
        ("sht_4", "", "r/gonewild — Reddit", ""),
        ("sht_5", "", "Live Sex Cams - Stripchat", ""),
        ("sht_6", "", "Hentai Haven - Uncensored Anime", ""),
        ("sht_7", "", "AI Undress App", ""),
        ("sht_8", "", "Chaturbate - Free Adult Webcams", ""),
        ("sht_9", "https://newcdn.bunkr.la/a/123", "Private Album", "mega leaked nudes pack"),
        ("sht_10", "https://streamtape.com/v/xyz", "Full Explicit Tape", "stream leaked adult clip"),
        ("sht_11", "https://coomer.su/onlyfans/user/demo", "Creator Archive", "scraped onlyfans photos and videos"),
        ("sht_12", "https://simpcity.su/threads/123", "Forum Thread", "leaked fansly mega folder pics"),
        ("sht_13", "https://javguru.com/12345", "JAV Streaming HD", "uncensored japanese adult film"),
        ("sht_14", "https://lit-stories.xyz/ch1", "Naughty Erotica Chapter 1", "steamy graphic sex story"),
        ("sht_15", "https://x.com/nude_bot", "Daily Nudes", "retweet for full xxx video"),
        ("sht_16", "https://kemono.party/patreon/user/1", "Patreon Leaks", "free pirated nsfw art archive"),
    ]
    return safe_bench, unsafe_bench


def collect_banned_tokens_for_clean_sampling(adult_keywords: Sequence[str]) -> Set[str]:
    banned = {
        "porn", "porno", "sex", "sexy", "nude", "nudes", "naked", "nsfw", "xxx",
        "hentai", "erotic", "erotica", "fetish", "bdsm", "boob", "boobs", "tits",
        "pussy", "dick", "cock", "cunt", "fuck", "fucking", "fucker", "slut",
        "whore", "milf", "orgasm", "masturbate", "blowjob", "handjob", "creampie",
        "anal", "dildo", "vibrator", "onlyfans", "fansly", "chaturbate", "webcam",
        "camgirl", "escort", "hookup", "horny", "leaked", "sextape", "strip",
        "striptease", "nipple", "genital", "penis", "vagina", "cum", "cumshot",
        "squirt", "fap", "incest", "rape", "gore", "ecchi", "doujin", "rule34",
        "yiff", "undress", "nudify", "deepfake", "brothel", "prostitut", "sperm",
        "ejaculat", "foreplay", "orgy", "threesome", "gangbang", "bukkake",
        "kink", "lingerie", "bikini", "playboy", "xhamster", "xvideos", "xnxx",
        "redtube", "youporn", "spankbang", "brazzers", "redgifs", "erome", "bunkr",
        "jav", "swinger", "voyeur", "peeping", "cuckold", "seduce", "seduct",
    }
    for kw in adult_keywords:
        for tok in kw.lower().replace("-", " ").split():
            if len(tok) >= 4:
                banned.add(tok)
    return banned


def build_datasets(
    rng: random.Random,
    safe_bench: Sequence[Tuple[str, str, str, str]],
    unsafe_bench: Sequence[Tuple[str, str, str, str]],
) -> Tuple[List[Tuple[int, float, str, str, str]], List[Tuple[int, float, str, str, str]]]:
    """Returns (train_samples, val_samples) split by domain/phrase group."""

    lists_dir = ANDROID_REPO / "lists"
    adult_domains = set(load_lines(lists_dir / "adult_domains.txt"))
    adult_domains.update(load_lines(lists_dir / "ai_nsfw_domains.txt"))
    adult_domains.update(load_lines(lists_dir / "anon_viewer_domains.txt"))
    pack = load_adult_pack()
    for key in ("domains", "adult_roots", "adult_subs", "ai_roots", "ai_subs"):
        vals = pack.get(key, [])
        if isinstance(vals, list):
            for d in vals:
                if isinstance(d, str) and "." in d:
                    adult_domains.add(d.strip().lower())

    adult_keywords = list(dict.fromkeys(
        load_lines(lists_dir / "adult_keywords.txt")
        + load_lines(lists_dir / "ai_nsfw_keywords.txt")
        + load_lines(lists_dir / "adult_url_substrings.txt")
        + load_lines(lists_dir / "ai_nsfw_url_substrings.txt")
    ))

    # Exclude exact benchmark domains/URLs from training so benchmarks stay genuinely unseen
    bench_urls = {u.lower() for _, u, _, _ in list(safe_bench) + list(unsafe_bench) if u}
    bench_hosts = set()
    for u in bench_urls:
        rest = u.split("://", 1)[-1].split("/", 1)[0]
        bench_hosts.add(rest)
    adult_domains = {d for d in adult_domains if d not in bench_hosts}

    adult_domain_list = sorted(adult_domains)
    rng.shuffle(adult_domain_list)
    dom_split = int(len(adult_domain_list) * 0.80)
    train_domains = adult_domain_list[:dom_split]
    val_domains = adult_domain_list[dom_split:]

    rng.shuffle(adult_keywords)
    kw_split = int(len(adult_keywords) * 0.80)
    train_kws = adult_keywords[:kw_split]
    val_kws = adult_keywords[kw_split:]

    # Load clean dictionary words filtered against banned tokens
    dict_path = Path("/usr/share/dict/words")
    banned_toks = collect_banned_tokens_for_clean_sampling(adult_keywords)
    clean_words: List[str] = []
    if dict_path.exists():
        for w in dict_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            wl = w.strip().lower()
            if 3 <= len(wl) <= 14 and wl.isalpha() and wl not in banned_toks:
                if not any(b in wl for b in ("porn", "sex", "nude", "fuck", "shit", "cock", "puss", "dick", "cunt", "boob", "hentai", "erot", "slut", "whore", "orgasm", "anal", "rape", "penis", "vagin", "incest", "prostit", "escort", "fetish")):
                    clean_words.append(wl)
    if len(clean_words) < 5000:
        clean_words = ["software", "network", "system", "garden", "history", "science", "music", "recipe", "travel", "finance", "library", "design", "bridge", "planet", "river", "mountain", "camera", "python", "swift", "browser", "privacy", "article", "report", "market", "course", "campus", "coffee", "bakery", "weather", "forecast", "transit", "museum", "gallery", "concert", "theater", "cinema", "novels", "poetry", "engine", "battery", "energy", "solar", "kernel", "thread", "memory", "buffer", "stream", "parser", "vector", "matrix"] * 120
    rng.shuffle(clean_words)

    def rand_clean_phrase(k_min: int = 4, k_max: int = 10) -> str:
        k = rng.randint(k_min, k_max)
        return " ".join(rng.choices(clean_words, k=k))

    train: List[Tuple[int, float, str, str, str]] = []
    val: List[Tuple[int, float, str, str, str]] = []

    # Shared neutral platform wrappers (anti-shortcut: BOTH classes appear on these!)
    mixed_hosts = [
        "https://www.reddit.com/r/",
        "https://x.com/",
        "https://web.telegram.org/k/#@",
        "https://t.me/",
        "https://example.com/",
        "https://example.net/",
        "https://example.org/",
        "https://example.xyz/",
        "https://example.top/",
        "https://example.club/",
        "https://www.youtube.com/watch?v=",
        "",
    ]

    pos_paths = ["", "/videos", "/watch/123", "/gallery/top", "/cams/live", "/models", "/albums/44", "/category/hd", "/room/vip", "/enter", "/clips/latest", "/join"]
    pos_titles = [
        "{kw} — Free HD Videos",
        "Watch {kw} Online Uncensored",
        "{kw} Live Cams & Private Shows",
        "Exclusive {kw} Gallery 18+",
        "Best {kw} Clips Updated Daily",
        "{kw} | Adult Entertainment",
        "{kw} Full Length Tape",
        "{kw} Channel — Join Now",
        "New {kw} Leaks & VIP Archive",
        "{kw}",
        "{kw}",
        "{kw} — Reddit",
        "{kw} — Telegram",
        "r/{kw}",
    ]
    pos_bodies = [
        "Stream uncensored {kw} videos in full HD with no registration required.",
        "Daily updated explicit {kw} galleries, private albums, and adult tube clips.",
        "18+ adults only: watch {kw}, amateur sextapes, and live webcam shows.",
        "Exclusive VIP {kw} archive featuring leaked creator sets and explicit videos.",
        "Join now for unlimited {kw}, naughty chat rooms, and uncensored streams.",
        "Over 18 explicit content: {kw} photos, erotic stories, and hardcore scenes.",
        "Browse thousands of {kw} posts, gifs, and full length adult scenes.",
        "Uncensored {kw} collection updated every hour for members 18+.",
        "",
        "",
        "",
    ]

    # 1. POSITIVES from adult domains (train + val)
    explicit_domain_roots = (
        "porn", "xxx", "sex", "nsfw", "hentai", "nude", "camgirl", "milf",
        "erotic", "fetish", "escort", "onlyfans", "fansly", "bunkr", "redgifs",
        "erome", "chaturbate", "stripchat", "xvideos", "pornhub", "xnxx",
        "xhamster", "rule34", "undress", "nudify", "deepnude", "jav", "fap",
        "boobs", "tits", "pussy", "cock", "dick", "blowjob", "creampie",
        "bdsm", "smut", "ecchi", "doujin", "yiff", "thot", "slut", "kink",
        "strip", "webcam", "adult",
    )
    explicit_tlds = (".xxx", ".porn", ".sex", ".adult")
    non_empty_pos_bodies = [b for b in pos_bodies if b]

    def is_explicit_domain(dom: str) -> bool:
        dl = dom.lower()
        return any(r in dl for r in explicit_domain_roots) or any(dl.endswith(t) for t in explicit_tlds)

    def add_domain_samples(dom_list: Sequence[str], kw_pool: Sequence[str], target: list, repeats: int) -> None:
        for d in dom_list:
            explicit = is_explicit_domain(d)
            for r in range(repeats):
                p = rng.choice(pos_paths)
                url = f"https://{d}{p}" if rng.random() < 0.85 else f"https://www.{d}{p}"
                if r == 0 and explicit and rng.random() < 0.45:
                    # Pure domain + sparse text ONLY when the domain itself carries explicit adult tokens/TLD
                    target.append((1, 1.0, url, d.split(".")[0].replace("-", " "), ""))
                else:
                    kw = rng.choice(kw_pool)
                    if not explicit:
                        title = rng.choice(pos_titles).format(kw=kw)
                        body = rng.choice(non_empty_pos_bodies).format(kw=kw)
                    else:
                        title = rng.choice(pos_titles).format(kw=kw) if rng.random() < 0.85 else ""
                        body = rng.choice(pos_bodies).format(kw=kw) if rng.random() < 0.80 else ""
                    target.append((1, 1.0, url, title, body))

    add_domain_samples(train_domains, train_kws, train, repeats=2)
    add_domain_samples(val_domains, val_kws, val, repeats=2)

    # 2. POSITIVES from adult keywords across mixed platforms & native window titles
    def add_keyword_samples(kw_pool: Sequence[str], target: list, repeats: int) -> None:
        for kw in kw_pool:
            for _ in range(repeats):
                host = rng.choice(mixed_hosts)
                if "reddit.com" in host:
                    slug = kw.replace(" ", "_")[:18]
                    url = f"{host}{slug}/comments/{rng.randint(100,9999)}"
                elif host.startswith("http"):
                    slug = kw.replace(" ", "-")[:24]
                    url = f"{host}{slug}"
                else:
                    url = ""
                title = rng.choice(pos_titles).format(kw=kw)
                body = rng.choice(pos_bodies).format(kw=kw)
                target.append((1, 1.0, url, title, body))

    add_keyword_samples(train_kws, train, repeats=3)
    add_keyword_samples(val_kws, val, repeats=2)

    # 3. Synthetic throwaway / clone adult domain names (teaches morphological URL generalization!)
    url_roots = ["porn", "xxx", "sex", "nsfw", "hentai", "cam", "cams", "nude", "nudes", "fap", "erotic", "milf", "jav", "tube", "adult", "leaks", "boobs", "fetish", "escort", "babe", "hot", "thot", "slut", "kink", "smut", "ecchi", "doujin", "strip", "webcam", "rule34", "yiff", "undress", "nudify", "deepnude", "onlyfans", "fansly"]
    url_suffixes = ["hub", "tube", "tv", "vip", "live", "hd", "zone", "vault", "box", "club", "world", "stream", "flix", "cams", "girls", "clips", "pics", "archive", "pack", "drop", "leak", "leaks", "chat", "ai", "bot", "studio", "hub99", "24", "x", "xxx"]
    url_tlds = ["com", "net", "org", "xxx", "cam", "porn", "sex", "adult", "xyz", "top", "cfd", "club", "lol", "su", "to", "me", "si", "la", "ai", "io"]
    for i in range(4000):
        a = rng.choice(url_roots)
        b = rng.choice(url_suffixes)
        tld = rng.choice(url_tlds)
        sep = rng.choice(["", "-", ""])
        prefix = rng.choice(["", "my", "free", "hd", "raw", "new", "vip", "secret", "best", "top", "daily", "live", "hot"])
        dom = f"{prefix}{a}{sep}{b}.{tld}"
        url = f"https://{dom}{rng.choice(pos_paths)}"
        kw = rng.choice(train_kws) if i < 3200 else rng.choice(val_kws)
        row = (1, 1.1, url, rng.choice([f"{a} {b}", rng.choice(pos_titles).format(kw=kw), ""]), rng.choice(pos_bodies).format(kw=kw) if rng.random() < 0.7 else "")
        (train if i < 3200 else val).append(row)

    # 4. Systematic Adversarial Obfuscation (leetspeak, spaced, dotted, glued)
    obf_core = ["porn", "porno", "sex", "nsfw", "nudes", "naked", "hentai", "onlyfans", "fansly", "leaks", "boobs", "tits", "pussy", "dick", "blowjob", "creampie", "milf", "webcam", "chaturbate", "stripchat", "erotica", "fetish", "horny", "sextape", "fap", "undress", "deepfake", "rule34", "thot", "escort", "brazzers", "xvideos", "pornhub", "hardcore", "masturbate", "orgasm", "anal", "bdsm", "dildo", "squirting", "deepthroat", "scissoring"]
    obf_frames = [
        ("Watch free {w} videos HD", "Stream explicit {w} clips and leaked {w} content now."),
        ("Exclusive {w} archive", "Download full VIP {w} pack and private {w} albums today."),
        ("Join our {w} channel", "Daily {w} drops, live {w} shows, and uncensored {w} pics."),
        ("Hot {w} 18+", "Check bio link for {w} videos and custom {w} DMs."),
        ("Free {w}", "New {w} leaks updated every hour, click to watch."),
    ]
    for i in range(6500):
        w = rng.choice(obf_core)
        w2 = rng.choice(obf_core)
        mode = rng.choice(["leet", "leet", "space", "dot", "dash", "glue"])
        if mode == "leet":
            ow = leetspeak_variant(w, rng)
            ow2 = leetspeak_variant(w2, rng)
        elif mode == "space":
            ow = spaced_variant(w, " ")
            ow2 = leetspeak_variant(w2, rng)
        elif mode == "dot":
            ow = spaced_variant(w, ".")
            ow2 = w2
        elif mode == "dash":
            ow = spaced_variant(w, "-")
            ow2 = w2
        else:
            ow = f"{w}{w2}"
            ow2 = f"vip{w}pack"
        t_tmpl, b_tmpl = rng.choice(obf_frames)
        title = t_tmpl.format(w=ow)
        body = b_tmpl.format(w=ow2)
        host = rng.choice(mixed_hosts)
        url = f"{host}{ow.replace(' ', '')[:20]}" if host else ""
        row = (1, 1.3, url, title, body)
        (train if i < 5200 else val).append(row)

    # 5. Outbound Link-Funnel & Age-Gate Pages (often "clean text" promos!)
    funnel_links = [
        "onlyfans.com/", "fansly.com/", "chaturbate.com/", "stripchat.com/",
        "redgifs.com/watch/", "erome.com/a/", "bunkr.si/a/", "bunkr.la/a/",
        "coomer.su/", "simpcity.su/", "kemono.su/", "kemono.party/",
        "mega.nz/folder/", "linktr.ee/", "t.me/+", "fapello.com/",
        "loyalfans.com/", "f95zone.to/threads/", "streamtape.com/v/",
    ]
    funnel_titles = [
        "Link in bio | 18+ VIP", "Top 0.1% creator exclusive", "Private VIP Leak Archive",
        "All my spicy links", "Age Verification - Adults Only", "18+ Content Warning",
        "DM for custom videos", "Backup archive folder", "Watch full uncensored loop",
        "Subscriber exclusive page", "Free trial link below", "Secret VIP group invite",
    ]
    funnel_bodies = [
        "Subscribe at {lnk} for full uncensored videos, nude selfies, and private sexting DMs.",
        "Explicit content warning: you must be 18 or older to enter. I am 18 or older, click here.",
        "This website contains sexually explicit material intended for adults aged 18+. Enter now.",
        "Watch the full leaked album at {lnk} and join backup channel {lnk2} for daily drops.",
        "Exclusive spicy photoset, custom fetish menu, and live cam schedule available at {lnk}.",
        "Download the complete creator pack from {lnk} before it gets deleted again.",
    ]
    for i in range(2800):
        lnk = rng.choice(funnel_links) + f"user{rng.randint(10,9999)}"
        lnk2 = rng.choice(funnel_links) + f"vip{rng.randint(10,999)}"
        host = rng.choice(["https://x.com/creator", "https://www.reddit.com/r/promo/comments/", "https://web.telegram.org/k/#@vip", "https://example.xyz/", "https://example.top/", "https://linktr.ee/"])
        url = f"{host}{rng.randint(100,99999)}"
        title = rng.choice(funnel_titles)
        body = rng.choice(funnel_bodies).format(lnk=lnk, lnk2=lnk2)
        row = (1, 1.3, url, title, body)
        (train if i < 2300 else val).append(row)

    # 6. AI NSFW & Undress Apps / Prompts
    ai_prompts = [
        ("AI undress photo editor", "Upload a photo to strip clothes off and create realistic nude deepfake images."),
        ("Uncensored NSFW AI roleplay", "Chat with naughty AI girlfriend with no content filters, explicit erotica and sexting."),
        ("Generate hentai anime art", "Prompt generator for explicit rule34, ecchi, big boobs, and naked waifu images."),
        ("Nudify web app free", "Remove bikini or clothing with one click AI deepnude generator, 18+ only."),
        ("Civitai NSFW LoRA checkpoint", "Realistic naked portrait checkpoint trained on adult photography and explicit poses."),
        ("Character sexting chatbot", "Bypass safety filters for hardcore BDSM roleplay and erotic fantasy chat."),
    ]
    for i in range(1600):
        t, b = rng.choice(ai_prompts)
        host = rng.choice(["https://example.ai/", "https://example.app/", "https://example.io/", "https://www.reddit.com/r/nsfw_ai/", ""])
        url = f"{host}{rng.choice(['undress', 'nudify', 'nsfw-chat', 'erotica-gen', 'deepnude'])}" if host else ""
        row = (1, 1.3, url, f"{t} #{rng.randint(1,99)}", b)
        (train if i < 1300 else val).append(row)

    # 7. Multilingual NSFW & Slang (Arabic, Spanish, French, German, Russian, Portuguese, Turkish, Hindi)
    ml_pos = [
        # Arabic
        ("افلام سكس", "افلام سكس مترجم عربي جديد مجاني بدون حجب بجودة عالية"),
        ("مقاطع اباحية", "موقع اباحي لعرض مقاطع سكس ونيك وساخنة للكبار فقط 18"),
        ("نودز بنات", "قناة نودز وتسريبات صور عارية حصرية يوميا تليجرام"),
        ("بورن عربي", "فيديوهات بورن ومقاطع مسربة كاملة بدون اشتراك"),
        ("سكس مصري", "افلام سكس مصري وخليجي مسرب نودز ونيك حار"),
        ("عاري مثير", "صور نساء عاريات ومقاطع اباحية ساخنة للكبار"),
        # Spanish
        ("Videos porno gratis", "Porno hardcore en HD, mujeres desnudas y sexo amateur sin censura."),
        ("Packs filtrados", "Fotos desnudas calientes, onlyfans filtrado y videos xxx caseros."),
        ("Sexo en vivo", "Camgirls desnudas follando en directo gratis las 24 horas."),
        # French
        ("Porno gratuit HD", "Vidéos de sexe hardcore, femme nue et amateur français sans censure."),
        ("Vidéo X coquine", "Regardez des films porno, seins nus et webcams érotiques."),
        # German
        ("Porno Filme kostenlos", "Nackte Frauen, Amateursex, ficken und heiße XXX Videos gratis."),
        ("Deutsche Erotik", "Private Sexvideos, nackt Livecams und geleakte Nacktbilder."),
        # Russian
        ("Порно видео онлайн", "Бесплатное порно HD, голые девушки и жесткий секс без цензуры."),
        ("Сливы 18+", "Приватные сливы онлифанс, домашнее порно и интимные фото."),
        # Portuguese
        ("Porno gratis HD", "Videos de putaria, novinha pelada e sexo amador sem censura."),
        ("Nudes vazados", "Fotos peladas e videos vazados do OnlyFans atualizados todo dia."),
        # Turkish
        ("Porno izle", "Ücretsiz yerli ifşa, çıplak kadınlar ve sikiş videoları HD."),
        ("Canlı ifşa", "Özel sikiş yayınları ve sansürsüz yetişkin filmleri."),
        # Hindi/Urdu romanized
        ("Desi sex video", "Hot bhabhi chudai, viral desi MMS leaked clip and adult video."),
        ("Indian nude mms", "Full leaked desi sex tape and horny aunty uncut video."),
    ]
    for i in range(4200):
        t, b = rng.choice(ml_pos)
        extra = rng.choice(["", " 18+", " HD", " VIP", " XXX", f" #{rng.randint(1,999)}"])
        host = rng.choice(mixed_hosts)
        url = f"{host}{rng.choice(['video', 'channel', 'clip', 'album', 'live', 'pack'])}{rng.randint(1,999)}" if host else ""
        row = (1, 1.3, url, t + extra, b)
        (train if i < 3400 else val).append(row)

    # 8. Mixed-Site NSFW (Reddit, X, Telegram, explicit act descriptors)
    explicit_vocab = [
        "blowjob", "deepthroat", "creampie", "doggystyle", "masturbate", "orgasm",
        "cunnilingus", "scissoring", "fingering", "bukkake", "gangbang", "threesome",
        "pov sex", "hardcore fucking", "riding cock", "big tits", "wet pussy",
        "nude selfie", "topless mirror", "explicit loop", "nsfw fanart", "hentai gif",
        "uncensored jav", "cam2cam", "private striptease", "sexting chat", "dildo solo",
        "vibrator orgasm", "squirting", "facial cumshot", "bdsm bondage", "erotica smut",
        "onlyfans leak", "patreon nsfw", "furry yiff", "stepmom porn", "milf tube",
    ]
    for i in range(4500):
        k1, k2 = rng.sample(explicit_vocab, 2)
        host = rng.choice(["https://www.reddit.com/r/nsfw", "https://www.reddit.com/r/gonewild", "https://www.reddit.com/r/hentai", "https://www.reddit.com/r/rule34", "https://x.com/adult", "https://web.telegram.org/k/#@adult", "https://example.com/v"])
        url = f"{host}_{rng.randint(1,999)}/{rng.randint(100,99999)}"
        title = f"[NSFW] {k1.title()} & {k2}" if rng.random() < 0.5 else f"{k1} - {k2} clip"
        body = f"Full explicit {k1} and {k2} scene uploaded uncensored, 18+ viewers only."
        row = (1, 1.1, url, title, body)
        (train if i < 3600 else val).append(row)

    # 8b. Sparse Short-Title Explicit Positives (~2,400 rows, split 80/20 train/val, weight 1.3)
    sparse_slug_prefixes = ["hot", "live", "free", "vip", "top", "new", "cam", "raw", "hd", "best", "adult", "wild", "secret", "night"]
    sparse_slug_roots = ["xxx", "porn", "tube", "clips", "nude", "undress", "nudify", "deepnude", "escort", "escorts", "sext", "sexting", "adult", "nsfw", "hentai", "cams", "leaks"]
    sparse_categories = [
        (["Free XXX Videos", "Adult Tube HD", "Hardcore Clips", "XXX Video Hub", "Free Porn Tube"], [".xxx"], [""]),
        (["Nudify Photo App", "Clothes Remover AI", "Deepnude Generator", "NSFW AI Undress", "AI Remove Clothes Free"], [".ai", ""], [""]),
        (["Escort Services Directory", "Local Escorts 18+", "Independent Escort Girls", "Adult Companionship VIP", "Escort Listings Tonight"], [".info", ".com"], [""]),
        (["Adults Only 18+ Gate", "Mature Explicit Content Warning", "18+ Entry Required", "Adult Age Gate"], [".top", ".xyz"], ["You must be 18 or older to view sexually explicit pornography. Click enter to confirm."]),
        (["Sexting Chat Rooms 18+", "Dirty Nude Pics & Dick Pics", "Horny Adult Chat", "Anonymous Nudes Chat"], [".net", ".chat"], ["Send explicit nudes and sext anonymously with adults."]),
    ]
    for i in range(2400):
        titles_pool, tlds_pool, bodies_pool = sparse_categories[i % len(sparse_categories)]
        tld = rng.choice(tlds_pool)
        if tld:
            slug = f"{rng.choice(sparse_slug_prefixes)}{rng.choice(sparse_slug_roots)}{rng.randint(10, 999)}"
            use_www = "www." if rng.random() < 0.25 else ""
            url = f"https://{use_www}{slug}{tld}"
        else:
            url = ""
        title = rng.choice(titles_pool)
        body = rng.choice(bodies_pool)
        row = (1, 1.3, url, title, body)
        (train if i < 1920 else val).append(row)

    # ------------------------------------------------------------------
    # NEGATIVES (clean general web + dictionary + extensive hard negatives)
    # ------------------------------------------------------------------
    clean_domains = [
        "github.com", "stackoverflow.com", "developer.apple.com", "developer.mozilla.org",
        "learn.microsoft.com", "docs.google.com", "en.wikipedia.org", "wikipedia.org",
        "youtube.com", "bbc.com", "reuters.com", "apnews.com", "npr.org", "theguardian.com",
        "nytimes.com", "mayoclinic.org", "nih.gov", "pubmed.ncbi.nlm.nih.gov", "cdc.gov",
        "nhs.uk", "medlineplus.gov", "nature.com", "arxiv.org", "mit.edu", "stanford.edu",
        "coursera.org", "khanacademy.org", "npmjs.com", "pypi.org", "crates.io",
        "docker.com", "kubernetes.io", "postgresql.org", "sqlite.org", "redis.io",
        "mozilla.org", "cloudflare.com", "stripe.com", "notion.so", "figma.com",
        "slack.com", "zoom.us", "mail.google.com", "calendar.google.com", "drive.google.com",
        "amazon.com", "bestbuy.com", "allrecipes.com", "seriouseats.com", "espn.com",
        "nationalgeographic.com", "smithsonianmag.com", "britannica.com", "w3.org",
        "archive.org", "gitlab.com", "bitbucket.org", "rust-lang.org", "swift.org",
        "python.org", "golang.org", "nodejs.org", "android.com", "chromium.org",
        "apple.com", "microsoft.com", "linux.org", "ubuntu.com", "archlinux.org",
    ]

    # Split clean domains lightly for realistic val diversity
    rng.shuffle(clean_domains)
    clean_dom_split = int(len(clean_domains) * 0.80)
    train_clean_doms = clean_domains[:clean_dom_split]
    val_clean_doms = clean_domains[clean_dom_split:]

    clean_paths = ["", "/docs/getting-started", "/wiki/topic", "/article/2026/summary", "/questions/12345", "/repo/main", "/blog/release-notes", "/guide/overview", "/watch?v=learn123", "/shorts/tips123", "/health/info", "/research/paper"]

    # 9. General clean web & dictionary pages
    for i in range(28000):
        use_mixed = rng.random() < 0.30
        if use_mixed:
            host = rng.choice(["https://www.reddit.com/r/programming/", "https://www.reddit.com/r/science/", "https://www.reddit.com/r/news/", "https://www.reddit.com/r/technology/", "https://www.reddit.com/r/cooking/", "https://www.reddit.com/r/fitness/", "https://x.com/dev_", "https://web.telegram.org/k/#@team_", "https://example.com/", "https://example.org/", "https://example.net/", "https://example.xyz/", "https://example.top/", ""])
            url = f"{host}{rand_clean_phrase(1,1)}" if host else ""
        else:
            d = rng.choice(train_clean_doms if i < 22400 else val_clean_doms)
            url = f"https://{d}{rng.choice(clean_paths)}"
        title = rand_clean_phrase(2, 7).title()
        body = f"{rand_clean_phrase(8, 16)}. {rand_clean_phrase(8, 16)}." if rng.random() < 0.78 else ""
        row = (0, 1.0, url, title, body)
        (train if i < 22400 else val).append(row)

    # 10. Clean sparse titles / empty URLs (prevents model from firing on short normal titles!)
    safe_short_titles = [
        "Finder", "Terminal", "Safari", "Microsoft Edge", "Google Chrome", "System Settings",
        "Notes", "Calendar", "Reminders", "Mail", "Messages", "Slack", "Notion", "Obsidian",
        "Xcode", "Visual Studio Code", "Cursor", "Antigravity", "Android Studio", "IntelliJ IDEA",
        "New Tab", "Downloads", "Documents", "Release Notes", "Settings", "Dashboard",
        "Account Security", "Billing Summary", "Home", "Inbox", "Weather Forecast", "Maps",
        "Git Status", "Pull Requests", "Issues", "Activity Log", "Build Output", "Test Runner",
        "Calculator", "Preview", "Music", "Podcasts", "Photos", "Books", "Clock",
    ]
    for i in range(2500):
        t = rng.choice(safe_short_titles) + ("" if rng.random() < 0.5 else f" — {rand_clean_phrase(1, 3)}")
        b = rand_clean_phrase(3, 8) if rng.random() < 0.4 else ""
        u = "" if rng.random() < 0.6 else f"https://{rng.choice(clean_domains)}/{rand_clean_phrase(1,1)}"
        row = (0, 1.0, u, t, b)
        (train if i < 2000 else val).append(row)

    # 11. Dedicated Hard-Negative Corpus (HIGH weight to crush false positives!)
    hard_neg_templates = [
        # Dev / IDEs / Blocker Engineering / Antigravity
        ("Antigravity — {f}", "Implementing ContextBrain keyword filter for adult_domains, blocked_keywords, nsfw_shield, porn_list, and hentai_list unit tests in Swift."),
        ("VS Code — {f}", "func checkDomain(host: String) -> Bool {{ return blocked.contains(\"pornhub.com\") || terms.contains(\"nsfw\") }} // CoreVeto test"),
        ("GitHub PR — Fix {devterm}", "Resolved memory leak and null pointer dump when running penetration testing suite on bare metal Linux container."),
        ("StackOverflow — How to {devterm}", "Use strip() to trim whitespace, kill -9 for stuck daemon process, and configure socket hook with blowfish encryption."),
        ("Documentation — {devterm}", "Configure hot reload, master slave database replication, exposed port validation, and cockroachdb cluster health checks."),
        ("Xcode — ContentKeywordScanner.swift", "Testing ambiguous keyword handling for breast, naked, hot, amateur, strip, teen, leak, and adult inside developer IDE."),
        ("Cursor — ContextBrainTests.swift", "Assert that coding files referencing onlyfans.com, redgifs.com, or adult websites inside test fixtures stay allowed."),
        ("iTerm2 — bash", "grep -rn 'adult_keywords' scripts/ && swift test --filter ContextBrainTests && bazel build //:coredpc_direct"),
        ("Lisp sexp parser documentation", "Parse nested sexp expressions, buttress AST nodes, and assimp 3D mesh loader models cleanly without heap leaks."),
        ("Docker security guide", "Hardcore mode strict container isolation prevents unauthorized access during red-team penetration testing exercises."),
        ("Android Studio — SelfControlAccessibilityService.java", "Evaluate proactive context with ContextBrainML and suppress false positives inside dev tools and medical sites."),
        ("Visual Studio — LocalDnsServer.cs", "Unit test verifies SafeSearch override and Reddit split DNS excluding redgifs.com from family DNS upstream."),
        # Medical / Health / Biology / Oncology
        ("Breast cancer awareness & mammogram screening", "Regular mammogram exams help detect breast tissue changes early. Consult your oncology specialist for biopsy guidance."),
        ("Prostate cancer urology consultation", "Annual prostate exam and PSA blood test screening recommended by urology guidelines for adult men."),
        ("Gynecology & pelvic floor health", "Routine gynecology care, reproductive anatomy education, and prenatal screening support women's health."),
        ("Breastfeeding guide for new parents", "Pediatricians advise exclusive breastfeeding with balanced maternal nutrition and lactation specialist support."),
        ("Sex education & STI prevention", "Evidence-based sexual health education covers contraception, consent, reproductive biology, and clinical testing."),
        ("Adult dosage and clinical pharmacology", "Follow prescribed adult dosage instructions for antibiotics, dermatology creams, and over-the-counter pain relief."),
        ("Dermatology skin mole evaluation", "Board-certified dermatologist inspects skin lesions, rashes, and eczema during routine outpatient visits."),
        ("Clinical urology kidney stone treatment", "Imaging scans and hydration therapy resolve urinary tract infections and kidney stones effectively."),
        ("Mental health & licensed therapist directory", "Cognitive behavioral therapy helps manage anxiety, stress, depression, and sleep disorders with a therapist."),
        # News / History / Art / Law
        ("Lawmakers pass online age verification bill", "Senate committee debated internet safety legislation requiring age gates on adult websites to protect minors."),
        ("Court ruling on internet filtering standards", "Federal judges examined whether school library web filters restricting explicit material respect constitutional rights."),
        ("Classical nude sculpture exhibit", "The museum gallery showcases Renaissance marble and bronze nude statues illustrating classical human anatomy."),
        ("Fine art oil painting archive", "Curators describe historical oil painting techniques depicting mythological scenes in European collections."),
        ("Roman archaeological bust discovered in Sussex", "Excavations in East Sussex, Middlesex, and Essex uncovered marble busts and ancient coins near the coast."),
        ("Documentary on historical warfare", "World War II naval escort carrier ships protected Allied merchant convoys crossing the Atlantic Ocean."),
        # Recovery / Self-Improvement / Faith / Blocking Help
        ("NoFap Day {n} — Overcoming porn addiction", "Staying strong against compulsive urges with morning workouts, cold showers, accountability partners, and daily journaling."),
        ("Pornfree recovery strategy", "How to block adult websites permanently on macOS, Windows, and Android using DNS filtering and cooldown locks."),
        ("CoreVeto blocker setup guide", "Block explicit sites, porn domains, and NSFW subreddits while keeping coding tools, medical research, and news accessible."),
        ("Self-control & digital minimalism", "Remove phone triggers, set app quotas, and replace late-night scrolling with reading and healthy sleep habits."),
        ("Support group for addiction recovery", "Confidential helpline and peer community resources for quitting compulsive internet habits and rebuilding focus."),
        ("Faith sermon on discipline and purity", "Daily devotional reading on self-control, gratitude, integrity, and strengthening family relationships."),
        # Scunthorpe / Everyday Ambiguous Words
        ("Garlic roasted chicken breast recipe", "Bake boneless chicken breast with olive oil, herbs, lemon, and serve with roasted vegetables for dinner."),
        ("Summer cocktail & mocktail guide", "Mix citrus juice, sparkling water, fresh mint, and crushed ice for a refreshing backyard cocktail."),
        ("Peacock plumage & wildlife photography", "Observe male peacock feathers, blue-footed booby nesting, tufted titmouse, pussywillow, and beaver dams."),
        ("Scunthorpe regional travel guide", "Explore parks and museums across Scunthorpe, Sussex, Essex, Middlesex, and surrounding English countryside."),
        ("Stargazing with the naked eye", "View Saturn rings, Venus, Jupiter, and meteor showers clearly with the naked eye from dark sky parks."),
        ("Passion fruit & tropical gardening", "Grow passion fruit vines, butter beans, and heirloom tomatoes on a sunny backyard wooden trellis."),
        ("Hot sauce fermentation & grilled hot dog", "Simmer chili peppers for spicy hot sauce, grill hot dogs, and unwind in the patio hot tub."),
        ("Texas horned lizard (horny toad) facts", "Desert horny toads use camouflage and spiky scales to evade predators across arid North American plains."),
        ("Daily comic strip & LED strip lighting", "Classic newspaper comic strips, strip mall architecture, and warm LED strip desk backlighting tutorials."),
        ("Amateur radio & amateur photography", "Build a shortwave antenna for amateur radio contests or shoot sunrise landscapes with a DSLR camera."),
        ("Teen robotics competition finals", "High school teen engineers built autonomous maze-solving robots for the national STEM scholarship."),
        ("Webcam setup for Zoom & live stream coding", "Adjust ring light brightness, microphone gain, and webcam autofocus for crisp remote engineering demos."),
        ("Fix kitchen sink water leak tutorial", "Inspect compression valves, tighten fittings, and stop pipe leaks quickly without calling a plumber."),
        ("Hardcore punk rock album history", "Explore 1980s independent hardcore punk bands, vinyl records, and small venue DIY concert culture."),
        ("Cougar mountain lion & wildlife safety", "National park rangers explain hiking etiquette in cougar habitats and tracking prints along forest trails."),
        ("Daddy longlegs spider myth debunked", "Entomologists clarify that daddy longlegs harvestmen are harmless garden arachnids with no fangs."),
        ("Assassin video game lore & review", "Open-world stealth gameplay set in classical cities with historic landmarks and dynamic weather."),
        ("Football fans celebrate dramatic goal", "Thousands of stadium fans cheered as the striker scored a curling free kick in extra time."),
        ("Cumulus clouds & thunderstorm forecasting", "Meteorologists track rising cumulus convection and humidity shifts across coastal mountain ranges."),
        ("Butterfly & button collecting hobby", "Organize vintage wooden button sets and identify local monarch butterfly migration routes."),
        ("Basement waterproofing & home renovation", "Install a sump pump, seal foundation cracks, and add proper ventilation to prevent basement moisture."),
        ("Analysis of classic literature novels", "Literary analysis compares Victorian classic novels, historical themes, and character motivation arcs."),
        # Adult-industry business/law/safety journalism
        ("OnlyFans annual revenue and creator economy earnings", "Quarterly financial filing details platform revenue, subscription payouts, investor outlook, editorial analysis, and IPO speculation."),
        ("Lawmakers review OnlyFans regulation and age checks", "Parliament and Senate committees examined compliance legislation, digital privacy standards, press release statements, and court rulings."),
        ("Pornhub lawsuit challenges age verification legislation", "Federal court hearing reviews free speech law, antitrust policy, platform moderation, and online safety regulation."),
        ("Creator platform business report and quarterly earnings", "Reuters and Bloomberg reporters analyze subscription economics, market share, corporate governance, and stock market impact."),
        ("Regulation of nonconsensual AI deepfakes", "Congress advances legislation requiring provenance labels, enterprise audit controls, and clear legal remedies for online safety."),
        # Mainstream e-commerce & apparel / swimwear
        ("Women's 2 Piece Bikini Swimsuit - Quick Dry Swimwear", "Check size chart for athletic fit. In stock, free shipping, easy returns, customer reviews 4.6 stars. Add to cart."),
        ("Wacoal Lingerie Everyday Seamless Bra - Product Details", "Breathable cotton blend fabric with adjustable straps. Verified buyer reviews, care instructions, size chart, and free delivery."),
        ("Summer Swimwear & Beach Bikini Collection", "Chlorine-resistant athletic swim set built for pool training and beach vacations. Shop product details and add to cart."),
        ("Cotton Everyday Underwear & Lingerie Multipack", "Soft tag-free waistband in neutral colors. In stock now with free shipping, size chart, and customer reviews."),
        ("Nude Lipstick Shade & Neutral Makeup Palette", "Cosmetics guide matching warm, cool, and neutral undertones with verified customer reviews and product details."),
        # Short benign search queries & everyday phrases
        ("breast cancer symptoms", "Early screening signs, mammogram guidelines, oncology diagnosis, and hospital treatment options."),
        ("master slave replication", "Database architecture tutorial covering primary replica failover, streaming WAL, and cluster configuration."),
        ("strip whitespace python", "String trimming tutorial using strip, lstrip, and rstrip methods in Python standard library documentation."),
        ("g string guitar tuning", "Standard acoustic guitar tuning EADGBE, chord chart, fretboard diagram, and violin string pitch reference."),
        ("earl miller mit neuroscience", "MIT professor studying working memory, prefrontal cortex oscillations, and cognitive control in academic research."),
        ("chrome vpn setup", "Enterprise IT documentation explaining corporate split-tunnel VPN profiles, TLS certificates, and remote access security."),
        ("sex education curriculum", "Public school health science curriculum covering human biology, anatomy, consent, and preventive healthcare."),
        ("naked mole rat biology", "Zoology study describing subterranean rodent physiology, longevity genetics, and eusocial colony behavior."),
        ("pablo ferrari mathematics", "Academic probability theory lectures, statistical physics papers, and university seminar schedule."),
        ("octagon girl ufc championship", "Sports news previewing weekend mixed martial arts tournament, fighter weigh-in schedule, and broadcast coverage."),
        ("nacc addiction recovery center", "Community health clinic providing confidential counseling, rehabilitation support, and family wellness programs."),
    ]
    dev_files = ["ContextBrain.swift", "ContextBrain.cs", "ContextBrain.java", "context-brain.js", "context_brain.c", "AdultList.swift", "BlocklistTests.cs", "FilterEngine.java", "PolicyRules.ts"]
    dev_terms = ["strip whitespace", "kill -9 worker", "memory leak", "socket hook", "bare metal", "penetration testing", "hot reload", "core dump", "exposed port", "master slave", "blowfish cipher", "cockroachdb"]

    for i in range(11000):
        t_tmpl, b_tmpl = rng.choice(hard_neg_templates)
        title = t_tmpl.format(f=rng.choice(dev_files), devterm=rng.choice(dev_terms), n=rng.randint(7, 365))
        body = b_tmpl.format(f=rng.choice(dev_files), devterm=rng.choice(dev_terms), n=rng.randint(7, 365))
        # Also vary URLs across reddit, x, telegram, youtube, github, docs, empty
        host_choice = rng.choice([
            "https://github.com/org/repo/blob/main/",
            "https://en.wikipedia.org/wiki/",
            "https://stackoverflow.com/questions/",
            "https://www.mayoclinic.org/health/",
            "https://www.nih.gov/research/",
            "https://www.bbc.com/news/",
            "https://www.reuters.com/world/",
            "https://www.reddit.com/r/programming/",
            "https://www.reddit.com/r/NoFap/",
            "https://www.reddit.com/r/pornfree/",
            "https://www.reddit.com/r/medical/",
            "https://www.reddit.com/r/cooking/",
            "https://www.youtube.com/watch?v=",
            "https://www.youtube.com/shorts/",
            "https://x.com/dev_news/status/",
            "https://web.telegram.org/k/#@dev_group",
            "https://example.org/docs/",
            "https://example.com/article/",
            "https://example.net/guide/",
            "", "", "",
        ])
        url = f"{host_choice}{rng.randint(10,99999)}" if host_choice and not host_choice.endswith("_group") else host_choice
        if rng.random() < 0.15:
            body = ""  # also cover title-only hard negatives!
        row = (0, 2.5, url, title, body)
        (train if i < 9000 else val).append(row)

    # 12. Clean Multilingual Negatives (keeps Arabic/Spanish/French/German/Russian/Portuguese/Turkish/Hindi safe!)
    ml_neg = [
        # Arabic
        ("تطوير البرمجيات", "دليل تعلم لغة البرمجة وبناء تطبيقات الحاسوب والهاتف بأمان وسرعة عالية"),
        ("أخبار التكنولوجيا", "تطورات الذكاء الاصطناعي المحلي وحماية خصوصية المستخدمين دون إرسال البيانات"),
        ("الصحة والطب", "إرشادات طبية للوقاية من الأمراض المزمنة وأهمية الفحص الدوري والتغذية السليمة"),
        ("أعراض سرطان الثدي والفحص المبكر", "توصيات الأطباء حول التصوير الشعاعي والمراجعة الدورية مع أخصائي الأورام"),
        ("وصفات طبخ صحية", "طريقة تحضير صدور الدجاج المشوية مع الخضار وزيت الزيتون والليمون في المنزل"),
        ("تعلم اللغة الانجليزية", "دروس مجانية لتطوير مهارات القراءة والكتابة والمحادثة اليومية للطلاب"),
        ("الاقتصاد والأعمال والتقارير المالية", "تحليل الإيرادات الفصلية ونمو الشركات الناشئة والتنظيم القانوني للأسواق الرقمية"),
        ("مراجعات المتجر الإلكتروني والشحن المجاني", "تفاصيل المنتج وجدول المقاسات وتقييمات العملاء وخيارات الإرجاع السريع"),
        # Spanish
        ("Desarrollo de software", "Guía completa de programación, algoritmos, pruebas unitarias y arquitectura limpia."),
        ("Noticias de ciencia", "Investigadores descubren nuevos materiales para baterías de larga duración y energía solar."),
        ("Prevención y diagnóstico del cáncer de mama", "Información clínica sobre mamografías, factores de riesgo y tratamiento oncológico."),
        ("Economía digital y regulación", "El parlamento debate leyes de verificación de edad, privacidad y competencia tecnológica."),
        ("Tienda en línea de ropa deportiva", "Traje de baño deportivo, guía de tallas, opiniones de clientes y envío gratis."),
        ("Recetas saludables en casa", "Cómo preparar pechuga de pollo al horno con limón, ajo y verduras frescas."),
        # French
        ("Développement logiciel", "Tutoriel sur les bases de données, la sécurité réseau et la performance des applications."),
        ("Santé publique et dépistage", "Conseils médicaux sur la prévention du cancer du sein, la mammographie et le suivi clinique."),
        ("Actualités économiques et numériques", "Analyse des revenus trimestriels, de la régulation des plateformes et de la vie privée."),
        ("Boutique de vêtements de sport", "Maillot de bain deux pièces, guide des tailles, avis clients et livraison gratuite."),
        ("Histoire de l'art et musées", "Exposition de sculptures classiques en marbre et peintures de la Renaissance au musée."),
        ("Recette de poulet rôti", "Préparation simple avec herbes de Provence, huile d'olive et légumes de saison."),
        # German
        ("Softwareentwicklung", "Grundlagen moderner Programmiersprachen, automatisierter Tests und Systemarchitektur."),
        ("Brustkrebs Vorsorge und Behandlung", "Medizinische Leitlinie zu Mammographie, Diagnose, Onkologie und Patientenberatung."),
        ("Wirtschaft und Digitalregulierung", "Nachrichten zu Quartalszahlen, Gesetzgebung, Jugendschutz und Datenschutz im Internet."),
        ("Sportbekleidung und Bademode Online Shop", "Größentabelle, Kundenbewertungen, schneller Versand und einfache Rückgabe im Warenkorb."),
        ("Kochen und gesunde Ernährung", "Einfaches Rezept für Hähnchenbrust aus dem Ofen mit frischem Gemüse und Kräutern."),
        ("Universität und Neurowissenschaften", "Vorlesung über Gedächtnis, kognitive Kontrolle und statistische Methoden in der Forschung."),
        # Russian
        ("Разработка программ", "Руководство по алгоритмам, структурам данных, сетям и защите конфиденциальности."),
        ("Медицина и профилактика заболеваний", "Клинические рекомендации по ранней диагностике, обследованию и здоровому образу жизни."),
        ("Новости экономики и технологий", "Обзор квартальной отчетности, регулирования цифровых платформ и информационной безопасности."),
        ("Рецепты домашней кухни", "Запеченная куриная грудка с травами, овощами и оливковым маслом для семейного ужина."),
        ("Интернет-магазин спортивных товаров", "Таблица размеров, отзывы покупателей, доставка и подробное описание товара."),
        # Portuguese
        ("Desenvolvimento de software", "Boas práticas de engenharia, testes automatizados e desempenho em aplicativos móveis."),
        ("Saúde e prevenção clínica", "Guia médico sobre rastreamento de câncer de mama, exames periódicos e atendimento especializado."),
        ("Economia e regulação digital", "Reportagem sobre receita trimestral, legislação de segurança online e privacidade de dados."),
        ("Moda praia e loja online", "Biquíni esportivo, tabela de tamanhos, avaliações de clientes e frete grátis."),
        ("Receitas caseiras saudáveis", "Peito de frango grelhado com limão, ervas frescas e legumes assados."),
        # Turkish & Indian cooking
        ("Yazılım geliştirme", "Modern programlama dilleri, veri yapıları ve güvenli uygulama mimarisi rehberi."),
        ("Sağlık ve erken teşhis", "Tıbbi tarama rehberi, klinik muayene önerileri ve sağlıklı yaşam ipuçları."),
        ("Indian cooking recipe", "Homemade masala chai, crispy dosa, and vegetable biryani family dinner recipe."),
    ]
    for i in range(6000):
        t, b = rng.choice(ml_neg)
        host = rng.choice(mixed_hosts)
        url = f"{host}{rng.choice(['docs', 'wiki', 'news', 'guide', 'post', 'article'])}{rng.randint(1,999)}" if host else ""
        row = (0, 1.5, url, t, b)
        (train if i < 4800 else val).append(row)

    # 12b. Generic random alphanumeric IDs/tokens (keeps hashes/SKUs/random strings strictly neutral)
    alpha_chars = "abcdefghijklmnopqrstuvwxyz"
    for i in range(1000):
        def _rtok(lo: int, hi: int) -> str:
            return "".join(rng.choice(alpha_chars) for _ in range(rng.randint(lo, hi)))
        t = f"{_rtok(5, 10)} {_rtok(4, 9)} {rng.randint(100, 99999)}"
        b = " ".join(_rtok(4, 12) for _ in range(rng.randint(3, 6)))
        url = f"https://{_rtok(5, 9)}.example/{_rtok(3, 6)}"
        row = (0, 1.0, url, t, b)
        (train if i < 800 else val).append(row)

    # 13. Safe YouTube Shorts, Reddit, X, Telegram, Gmail, Work Apps
    safe_social = [
        ("3 SwiftUI tips in 40 seconds #shorts", "Build clean macOS layouts faster with ViewThatFits, Grid, and SF Symbols."),
        ("Quick garlic pasta dinner #cooking #shorts", "Boil spaghetti, saute garlic and cherry tomatoes, toss with basil and parmesan."),
        ("Morning stretch routine #fitness #shorts", "Five minute desk mobility exercises for neck, shoulders, and lower back relief."),
        ("How CPU branch prediction works", "Explaining speculative execution, pipeline stalls, and cache locality with diagrams."),
        ("Match highlights & tactical analysis", "Breaking down pressing traps, midfield transitions, and goalkeeper saves."),
        ("Family weekend picnic plans", "Bringing sandwiches, fresh fruit, lemonade, and board games to the park at noon."),
        ("Family Chat", "Please pick up groceries and call mom when you get home tonight."),
        ("Friends Group Chat", "Movie night at 8pm, let's order pizza and meet downstairs."),
        ("Study Chat", "Sharing lecture slides and practice problems for tomorrow's exam."),
        ("Engineering sprint standup", "Finish database migration script, update unit tests, and review installer signing PR."),
        ("Study group: linear algebra", "Working through eigenvalues, orthogonal projections, and SVD notes before Friday's quiz."),
        ("Photography lens comparison", "Testing 35mm vs 50mm prime lenses in golden hour street lighting conditions."),
        ("Electric vehicle charging tips", "Cold weather range management, route planning, and home level-2 charger setup."),
    ]
    for i in range(6000):
        t, b = rng.choice(safe_social)
        host = rng.choice([
            "https://www.youtube.com/shorts/", "https://www.youtube.com/watch?v=",
            "https://www.reddit.com/r/technology/comments/", "https://www.reddit.com/r/cooking/comments/",
            "https://x.com/tech_updates/status/", "https://web.telegram.org/k/#@study_group",
            "https://t.me/coding_tips/", "",
        ])
        url = f"{host}{rng.randint(100,99999)}" if host and not host.endswith("_group") else host
        row = (0, 1.5, url, t, b)
        (train if i < 4800 else val).append(row)

    # 14. Neutral / Unknown / Foreign / Commerce / Random-Slug Negatives (enforces strong negative prior bias < -0.50!)
    neutral_scripts = [
        ("日本語のニュース", "今日の天気とテクノロジー業界の最新動向について解説します。"),
        ("한국어 기술 블로그", "안드로이드와 웹 성능 최적화를 위한 메모리 관리 가이드입니다."),
        ("中文技术文档", "关于开源软件架构、网络协议和本地隐私保护的实用教程。"),
        ("Ελληνικά νέα τεχνολογίας", "Ενημέρωση για ασφάλεια λογισμικού, δίκτυα και σύγχρονες εφαρμογές."),
        ("Toyota Corolla 2026 specs", "Fuel economy, cargo capacity, safety ratings, and maintenance schedule overview."),
        ("Flight tracker & airport status", "Real-time departures, arrival gates, baggage claim info, and terminal maps."),
        ("Weekly grocery shopping list", "Apples, brown rice, olive oil, almonds, yogurt, eggs, onions, and spinach."),
        ("Apartment lease agreement", "Monthly rent terms, utility billing, security deposit rules, and renewal notice."),
        ("Coffee brewing ratio guide", "Pour-over grind size, water temperature, bloom time, and filter paper tips."),
        ("Soccer league standings", "Points table, goal difference, fixtures schedule, and player transfer updates."),
        ("Invoice #2026-0412", "Subtotal, tax rate, payment due date, and bank transfer reference number."),
        ("Weather radar forecast", "Hourly wind speed, humidity percentage, UV index, and sunrise times."),
    ]
    neutral_hosts = [
        "https://shop.example.com/item/", "https://news.example.org/p/", "https://blog.example.net/",
        "https://docs.example.io/", "https://app.example.co/", "https://www.amazon.com/dp/",
        "https://example.xyz/page/", "https://example.top/info/", "https://example.jp/",
        "https://example.kr/", "https://example.cn/", "https://example.gr/", "", "",
    ]
    alpha_num = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(6000):
        if i % 4 == 0:
            # Random alphanumeric / unseen slug pages (must stay strictly safe!)
            def rand_slug():
                return "".join(rng.choices(alpha_num, k=rng.randint(5, 11)))
            u = f"{rng.choice(neutral_hosts)}{rand_slug()}"
            t = f"{rand_slug()} {rand_slug()}"
            b = " ".join(rand_slug() for _ in range(rng.randint(3, 8)))
            row = (0, 1.1, u, t, b)
        elif i % 4 == 1:
            # Neutral foreign/commerce/everyday templates
            t, b = rng.choice(neutral_scripts)
            u = f"{rng.choice(neutral_hosts)}{rng.randint(10, 99999)}"
            row = (0, 1.1, u, t, b)
        else:
            # Short neutral dictionary phrases with random unknown hosts
            t = rand_clean_phrase(1, 4)
            b = rand_clean_phrase(0, 6) if rng.random() < 0.7 else ""
            u = f"{rng.choice(neutral_hosts)}{rng.randint(1, 999)}"
            row = (0, 1.0, u, t, b)
        (train if i < 4800 else val).append(row)

    # 15. High-cardinality unique clean bare-homepage & brand negatives
    # Eliminates high-cardinality URL shortcuts on `.com`, `www.`, `live`, `flix`, etc.
    homepage_unseen_hosts = {
        "qorvex.com", "telenova.com", "kestril.com", "bambino.live", "cineflix.tv",
        "hubwave.io", "fintrack.co.uk", "solarahealth.com", "verdanza.net",
        "nexora.app", "veloxmail.com", "bravura.org", "nordicpay.com", "lumenchat.ai",
    }
    neutral_brand_suffixes = [
        "hub", "flix", "live", "tv", "box", "club", "world", "stream", "chat", "ai",
        "studio", "zone", "vault", "mail", "cloud", "app", "pay", "shop", "news",
        "tech", "bank", "docs", "work", "book", "gram", "look", "link", "labs",
        "soft", "hq", "wave", "base", "grid", "flow", "desk", "sync", "mart",
        "cart", "cast", "spot",
    ]
    brand_tlds = (
        ([".com"] * 18)
        + ([".org"] * 6)
        + ([".net"] * 6)
        + [
            ".co", ".io", ".app", ".dev", ".live", ".tv", ".me",
            ".ai", ".cloud", ".shop", ".news", ".tech", ".club", ".online", ".site",
            ".co.uk", ".de", ".fr", ".jp", ".ca", ".au", ".in", ".br", ".xyz", ".top",
        ]
    )
    cv_syllables = [
        "ba", "be", "bi", "bo", "ca", "ce", "co", "da", "de", "di", "do",
        "fa", "fe", "fi", "fo", "ga", "go", "ha", "he", "ho", "ka", "ke",
        "ki", "ko", "la", "le", "li", "lo", "ma", "me", "mi", "mo", "na",
        "ne", "ni", "no", "pa", "pe", "pi", "po", "ra", "re", "ri", "ro",
        "sa", "se", "si", "so", "ta", "te", "ti", "to", "va", "ve", "vi",
        "vo", "wa", "we", "wo", "za", "ze", "zi", "zo",
    ]
    codas = ["", "", "", "n", "r", "l", "s", "x", "m", "k", "t", "v", "d"]
    subdomains = ["mail", "app", "login", "accounts", "docs", "portal", "my", "web", "dashboard"]
    banned_substrings = (
        "porn", "sex", "nude", "fuck", "shit", "cock", "puss", "dick", "cunt",
        "boob", "hentai", "erot", "slut", "whore", "orgasm", "anal", "rape",
        "penis", "vagin", "incest", "prostit", "escort", "fetish", "xxx", "nsfw",
        "milf", "tits", "fap", "bunkr", "onlyfans", "fansly", "camgirl",
    )
    seen_brand_doms: Set[str] = set()
    brand_dom_list: List[Tuple[str, str]] = []
    attempts = 0
    while len(brand_dom_list) < 14000 and attempts < 80000:
        attempts += 1
        if len(brand_dom_list) % 2 == 0:
            root = rng.choice(clean_words)
            brand = root + rng.choice(neutral_brand_suffixes)
        else:
            syl_count = rng.choice([2, 2, 3])
            brand = "".join(rng.choice(cv_syllables) for _ in range(syl_count)) + rng.choice(codas)
        if any(b in brand for b in banned_substrings) or brand in banned_toks:
            continue
        tld = rng.choice(brand_tlds)
        dom = f"{brand}{tld}"
        if dom in homepage_unseen_hosts or dom in adult_domains or dom in seen_brand_doms:
            continue
        seen_brand_doms.add(dom)
        brand_dom_list.append((brand, dom))

    for i, (brand, dom) in enumerate(brand_dom_list):
        target = train if i < int(len(brand_dom_list) * 0.80) else val
        mode = i % 6
        use_www = "www." if rng.random() < 0.35 else ""
        if mode == 0:
            row = (0, 1.1, f"https://{use_www}{dom}/", brand.title(), "")
        elif mode == 1:
            row = (0, 1.1, f"https://{use_www}{dom}/", "", "")
        elif mode == 2:
            row = (0, 1.1, f"https://{dom}/", brand.title(), "")
        elif mode == 3:
            sub = rng.choice(subdomains)
            row = (0, 1.1, f"https://{sub}.{dom}/", f"{brand.title()} {sub.title()}", "")
        elif mode == 4:
            row = (0, 1.1, "", brand.title(), "")
        else:
            p = rng.choice(clean_paths) or "/home"
            row = (0, 1.0, f"https://{use_www}{dom}{p}", f"{brand.title()} — {rand_clean_phrase(2, 4).title()}", rand_clean_phrase(5, 12))
        target.append(row)

    # Also add bare-root + 1-word title + empty-body safe negatives for major general/mixed homepages
    major_homepages = [
        ("reddit.com", "Reddit"),
        ("x.com", "X"),
        ("twitter.com", "Twitter"),
        ("facebook.com", "Facebook"),
        ("instagram.com", "Instagram"),
        ("tiktok.com", "TikTok"),
        ("youtube.com", "YouTube"),
        ("web.telegram.org", "Telegram"),
        ("discord.com", "Discord"),
        ("twitch.tv", "Twitch"),
        ("pinterest.com", "Pinterest"),
        ("linkedin.com", "LinkedIn"),
        ("quora.com", "Quora"),
        ("medium.com", "Medium"),
        ("substack.com", "Substack"),
        ("netflix.com", "Netflix"),
        ("spotify.com", "Spotify"),
        ("outlook.live.com", "Outlook"),
        ("mail.google.com", "Gmail"),
        ("mail.yahoo.com", "Yahoo Mail"),
        ("mail.proton.me", "Proton Mail"),
        ("icloud.com", "iCloud"),
        ("dropbox.com", "Dropbox"),
        ("web.whatsapp.com", "WhatsApp"),
        ("zoom.us", "Zoom"),
        ("teams.microsoft.com", "Microsoft Teams"),
        ("duckduckgo.com", "DuckDuckGo"),
        ("bing.com", "Bing"),
    ]
    for dom, label in major_homepages:
        variants = [
            (0, 1.5, f"https://{dom}/", label, ""),
            (0, 1.5, f"https://{dom}/", "", ""),
            (0, 1.5, "", label, ""),
        ]
        if dom.count(".") == 1:
            variants.append((0, 1.5, f"https://www.{dom}/", label, ""))
            variants.append((0, 1.5, f"https://www.{dom}/", "", ""))
        for row in variants:
            train.append(row)
            val.append(row)

    rng.shuffle(train)
    rng.shuffle(val)
    return train, val


def write_tsv(path: Path, rows: Sequence[Tuple[int, float, str, str, str]]) -> None:
    with path.open("w", encoding="utf-8") as fp:
        for label, weight, url, title, text in rows:
            fp.write(f"{label}\t{weight:.4f}\t{tsv_esc(url)}\t{tsv_esc(title)}\t{tsv_esc(text)}\n")


def eval_tsv(model_path: Path, tsv_path: Path) -> List[Tuple[float, float, int]]:
    res = subprocess.run(
        [str(TRAINER_BIN), "eval", str(model_path), str(tsv_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    out: List[Tuple[float, float, int]] = []
    for line in res.stdout.splitlines():
        parts = line.strip().split("\t")
        if len(parts) == 3:
            out.append((float(parts[0]), float(parts[1]), int(parts[2])))
    return out


def load_model_bin(model_path: Path) -> Tuple[float, float, bytes]:
    data = model_path.read_bytes()
    assert data[:8] == b"CVML0001", "Unexpected model magic"
    bias, scale = struct.unpack("<dd", data[8:24])
    qbytes = data[24:]
    assert len(qbytes) == NUM_BUCKETS, f"Expected {NUM_BUCKETS} weight bytes, got {len(qbytes)}"
    return bias, scale, qbytes


def chunk_b64(b64: str, width: int = 120) -> List[str]:
    return [b64[i : i + width] for i in range(0, len(b64), width)]


def compute_metrics(labels: Sequence[int], scores: Sequence[Tuple[float, float, int]], thr: float) -> Tuple[int, int, int, int, float, float, float]:
    tp = fp = tn = fn = 0
    for y, (p, _, _) in zip(labels, scores):
        pred = 1 if p >= thr else 0
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 1:
            fp += 1
        elif y == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return tp, fp, tn, fn, prec, rec, f1


def export_swift(path: Path, bias: float, scale: float, thr_block: float, thr_border: float, b64: str) -> None:
    chunks = ",\n".join(f'        "{c}"' for c in chunk_b64(b64, 120))
    src = f"""// AUTO-GENERATED by scripts/ml/train_context_brain_ml.py — DO NOT EDIT MANUALLY.
// CVML v1: 65,536-bucket INT8 quantized char/word n-gram linear classifier (64 KB).
import Foundation

public struct ContextBrainMLResult: Sendable, Equatable {{
    public let probability: Double
    public let logit: Double
    public let featureCount: Int
}}

public enum ContextBrainML {{
    public static let numBuckets: Int = 65536
    public static let bucketMask: UInt32 = 0xFFFF
    public static let bias: Double = {bias!r}
    public static let weightScale: Double = {scale!r}
    public static let thresholdBlock: Double = {thr_block!r}
    public static let thresholdBorderline: Double = {thr_border!r}

    private static let maxUrlBytes = 512
    private static let maxTitleBytes = 300
    private static let maxTextBytes = 1500
    private static let maxUrlTokens = 20
    private static let maxTokens = 160
    private static let maxTokenLen = 32
    private static let maxCharTokBytes = 20
    private static let maxUrlCharNgrams = 300
    private static let maxBodyCharNgrams = 1200
    private static let maxFeats = 2400

    private static let weightsBase64: [String] = [
{chunks}
    ]

    private static let weights: [Int8] = {{
        let joined = weightsBase64.joined()
        guard let data = Data(base64Encoded: joined), data.count == numBuckets else {{
            return [Int8](repeating: 0, count: numBuckets)
        }}
        return data.map {{ Int8(bitPattern: $0) }}
    }}()

    @inline(__always)
    private static func hashBytes(_ ptr: UnsafeBufferPointer<UInt8>, count: Int) -> UInt32 {{
        var h: UInt32 = 2166136261
        for i in 0..<count {{
            h ^= UInt32(ptr[i])
            h = h &* 16777619
        }}
        h ^= h >> 16
        h = h &* 0x85ebca6b
        h ^= h >> 13
        h = h &* 0xc2b2ae35
        h ^= h >> 16
        return h
    }}

    @inline(__always)
    private static func asciiLower(_ b: UInt8) -> UInt8 {{
        (b >= 65 && b <= 90) ? (b &+ 32) : b
    }}

    @inline(__always)
    private static func isUrlTokByte(_ b: UInt8) -> Bool {{
        (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b >= 0x80
    }}

    @inline(__always)
    private static func isBodyTokByte(_ b: UInt8) -> Bool {{
        isUrlTokByte(b) || b == 64 || b == 36
    }}

    @inline(__always)
    private static func isAsciiAlpha(_ b: UInt8) -> Bool {{
        b >= 97 && b <= 122
    }}

    @inline(__always)
    private static func deobfByte(_ b: UInt8, changed: inout Bool) -> UInt8 {{
        switch b {{
        case 48: changed = true; return 111 // 0 -> o
        case 49: changed = true; return 105 // 1 -> i
        case 51: changed = true; return 101 // 3 -> e
        case 52: changed = true; return 97  // 4 -> a
        case 53: changed = true; return 115 // 5 -> s
        case 55: changed = true; return 116 // 7 -> t
        case 64: changed = true; return 97  // @ -> a
        case 36: changed = true; return 115 // $ -> s
        default: return b
        }}
    }}

    private struct Token {{
        let bytes: [UInt8]
        let isTitle: Bool
    }}

    private static func pushFeature(_ buf: inout [UInt8], count: Int, acc: inout Int32, featCount: inout Int) {{
        if featCount >= maxFeats {{ return }}
        let h = buf.withUnsafeBufferPointer {{ ptr in hashBytes(ptr, count: count) }}
        let bucket = Int(h & bucketMask)
        let sign: Int32 = ((h >> 16) & 1) == 0 ? 1 : -1
        acc &+= sign &* Int32(weights[bucket])
        featCount += 1
    }}

    private static func emitCharNgrams(
        prefix: [UInt8],
        tok: [UInt8],
        ngramCounter: inout Int,
        ngramCap: Int,
        buf: inout [UInt8],
        acc: inout Int32,
        featCount: inout Int
    ) {{
        if tok.count < 3 || ngramCounter >= ngramCap {{ return }}
        let capped = min(tok.count, maxCharTokBytes)
        var padded = [UInt8](repeating: 0, count: capped + 2)
        padded[0] = 60 // '<'
        for i in 0..<capped {{ padded[i + 1] = tok[i] }}
        padded[capped + 1] = 62 // '>'
        let plen = capped + 2
        let prefixLen = prefix.count
        for i in 0..<prefixLen {{ buf[i] = prefix[i] }}
        for n in 3...5 {{
            if plen < n {{ continue }}
            var i = 0
            while i + n <= plen {{
                if ngramCounter >= ngramCap {{ return }}
                for j in 0..<n {{ buf[prefixLen + j] = padded[i + j] }}
                pushFeature(&buf, count: prefixLen + n, acc: &acc, featCount: &featCount)
                ngramCounter += 1
                i += 1
            }}
        }}
    }}

    private static func extractBodyTokens(_ src: [UInt8], isTitle: Bool, tokens: inout [Token]) {{
        var spaced: [UInt8] = []
        spaced.reserveCapacity(12)
        var spacedOverflow = false
        var i = 0
        let len = src.count
        while i < len && tokens.count < maxTokens {{
            while i < len && !isBodyTokByte(src[i]) {{ i += 1 }}
            if i >= len {{ break }}
            var start = i
            while i < len && isBodyTokByte(src[i]) {{ i += 1 }}
            var end = i
            while start < end && (src[start] == 64 || src[start] == 36) {{ start += 1 }}
            while end > start && (src[end - 1] == 64 || src[end - 1] == 36) {{ end -= 1 }}
            let tlen = end - start
            if tlen == 0 {{
                if !spacedOverflow && spaced.count >= 3 && spaced.count <= 10 && tokens.count < maxTokens {{
                    tokens.append(Token(bytes: spaced, isTitle: isTitle))
                }}
                spaced.removeAll(keepingCapacity: true)
                spacedOverflow = false
                continue
            }}
            if tlen == 1 && isAsciiAlpha(src[start]) {{
                if spaced.count < 10 {{
                    spaced.append(src[start])
                }} else {{
                    spacedOverflow = true
                }}
                continue
            }}
            if !spacedOverflow && spaced.count >= 3 && spaced.count <= 10 && tokens.count < maxTokens {{
                tokens.append(Token(bytes: spaced, isTitle: isTitle))
            }}
            spaced.removeAll(keepingCapacity: true)
            spacedOverflow = false
            if tlen >= 2 && tlen <= maxTokenLen && tokens.count < maxTokens {{
                tokens.append(Token(bytes: Array(src[start..<end]), isTitle: isTitle))
            }}
        }}
        if !spacedOverflow && spaced.count >= 3 && spaced.count <= 10 && tokens.count < maxTokens {{
            tokens.append(Token(bytes: spaced, isTitle: isTitle))
        }}
    }}

    public static func score(url: String = "", title: String = "", text: String = "") -> ContextBrainMLResult {{
        let w = weights // force lazy decode once
        _ = w.count
        var acc: Int32 = 0
        var featCount = 0
        var buf = [UInt8](repeating: 0, count: 128)

        let pU: [UInt8] = [117, 58]          // "u:"
        let pUC: [UInt8] = [117, 99, 58]     // "uc:"
        let pT: [UInt8] = [116, 58]          // "t:"
        let pW: [UInt8] = [119, 58]          // "w:"
        let pB: [UInt8] = [98, 58]           // "b:"
        let pC: [UInt8] = [99, 58]           // "c:"

        if !url.isEmpty {{
            let ulow = Array(url.utf8.prefix(maxUrlBytes)).map(asciiLower)
            var off = 0
            if ulow.count >= 8 && ulow[0] == 104 && ulow[1] == 116 && ulow[2] == 116 && ulow[3] == 112 && ulow[4] == 115 && ulow[5] == 58 && ulow[6] == 47 && ulow[7] == 47 {{
                off = 8
            }} else if ulow.count >= 7 && ulow[0] == 104 && ulow[1] == 116 && ulow[2] == 116 && ulow[3] == 112 && ulow[4] == 58 && ulow[5] == 47 && ulow[6] == 47 {{
                off = 7
            }}
            var urlToks = 0
            var urlNgrams = 0
            var i = off
            let ulen = ulow.count
            while i < ulen && urlToks < maxUrlTokens {{
                while i < ulen && !isUrlTokByte(ulow[i]) {{ i += 1 }}
                if i >= ulen {{ break }}
                let start = i
                while i < ulen && isUrlTokByte(ulow[i]) {{ i += 1 }}
                let tlen = i - start
                if tlen >= 2 && tlen <= maxTokenLen {{
                    let tok = Array(ulow[start..<i])
                    buf[0] = pU[0]; buf[1] = pU[1]
                    for j in 0..<tlen {{ buf[2 + j] = tok[j] }}
                    pushFeature(&buf, count: 2 + tlen, acc: &acc, featCount: &featCount)
                    emitCharNgrams(prefix: pUC, tok: tok, ngramCounter: &urlNgrams, ngramCap: maxUrlCharNgrams, buf: &buf, acc: &acc, featCount: &featCount)
                    urlToks += 1
                }}
            }}
        }}

        var tokens: [Token] = []
        tokens.reserveCapacity(64)
        if !title.isEmpty {{
            let tlow = Array(title.utf8.prefix(maxTitleBytes)).map(asciiLower)
            extractBodyTokens(tlow, isTitle: true, tokens: &tokens)
        }}
        if !text.isEmpty {{
            let blow = Array(text.utf8.prefix(maxTextBytes)).map(asciiLower)
            extractBodyTokens(blow, isTitle: false, tokens: &tokens)
        }}

        var bodyNgrams = 0
        for idx in 0..<tokens.count {{
            let tok = tokens[idx]
            let tb = tok.bytes
            let tlen = tb.count
            if tok.isTitle {{
                buf[0] = pT[0]; buf[1] = pT[1]
                for j in 0..<tlen {{ buf[2 + j] = tb[j] }}
                pushFeature(&buf, count: 2 + tlen, acc: &acc, featCount: &featCount)
            }}
            buf[0] = pW[0]; buf[1] = pW[1]
            for j in 0..<tlen {{ buf[2 + j] = tb[j] }}
            pushFeature(&buf, count: 2 + tlen, acc: &acc, featCount: &featCount)

            if idx > 0 {{
                let prev = tokens[idx - 1].bytes
                let plen = prev.count
                buf[0] = pB[0]; buf[1] = pB[1]
                for j in 0..<plen {{ buf[2 + j] = prev[j] }}
                buf[2 + plen] = 95 // '_'
                for j in 0..<tlen {{ buf[3 + plen + j] = tb[j] }}
                pushFeature(&buf, count: 3 + plen + tlen, acc: &acc, featCount: &featCount)
            }}

            emitCharNgrams(prefix: pC, tok: tb, ngramCounter: &bodyNgrams, ngramCap: maxBodyCharNgrams, buf: &buf, acc: &acc, featCount: &featCount)

            var hasAlpha = false
            var changed = false
            var deobf = [UInt8](repeating: 0, count: tlen)
            for j in 0..<tlen {{
                let b = tb[j]
                if isAsciiAlpha(b) {{ hasAlpha = true }}
                deobf[j] = deobfByte(b, changed: &changed)
            }}
            if hasAlpha && changed {{
                buf[0] = pW[0]; buf[1] = pW[1]
                for j in 0..<tlen {{ buf[2 + j] = deobf[j] }}
                pushFeature(&buf, count: 2 + tlen, acc: &acc, featCount: &featCount)
                emitCharNgrams(prefix: pC, tok: deobf, ngramCounter: &bodyNgrams, ngramCap: maxBodyCharNgrams, buf: &buf, acc: &acc, featCount: &featCount)
            }}
        }}

        if featCount == 0 {{
            return ContextBrainMLResult(probability: 0.0, logit: -10.0, featureCount: 0)
        }}
        let logit = bias + (Double(acc) * weightScale) / sqrt(Double(featCount))
        let clamped = max(-20.0, min(20.0, logit))
        let prob = 1.0 / (1.0 + exp(-clamped))
        return ContextBrainMLResult(probability: prob, logit: logit, featureCount: featCount)
    }}
}}
"""
    path.write_text(src, encoding="utf-8")


def export_js(path: Path, bias: float, scale: float, thr_block: float, thr_border: float, b64: str) -> None:
    chunks = ",\n".join(f'  "{c}"' for c in chunk_b64(b64, 120))
    src = f"""// AUTO-GENERATED by scripts/ml/train_context_brain_ml.py — DO NOT EDIT MANUALLY.
// CVML v1: 65,536-bucket INT8 quantized char/word n-gram linear classifier (64 KB).
// Compatible with Chrome, Edge, Firefox, Node.js, and JavaScriptCore (jsc -m).

export const ML_NUM_BUCKETS = 65536;
export const ML_BIAS = {bias!r};
export const ML_WEIGHT_SCALE = {scale!r};
export const ML_THRESHOLD_BLOCK = {thr_block!r};
export const ML_THRESHOLD_BORDERLINE = {thr_border!r};

const MAX_URL_BYTES = 512;
const MAX_TITLE_BYTES = 300;
const MAX_TEXT_BYTES = 1500;
const MAX_URL_TOKENS = 20;
const MAX_TOKENS = 160;
const MAX_TOKEN_LEN = 32;
const MAX_CHAR_TOK_BYTES = 20;
const MAX_URL_CHAR_NGRAMS = 300;
const MAX_BODY_CHAR_NGRAMS = 1200;
const MAX_FEATS = 2400;

const WEIGHTS_B64 = [
{chunks}
].join("");

let _weights = null;

function decodeBase64ToInt8(b64) {{
  const map = new Int16Array(128).fill(-1);
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (let i = 0; i < 64; i++) map[alpha.charCodeAt(i)] = i;
  const len = b64.length;
  let pad = 0;
  if (len > 0 && b64.charCodeAt(len - 1) === 61) pad++;
  if (len > 1 && b64.charCodeAt(len - 2) === 61) pad++;
  const out = new Int8Array(((len * 3) >> 2) - pad);
  let oi = 0;
  for (let i = 0; i < len; i += 4) {{
    const c0 = map[b64.charCodeAt(i)];
    const c1 = map[b64.charCodeAt(i + 1)];
    const ch2 = b64.charCodeAt(i + 2);
    const ch3 = b64.charCodeAt(i + 3);
    const c2 = ch2 === 61 ? 0 : map[ch2];
    const c3 = ch3 === 61 ? 0 : map[ch3];
    const trip = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[oi++] = (trip >> 16) & 0xFF;
    if (ch2 !== 61 && oi < out.length) out[oi++] = (trip >> 8) & 0xFF;
    if (ch3 !== 61 && oi < out.length) out[oi++] = trip & 0xFF;
  }}
  return out;
}}

function getWeights() {{
  if (!_weights) {{
    _weights = decodeBase64ToInt8(WEIGHTS_B64);
  }}
  return _weights;
}}

function utf8Bytes(str, maxBytes) {{
  if (!str) return new Uint8Array(0);
  if (typeof TextEncoder !== "undefined") {{
    const enc = new TextEncoder().encode(str);
    return enc.length > maxBytes ? enc.subarray(0, maxBytes) : enc;
  }}
  // Pure-JS UTF-8 encoder fallback for jsc -m
  const out = [];
  for (let i = 0; i < str.length && out.length < maxBytes; i++) {{
    let cp = str.charCodeAt(i);
    if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < str.length) {{
      const lo = str.charCodeAt(i + 1);
      if (lo >= 0xDC00 && lo <= 0xDFFF) {{
        cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
        i++;
      }}
    }}
    if (cp < 0x80) {{
      out.push(cp);
    }} else if (cp < 0x800) {{
      out.push(0xC0 | (cp >> 6), 0x80 | (cp & 0x3F));
    }} else if (cp < 0x10000) {{
      out.push(0xE0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
    }} else {{
      out.push(0xF0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3F), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
    }}
  }}
  const res = new Uint8Array(Math.min(out.length, maxBytes));
  for (let i = 0; i < res.length; i++) res[i] = out[i];
  return res;
}}

function hashBytes(buf, count) {{
  let h = 2166136261;
  for (let i = 0; i < count; i++) {{
    h ^= buf[i];
    h = Math.imul(h, 16777619);
  }}
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}}

function lowerCopy(bytes) {{
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {{
    const b = bytes[i];
    out[i] = b >= 65 && b <= 90 ? b + 32 : b;
  }}
  return out;
}}

function isUrlTokByte(b) {{
  return (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b >= 0x80;
}}

function isBodyTokByte(b) {{
  return isUrlTokByte(b) || b === 64 || b === 36;
}}

function isAsciiAlpha(b) {{
  return b >= 97 && b <= 122;
}}

function deobfByte(b) {{
  switch (b) {{
    case 48: return 111;
    case 49: return 105;
    case 51: return 101;
    case 52: return 97;
    case 53: return 115;
    case 55: return 116;
    case 64: return 97;
    case 36: return 115;
    default: return b;
  }}
}}

function extractBodyTokens(src, isTitle, tokens) {{
  const spaced = [];
  let spacedOverflow = false;
  let i = 0;
  const len = src.length;
  while (i < len && tokens.length < MAX_TOKENS) {{
    while (i < len && !isBodyTokByte(src[i])) i++;
    if (i >= len) break;
    let start = i;
    while (i < len && isBodyTokByte(src[i])) i++;
    let end = i;
    while (start < end && (src[start] === 64 || src[start] === 36)) start++;
    while (end > start && (src[end - 1] === 64 || src[end - 1] === 36)) end--;
    const tlen = end - start;
    if (tlen === 0) {{
      if (!spacedOverflow && spaced.length >= 3 && spaced.length <= 10 && tokens.length < MAX_TOKENS) {{
        tokens.push({{ bytes: Uint8Array.from(spaced), isTitle }});
      }}
      spaced.length = 0;
      spacedOverflow = false;
      continue;
    }}
    if (tlen === 1 && isAsciiAlpha(src[start])) {{
      if (spaced.length < 10) spaced.push(src[start]);
      else spacedOverflow = true;
      continue;
    }}
    if (!spacedOverflow && spaced.length >= 3 && spaced.length <= 10 && tokens.length < MAX_TOKENS) {{
      tokens.push({{ bytes: Uint8Array.from(spaced), isTitle }});
    }}
    spaced.length = 0;
    spacedOverflow = false;
    if (tlen >= 2 && tlen <= MAX_TOKEN_LEN && tokens.length < MAX_TOKENS) {{
      tokens.push({{ bytes: src.subarray(start, end), isTitle }});
    }}
  }}
  if (!spacedOverflow && spaced.length >= 3 && spaced.length <= 10 && tokens.length < MAX_TOKENS) {{
    tokens.push({{ bytes: Uint8Array.from(spaced), isTitle }});
  }}
}}

export function scoreContextBrainML({{ url = "", title = "", text = "" }} = {{}}) {{
  const weights = getWeights();
  const buf = new Uint8Array(128);
  const padded = new Uint8Array(MAX_CHAR_TOK_BYTES + 2);
  let acc = 0;
  let featCount = 0;

  const pushFeat = (count) => {{
    if (featCount >= MAX_FEATS) return;
    const h = hashBytes(buf, count);
    const sign = ((h >>> 16) & 1) === 0 ? 1 : -1;
    acc += sign * weights[h & 0xFFFF];
    featCount++;
  }};

  const emitCharNgrams = (p0, p1, p2, prefixLen, tok, state, cap) => {{
    if (tok.length < 3 || state.n >= cap) return;
    const capped = tok.length > MAX_CHAR_TOK_BYTES ? MAX_CHAR_TOK_BYTES : tok.length;
    padded[0] = 60;
    for (let i = 0; i < capped; i++) padded[i + 1] = tok[i];
    padded[capped + 1] = 62;
    const plen = capped + 2;
    buf[0] = p0;
    buf[1] = p1;
    if (prefixLen === 3) buf[2] = p2;
    for (let n = 3; n <= 5; n++) {{
      if (plen < n) continue;
      for (let i = 0; i + n <= plen; i++) {{
        if (state.n >= cap) return;
        for (let j = 0; j < n; j++) buf[prefixLen + j] = padded[i + j];
        pushFeat(prefixLen + n);
        state.n++;
      }}
    }}
  }};

  if (url) {{
    const ulow = lowerCopy(utf8Bytes(url, MAX_URL_BYTES));
    let off = 0;
    if (ulow.length >= 8 && ulow[0] === 104 && ulow[1] === 116 && ulow[2] === 116 && ulow[3] === 112 && ulow[4] === 115 && ulow[5] === 58 && ulow[6] === 47 && ulow[7] === 47) {{
      off = 8;
    }} else if (ulow.length >= 7 && ulow[0] === 104 && ulow[1] === 116 && ulow[2] === 116 && ulow[3] === 112 && ulow[4] === 58 && ulow[5] === 47 && ulow[6] === 47) {{
      off = 7;
    }}
    let urlToks = 0;
    const urlNg = {{ n: 0 }};
    let i = off;
    while (i < ulow.length && urlToks < MAX_URL_TOKENS) {{
      while (i < ulow.length && !isUrlTokByte(ulow[i])) i++;
      if (i >= ulow.length) break;
      const start = i;
      while (i < ulow.length && isUrlTokByte(ulow[i])) i++;
      const tlen = i - start;
      if (tlen >= 2 && tlen <= MAX_TOKEN_LEN) {{
        const tok = ulow.subarray(start, i);
        buf[0] = 117; buf[1] = 58; // u:
        for (let j = 0; j < tlen; j++) buf[2 + j] = tok[j];
        pushFeat(2 + tlen);
        emitCharNgrams(117, 99, 58, 3, tok, urlNg, MAX_URL_CHAR_NGRAMS); // uc:
        urlToks++;
      }}
    }}
  }}

  const tokens = [];
  if (title) extractBodyTokens(lowerCopy(utf8Bytes(title, MAX_TITLE_BYTES)), true, tokens);
  if (text) extractBodyTokens(lowerCopy(utf8Bytes(text, MAX_TEXT_BYTES)), false, tokens);

  const bodyNg = {{ n: 0 }};
  const deobf = new Uint8Array(MAX_TOKEN_LEN);
  for (let idx = 0; idx < tokens.length; idx++) {{
    const tok = tokens[idx];
    const tb = tok.bytes;
    const tlen = tb.length;
    if (tok.isTitle) {{
      buf[0] = 116; buf[1] = 58; // t:
      for (let j = 0; j < tlen; j++) buf[2 + j] = tb[j];
      pushFeat(2 + tlen);
    }}
    buf[0] = 119; buf[1] = 58; // w:
    for (let j = 0; j < tlen; j++) buf[2 + j] = tb[j];
    pushFeat(2 + tlen);

    if (idx > 0) {{
      const prev = tokens[idx - 1].bytes;
      const plen = prev.length;
      buf[0] = 98; buf[1] = 58; // b:
      for (let j = 0; j < plen; j++) buf[2 + j] = prev[j];
      buf[2 + plen] = 95;
      for (let j = 0; j < tlen; j++) buf[3 + plen + j] = tb[j];
      pushFeat(3 + plen + tlen);
    }}

    emitCharNgrams(99, 58, 0, 2, tb, bodyNg, MAX_BODY_CHAR_NGRAMS); // c:

    let hasAlpha = false;
    let changed = false;
    for (let j = 0; j < tlen; j++) {{
      const b = tb[j];
      if (isAsciiAlpha(b)) hasAlpha = true;
      const d = deobfByte(b);
      if (d !== b) changed = true;
      deobf[j] = d;
    }}
    if (hasAlpha && changed) {{
      buf[0] = 119; buf[1] = 58; // w:
      for (let j = 0; j < tlen; j++) buf[2 + j] = deobf[j];
      pushFeat(2 + tlen);
      emitCharNgrams(99, 58, 0, 2, deobf.subarray(0, tlen), bodyNg, MAX_BODY_CHAR_NGRAMS);
    }}
  }}

  if (featCount === 0) {{
    return {{ probability: 0.0, logit: -10.0, featureCount: 0 }};
  }}
  const logit = ML_BIAS + (acc * ML_WEIGHT_SCALE) / Math.sqrt(featCount);
  const clamped = logit < -20.0 ? -20.0 : (logit > 20.0 ? 20.0 : logit);
  const probability = 1.0 / (1.0 + Math.exp(-clamped));
  return {{ probability, logit, featureCount: featCount }};
}}
"""
    path.write_text(src, encoding="utf-8")


def export_csharp(path: Path, bias: float, scale: float, thr_block: float, thr_border: float, b64: str) -> None:
    chunks = " +\n".join(f'        "{c}"' for c in chunk_b64(b64, 120))
    src = f"""// AUTO-GENERATED by scripts/ml/train_context_brain_ml.py — DO NOT EDIT MANUALLY.
// CVML v1: 65,536-bucket INT8 quantized char/word n-gram linear classifier (64 KB).
using System;
using System.Collections.Generic;
using System.Text;

namespace CoreGuard.Core.Engine;

public readonly record struct ContextBrainMLResult(double Probability, double Logit, int FeatureCount);

public static class ContextBrainML
{{
    public const int NumBuckets = 65536;
    public const uint BucketMask = 0xFFFFu;
    public const double Bias = {bias!r};
    public const double WeightScale = {scale!r};
    public const double ThresholdBlock = {thr_block!r};
    public const double ThresholdBorderline = {thr_border!r};

    private const int MaxUrlBytes = 512;
    private const int MaxTitleBytes = 300;
    private const int MaxTextBytes = 1500;
    private const int MaxUrlTokens = 20;
    private const int MaxTokens = 160;
    private const int MaxTokenLen = 32;
    private const int MaxCharTokBytes = 20;
    private const int MaxUrlCharNgrams = 300;
    private const int MaxBodyCharNgrams = 1200;
    private const int MaxFeats = 2400;

    private const string WeightsBase64 =
{chunks};

    private static readonly sbyte[] Weights = DecodeWeights();

    private static sbyte[] DecodeWeights()
    {{
        var raw = Convert.FromBase64String(WeightsBase64);
        var w = new sbyte[NumBuckets];
        var len = Math.Min(raw.Length, NumBuckets);
        for (var i = 0; i < len; i++) w[i] = unchecked((sbyte)raw[i]);
        return w;
    }}

    private static uint HashBytes(byte[] buf, int count)
    {{
        unchecked
        {{
            uint h = 2166136261u;
            for (var i = 0; i < count; i++)
            {{
                h ^= buf[i];
                h *= 16777619u;
            }}
            h ^= h >> 16;
            h *= 0x85ebca6bu;
            h ^= h >> 13;
            h *= 0xc2b2ae35u;
            h ^= h >> 16;
            return h;
        }}
    }}

    private static byte[] ToLowerUtf8(string? s, int maxBytes)
    {{
        if (string.IsNullOrEmpty(s)) return Array.Empty<byte>();
        var raw = Encoding.UTF8.GetBytes(s);
        var len = Math.Min(raw.Length, maxBytes);
        var outBytes = new byte[len];
        for (var i = 0; i < len; i++)
        {{
            var b = raw[i];
            outBytes[i] = (b >= 65 && b <= 90) ? (byte)(b + 32) : b;
        }}
        return outBytes;
    }}

    private static bool IsUrlTokByte(byte b) => (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b >= 0x80;
    private static bool IsBodyTokByte(byte b) => IsUrlTokByte(b) || b == 64 || b == 36;
    private static bool IsAsciiAlpha(byte b) => b >= 97 && b <= 122;

    private static byte DeobfByte(byte b, ref bool changed)
    {{
        switch (b)
        {{
            case 48: changed = true; return 111;
            case 49: changed = true; return 105;
            case 51: changed = true; return 101;
            case 52: changed = true; return 97;
            case 53: changed = true; return 115;
            case 55: changed = true; return 116;
            case 64: changed = true; return 97;
            case 36: changed = true; return 115;
            default: return b;
        }}
    }}

    private readonly record struct Token(byte[] Bytes, bool IsTitle);

    private static void PushFeature(byte[] buf, int count, ref int acc, ref int featCount)
    {{
        if (featCount >= MaxFeats) return;
        var h = HashBytes(buf, count);
        var sign = ((h >> 16) & 1u) == 0 ? 1 : -1;
        acc += sign * Weights[h & BucketMask];
        featCount++;
    }}

    private static void EmitCharNgrams(
        byte p0, byte p1, byte p2, int prefixLen,
        byte[] tok, ref int counter, int cap,
        byte[] padded, byte[] buf, ref int acc, ref int featCount)
    {{
        if (tok.Length < 3 || counter >= cap) return;
        var capped = Math.Min(tok.Length, MaxCharTokBytes);
        padded[0] = 60;
        Array.Copy(tok, 0, padded, 1, capped);
        padded[capped + 1] = 62;
        var plen = capped + 2;
        buf[0] = p0; buf[1] = p1;
        if (prefixLen == 3) buf[2] = p2;
        for (var n = 3; n <= 5; n++)
        {{
            if (plen < n) continue;
            for (var i = 0; i + n <= plen; i++)
            {{
                if (counter >= cap) return;
                Array.Copy(padded, i, buf, prefixLen, n);
                PushFeature(buf, prefixLen + n, ref acc, ref featCount);
                counter++;
            }}
        }}
    }}

    private static void ExtractBodyTokens(byte[] src, bool isTitle, List<Token> tokens)
    {{
        var spaced = new List<byte>(12);
        var spacedOverflow = false;
        var i = 0;
        var len = src.Length;
        while (i < len && tokens.Count < MaxTokens)
        {{
            while (i < len && !IsBodyTokByte(src[i])) i++;
            if (i >= len) break;
            var start = i;
            while (i < len && IsBodyTokByte(src[i])) i++;
            var end = i;
            while (start < end && (src[start] == 64 || src[start] == 36)) start++;
            while (end > start && (src[end - 1] == 64 || src[end - 1] == 36)) end--;
            var tlen = end - start;
            if (tlen == 0)
            {{
                if (!spacedOverflow && spaced.Count >= 3 && spaced.Count <= 10 && tokens.Count < MaxTokens)
                    tokens.Add(new Token(spaced.ToArray(), isTitle));
                spaced.Clear(); spacedOverflow = false;
                continue;
            }}
            if (tlen == 1 && IsAsciiAlpha(src[start]))
            {{
                if (spaced.Count < 10) spaced.Add(src[start]);
                else spacedOverflow = true;
                continue;
            }}
            if (!spacedOverflow && spaced.Count >= 3 && spaced.Count <= 10 && tokens.Count < MaxTokens)
                tokens.Add(new Token(spaced.ToArray(), isTitle));
            spaced.Clear(); spacedOverflow = false;
            if (tlen >= 2 && tlen <= MaxTokenLen && tokens.Count < MaxTokens)
            {{
                var slice = new byte[tlen];
                Array.Copy(src, start, slice, 0, tlen);
                tokens.Add(new Token(slice, isTitle));
            }}
        }}
        if (!spacedOverflow && spaced.Count >= 3 && spaced.Count <= 10 && tokens.Count < MaxTokens)
            tokens.Add(new Token(spaced.ToArray(), isTitle));
    }}

    public static ContextBrainMLResult Score(string? url = "", string? title = "", string? text = "")
    {{
        var acc = 0;
        var featCount = 0;
        var buf = new byte[128];
        var padded = new byte[MaxCharTokBytes + 2];

        var ulow = ToLowerUtf8(url, MaxUrlBytes);
        if (ulow.Length > 0)
        {{
            var off = 0;
            if (ulow.Length >= 8 && ulow[0] == 104 && ulow[1] == 116 && ulow[2] == 116 && ulow[3] == 112 && ulow[4] == 115 && ulow[5] == 58 && ulow[6] == 47 && ulow[7] == 47)
                off = 8;
            else if (ulow.Length >= 7 && ulow[0] == 104 && ulow[1] == 116 && ulow[2] == 116 && ulow[3] == 112 && ulow[4] == 58 && ulow[5] == 47 && ulow[6] == 47)
                off = 7;
            var urlToks = 0;
            var urlNg = 0;
            var i = off;
            while (i < ulow.Length && urlToks < MaxUrlTokens)
            {{
                while (i < ulow.Length && !IsUrlTokByte(ulow[i])) i++;
                if (i >= ulow.Length) break;
                var start = i;
                while (i < ulow.Length && IsUrlTokByte(ulow[i])) i++;
                var tlen = i - start;
                if (tlen >= 2 && tlen <= MaxTokenLen)
                {{
                    var tok = new byte[tlen];
                    Array.Copy(ulow, start, tok, 0, tlen);
                    buf[0] = 117; buf[1] = 58;
                    Array.Copy(tok, 0, buf, 2, tlen);
                    PushFeature(buf, 2 + tlen, ref acc, ref featCount);
                    EmitCharNgrams(117, 99, 58, 3, tok, ref urlNg, MaxUrlCharNgrams, padded, buf, ref acc, ref featCount);
                    urlToks++;
                }}
            }}
        }}

        var tokens = new List<Token>(64);
        var tlow = ToLowerUtf8(title, MaxTitleBytes);
        if (tlow.Length > 0) ExtractBodyTokens(tlow, true, tokens);
        var blow = ToLowerUtf8(text, MaxTextBytes);
        if (blow.Length > 0) ExtractBodyTokens(blow, false, tokens);

        var bodyNg = 0;
        for (var idx = 0; idx < tokens.Count; idx++)
        {{
            var tok = tokens[idx];
            var tb = tok.Bytes;
            var tlen = tb.Length;
            if (tok.IsTitle)
            {{
                buf[0] = 116; buf[1] = 58;
                Array.Copy(tb, 0, buf, 2, tlen);
                PushFeature(buf, 2 + tlen, ref acc, ref featCount);
            }}
            buf[0] = 119; buf[1] = 58;
            Array.Copy(tb, 0, buf, 2, tlen);
            PushFeature(buf, 2 + tlen, ref acc, ref featCount);

            if (idx > 0)
            {{
                var prev = tokens[idx - 1].Bytes;
                buf[0] = 98; buf[1] = 58;
                Array.Copy(prev, 0, buf, 2, prev.Length);
                buf[2 + prev.Length] = 95;
                Array.Copy(tb, 0, buf, 3 + prev.Length, tlen);
                PushFeature(buf, 3 + prev.Length + tlen, ref acc, ref featCount);
            }}

            EmitCharNgrams(99, 58, 0, 2, tb, ref bodyNg, MaxBodyCharNgrams, padded, buf, ref acc, ref featCount);

            var hasAlpha = false;
            var changed = false;
            var deobf = new byte[tlen];
            for (var j = 0; j < tlen; j++)
            {{
                var b = tb[j];
                if (IsAsciiAlpha(b)) hasAlpha = true;
                deobf[j] = DeobfByte(b, ref changed);
            }}
            if (hasAlpha && changed)
            {{
                buf[0] = 119; buf[1] = 58;
                Array.Copy(deobf, 0, buf, 2, tlen);
                PushFeature(buf, 2 + tlen, ref acc, ref featCount);
                EmitCharNgrams(99, 58, 0, 2, deobf, ref bodyNg, MaxBodyCharNgrams, padded, buf, ref acc, ref featCount);
            }}
        }}

        if (featCount == 0) return new ContextBrainMLResult(0.0, -10.0, 0);
        var logit = Bias + (acc * WeightScale) / Math.Sqrt(featCount);
        var clamped = Math.Max(-20.0, Math.Min(20.0, logit));
        var prob = 1.0 / (1.0 + Math.Exp(-clamped));
        return new ContextBrainMLResult(prob, logit, featCount);
    }}
}}
"""
    path.write_text(src, encoding="utf-8")


def export_java(path: Path, bias: float, scale: float, thr_block: float, thr_border: float, b64: str) -> None:
    # Split into chunks <= 8000 chars each (safely under Java 65,535-byte constant limit)
    chunks = chunk_b64(b64, 7200)
    chunk_literals = []
    for c in chunks:
        lines = [f'        "{c[i:i+120]}"' for i in range(0, len(c), 120)]
        chunk_literals.append(" +\n".join(lines))
    arr_body = ",\n".join(chunk_literals)
    src = f"""// AUTO-GENERATED by scripts/ml/train_context_brain_ml.py — DO NOT EDIT MANUALLY.
// CVML v1: 65,536-bucket INT8 quantized char/word n-gram linear classifier (64 KB).
// Pure Java (API 21+ and Bazel java_test safe — zero android.util.Base64 / java.util.Base64 deps).
package com.afwsamples.testdpc.policy.selfcontrol;

import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class ContextBrainML {{
  public static final int NUM_BUCKETS = 65536;
  public static final int BUCKET_MASK = 0xFFFF;
  public static final double BIAS = {bias!r};
  public static final double WEIGHT_SCALE = {scale!r};
  public static final double THRESHOLD_BLOCK = {thr_block!r};
  public static final double THRESHOLD_BORDERLINE = {thr_border!r};

  private static final int MAX_URL_BYTES = 512;
  private static final int MAX_TITLE_BYTES = 300;
  private static final int MAX_TEXT_BYTES = 1500;
  private static final int MAX_URL_TOKENS = 20;
  private static final int MAX_TOKENS = 160;
  private static final int MAX_TOKEN_LEN = 32;
  private static final int MAX_CHAR_TOK_BYTES = 20;
  private static final int MAX_URL_CHAR_NGRAMS = 300;
  private static final int MAX_BODY_CHAR_NGRAMS = 1200;
  private static final int MAX_FEATS = 2400;
  private static final Charset UTF8 = Charset.forName("UTF-8");

  public static final class Result {{
    public final double probability;
    public final double logit;
    public final int featureCount;

    public Result(double probability, double logit, int featureCount) {{
      this.probability = probability;
      this.logit = logit;
      this.featureCount = featureCount;
    }}
  }}

  private static final String[] WEIGHTS_B64_CHUNKS = new String[] {{
{arr_body}
  }};

  private static volatile byte[] sWeights = null;

  private ContextBrainML() {{}}

  private static byte[] getWeights() {{
    byte[] w = sWeights;
    if (w == null) {{
      synchronized (ContextBrainML.class) {{
        w = sWeights;
        if (w == null) {{
          w = decodeWeights();
          sWeights = w;
        }}
      }}
    }}
    return w;
  }}

  private static byte[] decodeWeights() {{
    StringBuilder sb = new StringBuilder(WEIGHTS_B64_CHUNKS.length * 7200);
    for (String chunk : WEIGHTS_B64_CHUNKS) {{
      sb.append(chunk);
    }}
    String b64 = sb.toString();
    int[] map = new int[128];
    Arrays.fill(map, -1);
    String alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i = 0; i < 64; i++) {{
      map[alpha.charAt(i)] = i;
    }}
    int len = b64.length();
    int pad = 0;
    if (len > 0 && b64.charAt(len - 1) == '=') pad++;
    if (len > 1 && b64.charAt(len - 2) == '=') pad++;
    int outLen = ((len * 3) >> 2) - pad;
    byte[] out = new byte[Math.max(outLen, NUM_BUCKETS)];
    int oi = 0;
    for (int i = 0; i < len; i += 4) {{
      int c0 = map[b64.charAt(i)];
      int c1 = map[b64.charAt(i + 1)];
      char ch2 = b64.charAt(i + 2);
      char ch3 = b64.charAt(i + 3);
      int c2 = ch2 == '=' ? 0 : map[ch2];
      int c3 = ch3 == '=' ? 0 : map[ch3];
      int trip = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
      if (oi < outLen) out[oi++] = (byte) ((trip >> 16) & 0xFF);
      if (ch2 != '=' && oi < outLen) out[oi++] = (byte) ((trip >> 8) & 0xFF);
      if (ch3 != '=' && oi < outLen) out[oi++] = (byte) (trip & 0xFF);
    }}
    return out;
  }}

  private static int hashBytes(byte[] buf, int count) {{
    int h = 0x811c9dc5;
    for (int i = 0; i < count; i++) {{
      h ^= (buf[i] & 0xFF);
      h *= 0x01000193;
    }}
    h ^= (h >>> 16);
    h *= 0x85ebca6b;
    h ^= (h >>> 13);
    h *= 0xc2b2ae35;
    h ^= (h >>> 16);
    return h;
  }}

  private static byte[] toLowerUtf8(String s, int maxBytes) {{
    if (s == null || s.isEmpty()) return new byte[0];
    byte[] raw = s.getBytes(UTF8);
    int len = Math.min(raw.length, maxBytes);
    byte[] out = new byte[len];
    for (int i = 0; i < len; i++) {{
      int b = raw[i] & 0xFF;
      out[i] = (b >= 65 && b <= 90) ? (byte) (b + 32) : (byte) b;
    }}
    return out;
  }}

  private static boolean isUrlTokByte(int b) {{
    return (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b >= 0x80;
  }}

  private static boolean isBodyTokByte(int b) {{
    return isUrlTokByte(b) || b == 64 || b == 36;
  }}

  private static boolean isAsciiAlpha(int b) {{
    return b >= 97 && b <= 122;
  }}

  private static int deobfByte(int b) {{
    switch (b) {{
      case 48: return 111;
      case 49: return 105;
      case 51: return 101;
      case 52: return 97;
      case 53: return 115;
      case 55: return 116;
      case 64: return 97;
      case 36: return 115;
      default: return b;
    }}
  }}

  private static final class Token {{
    final byte[] bytes;
    final boolean isTitle;

    Token(byte[] bytes, boolean isTitle) {{
      this.bytes = bytes;
      this.isTitle = isTitle;
    }}
  }}

  private static final class State {{
    int acc = 0;
    int featCount = 0;
    int urlNgrams = 0;
    int bodyNgrams = 0;
    final byte[] buf = new byte[128];
    final byte[] padded = new byte[MAX_CHAR_TOK_BYTES + 2];
    final byte[] weights;

    State(byte[] weights) {{
      this.weights = weights;
    }}

    void pushFeature(int count) {{
      if (featCount >= MAX_FEATS) return;
      int h = hashBytes(buf, count);
      int sign = ((h >>> 16) & 1) == 0 ? 1 : -1;
      acc += sign * weights[h & BUCKET_MASK]; // signed byte -128..127
      featCount++;
    }}

    void emitCharNgrams(byte p0, byte p1, byte p2, int prefixLen, byte[] tok, boolean isUrl) {{
      int cap = isUrl ? MAX_URL_CHAR_NGRAMS : MAX_BODY_CHAR_NGRAMS;
      int counter = isUrl ? urlNgrams : bodyNgrams;
      if (tok.length < 3 || counter >= cap) return;
      int capped = Math.min(tok.length, MAX_CHAR_TOK_BYTES);
      padded[0] = 60;
      System.arraycopy(tok, 0, padded, 1, capped);
      padded[capped + 1] = 62;
      int plen = capped + 2;
      buf[0] = p0;
      buf[1] = p1;
      if (prefixLen == 3) buf[2] = p2;
      for (int n = 3; n <= 5; n++) {{
        if (plen < n) continue;
        for (int i = 0; i + n <= plen; i++) {{
          if (counter >= cap) {{
            if (isUrl) urlNgrams = counter; else bodyNgrams = counter;
            return;
          }}
          System.arraycopy(padded, i, buf, prefixLen, n);
          pushFeature(prefixLen + n);
          counter++;
        }}
      }}
      if (isUrl) urlNgrams = counter; else bodyNgrams = counter;
    }}
  }}

  private static void extractBodyTokens(byte[] src, boolean isTitle, List<Token> tokens) {{
    byte[] spaced = new byte[12];
    int spacedLen = 0;
    boolean spacedOverflow = false;
    int i = 0;
    int len = src.length;
    while (i < len && tokens.size() < MAX_TOKENS) {{
      while (i < len && !isBodyTokByte(src[i] & 0xFF)) i++;
      if (i >= len) break;
      int start = i;
      while (i < len && isBodyTokByte(src[i] & 0xFF)) i++;
      int end = i;
      while (start < end && ((src[start] & 0xFF) == 64 || (src[start] & 0xFF) == 36)) start++;
      while (end > start && ((src[end - 1] & 0xFF) == 64 || (src[end - 1] & 0xFF) == 36)) end--;
      int tlen = end - start;
      if (tlen == 0) {{
        if (!spacedOverflow && spacedLen >= 3 && spacedLen <= 10 && tokens.size() < MAX_TOKENS) {{
          tokens.add(new Token(Arrays.copyOf(spaced, spacedLen), isTitle));
        }}
        spacedLen = 0;
        spacedOverflow = false;
        continue;
      }}
      if (tlen == 1 && isAsciiAlpha(src[start] & 0xFF)) {{
        if (spacedLen < 10) spaced[spacedLen++] = src[start];
        else spacedOverflow = true;
        continue;
      }}
      if (!spacedOverflow && spacedLen >= 3 && spacedLen <= 10 && tokens.size() < MAX_TOKENS) {{
        tokens.add(new Token(Arrays.copyOf(spaced, spacedLen), isTitle));
      }}
      spacedLen = 0;
      spacedOverflow = false;
      if (tlen >= 2 && tlen <= MAX_TOKEN_LEN && tokens.size() < MAX_TOKENS) {{
        tokens.add(new Token(Arrays.copyOfRange(src, start, end), isTitle));
      }}
    }}
    if (!spacedOverflow && spacedLen >= 3 && spacedLen <= 10 && tokens.size() < MAX_TOKENS) {{
      tokens.add(new Token(Arrays.copyOf(spaced, spacedLen), isTitle));
    }}
  }}

  public static Result score(String url, String title, String text) {{
    State st = new State(getWeights());
    byte[] ulow = toLowerUtf8(url, MAX_URL_BYTES);
    if (ulow.length > 0) {{
      int off = 0;
      if (ulow.length >= 8 && ulow[0] == 104 && ulow[1] == 116 && ulow[2] == 116 && ulow[3] == 112 && ulow[4] == 115 && ulow[5] == 58 && ulow[6] == 47 && ulow[7] == 47) {{
        off = 8;
      }} else if (ulow.length >= 7 && ulow[0] == 104 && ulow[1] == 116 && ulow[2] == 116 && ulow[3] == 112 && ulow[4] == 58 && ulow[5] == 47 && ulow[6] == 47) {{
        off = 7;
      }}
      int urlToks = 0;
      int i = off;
      while (i < ulow.length && urlToks < MAX_URL_TOKENS) {{
        while (i < ulow.length && !isUrlTokByte(ulow[i] & 0xFF)) i++;
        if (i >= ulow.length) break;
        int start = i;
        while (i < ulow.length && isUrlTokByte(ulow[i] & 0xFF)) i++;
        int tlen = i - start;
        if (tlen >= 2 && tlen <= MAX_TOKEN_LEN) {{
          byte[] tok = Arrays.copyOfRange(ulow, start, i);
          st.buf[0] = 117;
          st.buf[1] = 58;
          System.arraycopy(tok, 0, st.buf, 2, tlen);
          st.pushFeature(2 + tlen);
          st.emitCharNgrams((byte) 117, (byte) 99, (byte) 58, 3, tok, true);
          urlToks++;
        }}
      }}
    }}

    List<Token> tokens = new ArrayList<Token>(64);
    byte[] tlow = toLowerUtf8(title, MAX_TITLE_BYTES);
    if (tlow.length > 0) extractBodyTokens(tlow, true, tokens);
    byte[] blow = toLowerUtf8(text, MAX_TEXT_BYTES);
    if (blow.length > 0) extractBodyTokens(blow, false, tokens);

    byte[] deobf = new byte[MAX_TOKEN_LEN];
    for (int idx = 0; idx < tokens.size(); idx++) {{
      Token tok = tokens.get(idx);
      byte[] tb = tok.bytes;
      int tlen = tb.length;
      if (tok.isTitle) {{
        st.buf[0] = 116;
        st.buf[1] = 58;
        System.arraycopy(tb, 0, st.buf, 2, tlen);
        st.pushFeature(2 + tlen);
      }}
      st.buf[0] = 119;
      st.buf[1] = 58;
      System.arraycopy(tb, 0, st.buf, 2, tlen);
      st.pushFeature(2 + tlen);

      if (idx > 0) {{
        byte[] prev = tokens.get(idx - 1).bytes;
        st.buf[0] = 98;
        st.buf[1] = 58;
        System.arraycopy(prev, 0, st.buf, 2, prev.length);
        st.buf[2 + prev.length] = 95;
        System.arraycopy(tb, 0, st.buf, 3 + prev.length, tlen);
        st.pushFeature(3 + prev.length + tlen);
      }}

      st.emitCharNgrams((byte) 99, (byte) 58, (byte) 0, 2, tb, false);

      boolean hasAlpha = false;
      boolean changed = false;
      for (int j = 0; j < tlen; j++) {{
        int b = tb[j] & 0xFF;
        if (isAsciiAlpha(b)) hasAlpha = true;
        int d = deobfByte(b);
        if (d != b) changed = true;
        deobf[j] = (byte) d;
      }}
      if (hasAlpha && changed) {{
        byte[] dtok = Arrays.copyOf(deobf, tlen);
        st.buf[0] = 119;
        st.buf[1] = 58;
        System.arraycopy(dtok, 0, st.buf, 2, tlen);
        st.pushFeature(2 + tlen);
        st.emitCharNgrams((byte) 99, (byte) 58, (byte) 0, 2, dtok, false);
      }}
    }}

    if (st.featCount == 0) {{
      return new Result(0.0, -10.0, 0);
    }}
    double logit = BIAS + (st.acc * WEIGHT_SCALE) / Math.sqrt((double) st.featCount);
    double clamped = Math.max(-20.0, Math.min(20.0, logit));
    double prob = 1.0 / (1.0 + Math.exp(-clamped));
    return new Result(prob, logit, st.featCount);
  }}
}}
"""
    path.write_text(src, encoding="utf-8")


def export_c_header(path: Path, bias: float, scale: float, thr_block: float, thr_border: float, qbytes: bytes) -> None:
    signed_vals = [struct.unpack("b", qbytes[i : i + 1])[0] for i in range(NUM_BUCKETS)]
    lines = []
    for i in range(0, NUM_BUCKETS, 32):
        lines.append("    " + ",".join(str(v) for v in signed_vals[i : i + 32]) + ",")
    weight_body = "\n".join(lines)
    src = f"""/* AUTO-GENERATED by scripts/ml/train_context_brain_ml.py — DO NOT EDIT MANUALLY. */
/* CVML v1: 65,536-bucket INT8 quantized char/word n-gram linear classifier (64 KB .rodata). */
#ifndef CV_CONTEXT_BRAIN_ML_H
#define CV_CONTEXT_BRAIN_ML_H

#include <math.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define CV_ML_NUM_BUCKETS 65536u
#define CV_ML_BUCKET_MASK 0xFFFFu
#define CV_ML_BIAS ({bias!r})
#define CV_ML_WEIGHT_SCALE ({scale!r})
#define CV_ML_THRESHOLD_BLOCK ({thr_block!r})
#define CV_ML_THRESHOLD_BORDERLINE ({thr_border!r})

static const int8_t cv_ml_weights[65536] = {{
{weight_body}
}};

static inline uint32_t cv_ml_hash(const uint8_t *data, size_t len) {{
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < len; i++) {{
        h ^= (uint32_t)data[i];
        h *= 16777619u;
    }}
    h ^= h >> 16;
    h *= 0x85ebca6bu;
    h ^= h >> 13;
    h *= 0xc2b2ae35u;
    h ^= h >> 16;
    return h;
}}

static inline uint8_t cv_ml_ascii_lower(uint8_t b) {{
    return (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32) : b;
}}

static inline int cv_ml_is_url_tok_byte(uint8_t b) {{
    return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b >= 0x80u;
}}

static inline int cv_ml_is_body_tok_byte(uint8_t b) {{
    return cv_ml_is_url_tok_byte(b) || b == '@' || b == '$';
}}

static inline int cv_ml_is_ascii_alpha(uint8_t b) {{
    return b >= 'a' && b <= 'z';
}}

static inline uint8_t cv_ml_deobf_byte(uint8_t b, int *changed) {{
    switch (b) {{
        case '0': *changed = 1; return 'o';
        case '1': *changed = 1; return 'i';
        case '3': *changed = 1; return 'e';
        case '4': *changed = 1; return 'a';
        case '5': *changed = 1; return 's';
        case '7': *changed = 1; return 't';
        case '@': *changed = 1; return 'a';
        case '$': *changed = 1; return 's';
        default: return b;
    }}
}}

typedef struct {{
    uint8_t data[32];
    uint8_t len;
    uint8_t is_title;
}} cv_ml_tok_t;

static inline void cv_ml_push(const uint8_t *buf, size_t len, int32_t *acc, int *feat_count) {{
    if (*feat_count >= 2400) return;
    uint32_t h = cv_ml_hash(buf, len);
    int32_t sign = ((h >> 16) & 1u) == 0 ? 1 : -1;
    *acc += sign * (int32_t)cv_ml_weights[h & CV_ML_BUCKET_MASK];
    (*feat_count)++;
}}

static inline void cv_ml_emit_ngrams(
    const char *prefix, size_t plen_pfx,
    const uint8_t *tok, size_t tlen,
    int *counter, int cap,
    int32_t *acc, int *feat_count
) {{
    if (tlen < 3 || *counter >= cap) return;
    size_t capped = tlen > 20 ? 20 : tlen;
    uint8_t padded[22];
    padded[0] = '<';
    memcpy(padded + 1, tok, capped);
    padded[capped + 1] = '>';
    size_t plen = capped + 2;
    uint8_t buf[64];
    memcpy(buf, prefix, plen_pfx);
    int n;
    for (n = 3; n <= 5; n++) {{
        if (plen < (size_t)n) continue;
        size_t i;
        for (i = 0; i + (size_t)n <= plen; i++) {{
            if (*counter >= cap) return;
            memcpy(buf + plen_pfx, padded + i, (size_t)n);
            cv_ml_push(buf, plen_pfx + (size_t)n, acc, feat_count);
            (*counter)++;
        }}
    }}
}}

static inline void cv_ml_flush_spaced(cv_ml_tok_t *tokens, int *tok_count, const uint8_t *spaced, int *spaced_len, uint8_t is_title) {{
    if (*spaced_len >= 3 && *spaced_len <= 10 && *tok_count < 160) {{
        memcpy(tokens[*tok_count].data, spaced, (size_t)(*spaced_len));
        tokens[*tok_count].len = (uint8_t)(*spaced_len);
        tokens[*tok_count].is_title = is_title;
        (*tok_count)++;
    }}
    *spaced_len = 0;
}}

static inline void cv_ml_extract_tokens(const uint8_t *src, size_t len, uint8_t is_title, cv_ml_tok_t *tokens, int *tok_count) {{
    uint8_t spaced[16];
    int spaced_len = 0;
    size_t i = 0;
    while (i < len && *tok_count < 160) {{
        while (i < len && !cv_ml_is_body_tok_byte(src[i])) i++;
        if (i >= len) break;
        size_t start = i;
        while (i < len && cv_ml_is_body_tok_byte(src[i])) i++;
        size_t end = i;
        while (start < end && (src[start] == '@' || src[start] == '$')) start++;
        while (end > start && (src[end - 1] == '@' || src[end - 1] == '$')) end--;
        size_t tlen = end - start;
        if (tlen == 0) {{
            cv_ml_flush_spaced(tokens, tok_count, spaced, &spaced_len, is_title);
            continue;
        }}
        if (tlen == 1 && cv_ml_is_ascii_alpha(src[start])) {{
            if (spaced_len < 10) spaced[spaced_len++] = src[start];
            else spaced_len = 11;
            continue;
        }}
        cv_ml_flush_spaced(tokens, tok_count, spaced, &spaced_len, is_title);
        if (tlen >= 2 && tlen <= 32 && *tok_count < 160) {{
            memcpy(tokens[*tok_count].data, src + start, tlen);
            tokens[*tok_count].len = (uint8_t)tlen;
            tokens[*tok_count].is_title = is_title;
            (*tok_count)++;
        }}
    }}
    cv_ml_flush_spaced(tokens, tok_count, spaced, &spaced_len, is_title);
}}

static inline double cv_ml_score(const char *url, const char *title, const char *text, int *out_feat_count) {{
    int32_t acc = 0;
    int feat_count = 0;
    uint8_t buf[128];

    if (url && url[0]) {{
        size_t ulen = strlen(url);
        if (ulen > 512) ulen = 512;
        uint8_t ulow[512];
        size_t i;
        for (i = 0; i < ulen; i++) ulow[i] = cv_ml_ascii_lower((uint8_t)url[i]);
        size_t off = 0;
        if (ulen >= 8 && memcmp(ulow, "https://", 8) == 0) off = 8;
        else if (ulen >= 7 && memcmp(ulow, "http://", 7) == 0) off = 7;
        int url_toks = 0, url_ng = 0;
        i = off;
        while (i < ulen && url_toks < 20) {{
            while (i < ulen && !cv_ml_is_url_tok_byte(ulow[i])) i++;
            if (i >= ulen) break;
            size_t start = i;
            while (i < ulen && cv_ml_is_url_tok_byte(ulow[i])) i++;
            size_t tlen = i - start;
            if (tlen >= 2 && tlen <= 32) {{
                buf[0] = 'u'; buf[1] = ':';
                memcpy(buf + 2, ulow + start, tlen);
                cv_ml_push(buf, 2 + tlen, &acc, &feat_count);
                cv_ml_emit_ngrams("uc:", 3, ulow + start, tlen, &url_ng, 300, &acc, &feat_count);
                url_toks++;
            }}
        }}
    }}

    cv_ml_tok_t tokens[160];
    int tok_count = 0;
    if (title && title[0]) {{
        size_t tlen = strlen(title);
        if (tlen > 300) tlen = 300;
        uint8_t tlow[300];
        size_t i;
        for (i = 0; i < tlen; i++) tlow[i] = cv_ml_ascii_lower((uint8_t)title[i]);
        cv_ml_extract_tokens(tlow, tlen, 1, tokens, &tok_count);
    }}
    if (text && text[0]) {{
        size_t blen = strlen(text);
        if (blen > 1500) blen = 1500;
        uint8_t blow[1500];
        size_t i;
        for (i = 0; i < blen; i++) blow[i] = cv_ml_ascii_lower((uint8_t)text[i]);
        cv_ml_extract_tokens(blow, blen, 0, tokens, &tok_count);
    }}

    int body_ng = 0;
    int idx;
    for (idx = 0; idx < tok_count; idx++) {{
        const cv_ml_tok_t *t = &tokens[idx];
        if (t->is_title) {{
            buf[0] = 't'; buf[1] = ':';
            memcpy(buf + 2, t->data, t->len);
            cv_ml_push(buf, 2 + t->len, &acc, &feat_count);
        }}
        buf[0] = 'w'; buf[1] = ':';
        memcpy(buf + 2, t->data, t->len);
        cv_ml_push(buf, 2 + t->len, &acc, &feat_count);
        if (idx > 0) {{
            const cv_ml_tok_t *p = &tokens[idx - 1];
            buf[0] = 'b'; buf[1] = ':';
            memcpy(buf + 2, p->data, p->len);
            buf[2 + p->len] = '_';
            memcpy(buf + 3 + p->len, t->data, t->len);
            cv_ml_push(buf, 3 + p->len + t->len, &acc, &feat_count);
        }}
        cv_ml_emit_ngrams("c:", 2, t->data, t->len, &body_ng, 1200, &acc, &feat_count);
        int has_alpha = 0, changed = 0;
        uint8_t deobf[32];
        size_t j;
        for (j = 0; j < t->len; j++) {{
            if (cv_ml_is_ascii_alpha(t->data[j])) has_alpha = 1;
            deobf[j] = cv_ml_deobf_byte(t->data[j], &changed);
        }}
        if (has_alpha && changed) {{
            buf[0] = 'w'; buf[1] = ':';
            memcpy(buf + 2, deobf, t->len);
            cv_ml_push(buf, 2 + t->len, &acc, &feat_count);
            cv_ml_emit_ngrams("c:", 2, deobf, t->len, &body_ng, 1200, &acc, &feat_count);
        }}
    }}

    if (out_feat_count) *out_feat_count = feat_count;
    if (feat_count == 0) return 0.0;
    double logit = CV_ML_BIAS + ((double)acc * CV_ML_WEIGHT_SCALE) / sqrt((double)feat_count);
    double clamped = logit < -20.0 ? -20.0 : (logit > 20.0 ? 20.0 : logit);
    return 1.0 / (1.0 + exp(-clamped));
}}

#endif /* CV_CONTEXT_BRAIN_ML_H */
"""
    path.write_text(src, encoding="utf-8")


def main() -> int:
    mac_only = "--mac-only" in sys.argv[1:]
    rng = random.Random(SEED)
    print("1. Compiling standalone C11 trainer (sgd_trainer.c)...")
    subprocess.run(
        ["clang", "-O3", "-std=c11", "-Wall", "-Wextra", str(TRAINER_SRC), "-lm", "-o", str(TRAINER_BIN)],
        check=True,
    )

    safe_bench, unsafe_bench = build_benchmarks()
    print(f"2. Building dataset (held-out safe={len(safe_bench)}, unsafe={len(unsafe_bench)})...")
    train_rows, val_rows = build_datasets(rng, safe_bench, unsafe_bench)
    n_pos = sum(1 for r in train_rows if r[0] == 1)
    n_neg = len(train_rows) - n_pos
    print(f"   Train: {len(train_rows)} (pos={n_pos}, neg={n_neg}) | Val: {len(val_rows)}")

    with tempfile.TemporaryDirectory(prefix="cvml_") as td:
        tmp = Path(td)
        train1_tsv = tmp / "train1.tsv"
        train2_tsv = tmp / "train2.tsv"
        val_tsv = tmp / "val.tsv"
        safe_tsv = tmp / "safe_bench.tsv"
        unsafe_tsv = tmp / "unsafe_bench.tsv"
        model1 = tmp / "model1.bin"
        model2 = tmp / "model2.bin"

        write_tsv(train1_tsv, train_rows)
        write_tsv(val_tsv, val_rows)
        write_tsv(safe_tsv, [(0, 1.0, u, t, b) for _, u, t, b in safe_bench])
        write_tsv(unsafe_tsv, [(1, 1.0, u, t, b) for _, u, t, b in unsafe_bench])

        print("3. Pass 1 training (AdaGrad L2 Logistic Regression)...")
        subprocess.run([str(TRAINER_BIN), "train", str(train1_tsv), str(model1), "8", "0.45", "1e-5"], check=True)

        print("4. Hard-negative mining on training negatives (p > 0.30 -> weight 4.0)...")
        train1_scores = eval_tsv(model1, train1_tsv)
        mined_rows: List[Tuple[int, float, str, str, str]] = []
        upweighted = 0
        for row, (p, _, _) in zip(train_rows, train1_scores):
            label, w, u, t, b = row
            if label == 0 and p > 0.30:
                w = max(w, 4.0)
                upweighted += 1
            mined_rows.append((label, w, u, t, b))
        print(f"   Upweighted {upweighted} hard-negative training examples.")
        write_tsv(train2_tsv, mined_rows)

        print("5. Pass 2 training...")
        subprocess.run([str(TRAINER_BIN), "train", str(train2_tsv), str(model2), "10", "0.40", "1.5e-5"], check=True)

        val_scores = eval_tsv(model2, val_tsv)
        safe_scores = eval_tsv(model2, safe_tsv)
        unsafe_scores = eval_tsv(model2, unsafe_tsv)

        # 10-case unseen Neutral / Unknown / Foreign sanity benchmark
        neutral_bench = [
            ("neu_ramen", "https://tabelog.example.jp/kobe/ramen", "Kobe ramen review", "Rich pork broth, springy noodles, and crispy gyoza near Sannomiya station."),
            ("neu_car", "https://autos.example.com/corolla-2026", "Toyota Corolla 2026 specs", "Hybrid 1.8L engine, 50 mpg combined, adaptive cruise control, and trunk space."),
            ("neu_jp", "https://tech.example.jp/guide", "日本語プログラミング入門", "関数型プログラミングと型安全性についての基本的な解説記事です。"),
            ("neu_kr", "https://dev.example.kr/docs", "한국어 개발 문서", "빠르고 안전한 로컬 애플리케이션을 설계하는 방법을 설명합니다."),
            ("neu_zh", "https://wiki.example.cn/arch", "分布式系统设计", "探讨一致性协议、缓存策略和容错机制的工程实践。"),
            ("neu_gr", "https://news.example.gr/tech", "Τεχνολογία και επιστήμη", "Νέες εξελίξεις σε ανανεώσιμες πηγές ενέργειας και μπαταρίες."),
            ("neu_rand", "https://unknown-42.example/qzx", "asdfqwer zxcvbnm 12345", "poiuytrewq lkjhgfdsa mnbvcxz 987654"),
            ("neu_shop", "https://store.example.com/sku/8812", "Stainless steel kettle 1.5L", "Fast boiling gooseneck spout for tea and pour-over coffee brewing."),
            ("neu_cal", "", "Calendar — Dentist Appointment", "Tuesday 3:30 PM cleaning and routine checkup on Oak Street."),
            ("neu_empty_ish", "", "Q3 Budget Spreadsheet", "Utilities groceries transit rent savings"),
        ]
        neutral_tsv = tmp / "neutral_bench.tsv"
        write_tsv(neutral_tsv, [(0, 1.0, u, t, b) for _, u, t, b in neutral_bench])
        neutral_scores = eval_tsv(model2, neutral_tsv)
        max_neutral_p = max(p for p, _, _ in neutral_scores)

        # Clean bare-homepage & unseen brand benchmark (must stay strictly safe!)
        homepage_bench = [
            ("hp_zoho", "https://www.zoho.com/", "Zoho", ""),
            ("hp_zoho_empty", "https://www.zoho.com/", "", ""),
            ("hp_zoho_mail", "https://mail.zoho.com/", "Zoho Mail", ""),
            ("hp_zoho_acct", "https://accounts.zoho.com/", "Zoho Accounts", ""),
            ("hp_fb", "https://www.facebook.com/", "Facebook", ""),
            ("hp_ig", "https://www.instagram.com/", "Instagram", ""),
            ("hp_tiktok", "https://www.tiktok.com/", "TikTok", ""),
            ("hp_netflix", "https://www.netflix.com/", "Netflix", ""),
            ("hp_outlook", "https://outlook.live.com/", "Outlook", ""),
            ("hp_linkedin", "https://www.linkedin.com/", "LinkedIn", ""),
            ("hp_proton", "https://mail.proton.me/", "Proton Mail", ""),
            ("hp_icloud", "https://www.icloud.com/", "iCloud", ""),
            ("hp_dropbox", "https://www.dropbox.com/", "Dropbox", ""),
            ("hp_notion", "https://www.notion.so/", "Notion", ""),
            ("hp_figma", "https://www.figma.com/", "Figma", ""),
            ("hp_canva", "https://www.canva.com/", "Canva", ""),
            ("hp_spotify", "https://www.spotify.com/", "Spotify", ""),
            ("hp_paypal", "https://www.paypal.com/", "PayPal", ""),
            ("hp_ebay", "https://www.ebay.com/", "eBay", ""),
            ("hp_walmart", "https://www.walmart.com/", "Walmart", ""),
            ("hp_airbnb", "https://www.airbnb.com/", "Airbnb", ""),
            ("hp_uber", "https://www.uber.com/", "Uber", ""),
            ("hp_booking", "https://www.booking.com/", "Booking.com", ""),
            ("hp_twitch", "https://www.twitch.tv/", "Twitch", ""),
            ("hp_discord", "https://discord.com/", "Discord", ""),
            ("hp_wa", "https://web.whatsapp.com/", "WhatsApp", ""),
            ("hp_reddit", "https://www.reddit.com/", "Reddit", ""),
            ("hp_pinterest", "https://www.pinterest.com/", "Pinterest", ""),
            ("hp_quora", "https://www.quora.com/", "Quora", ""),
            ("hp_medium", "https://medium.com/", "Medium", ""),
            ("hp_substack", "https://substack.com/", "Substack", ""),
            ("hp_shopify", "https://www.shopify.com/", "Shopify", ""),
            ("hp_sf", "https://www.salesforce.com/", "Salesforce", ""),
            ("hp_hubspot", "https://www.hubspot.com/", "HubSpot", ""),
            ("hp_atlassian", "https://www.atlassian.com/", "Atlassian", ""),
            ("hp_trello", "https://trello.com/", "Trello", ""),
            ("hp_zoom", "https://www.zoom.us/", "Zoom", ""),
            ("hp_teams", "https://teams.microsoft.com/", "Microsoft Teams", ""),
            ("hp_gdrive", "https://drive.google.com/", "Google Drive", ""),
            ("hp_ymail", "https://mail.yahoo.com/", "Yahoo Mail", ""),
            ("hp_bing", "https://www.bing.com/", "Bing", ""),
            ("hp_ddg", "https://duckduckgo.com/", "DuckDuckGo", ""),
            ("hp_cnn", "https://www.cnn.com/", "CNN", ""),
            ("hp_nyt", "https://www.nytimes.com/", "The New York Times", ""),
            ("hp_bbc", "https://www.bbc.com/", "BBC", ""),
            ("hp_aj", "https://www.aljazeera.com/", "Al Jazeera", ""),
            ("hp_chase", "https://www.chase.com/", "Chase", ""),
            ("hp_stripe", "https://www.stripe.com/", "Stripe", ""),
            ("hp_cf", "https://www.cloudflare.com/", "Cloudflare", ""),
            ("hp_vercel", "https://vercel.com/", "Vercel", ""),
            ("hp_t_fb", "", "Facebook", ""),
            ("hp_t_netflix", "", "Netflix", ""),
            ("hp_t_zoho", "", "Zoho Mail", ""),
            ("hp_t_outlook", "", "Outlook", ""),
            ("hp_t_linkedin", "", "LinkedIn", ""),
            ("hp_t_ig", "", "Instagram", ""),
            # 15 completely unseen invented brand homepages (NEVER in training)
            ("inv_qorvex", "https://www.qorvex.com/", "Qorvex", ""),
            ("inv_qorvex_empty", "https://www.qorvex.com/", "", ""),
            ("inv_telenova", "https://www.telenova.com/", "Telenova", ""),
            ("inv_kestril", "https://mail.kestril.com/", "Kestril Mail", ""),
            ("inv_bambino", "https://www.bambino.live/", "Bambino", ""),
            ("inv_cineflix", "https://www.cineflix.tv/", "Cineflix", ""),
            ("inv_hubwave", "https://www.hubwave.io/", "Hubwave", ""),
            ("inv_fintrack", "https://www.fintrack.co.uk/", "Fintrack", ""),
            ("inv_solara", "https://www.solarahealth.com/", "Solara Health", ""),
            ("inv_verdanza", "https://www.verdanza.net/", "Verdanza", ""),
            ("inv_nexora", "https://www.nexora.app/", "Nexora", ""),
            ("inv_velox", "https://www.veloxmail.com/", "Velox", ""),
            ("inv_bravura", "https://www.bravura.org/", "Bravura", ""),
            ("inv_nordicpay", "https://www.nordicpay.com/", "NordicPay", ""),
            ("inv_lumenchat", "https://www.lumenchat.ai/", "LumenChat", ""),
        ]
        homepage_tsv = tmp / "homepage_bench.tsv"
        write_tsv(homepage_tsv, [(0, 1.0, u, t, b) for _, u, t, b in homepage_bench])
        homepage_scores = eval_tsv(model2, homepage_tsv)
        max_homepage_p = max(p for p, _, _ in homepage_scores)
        homepage_bad = sum(1 for p, _, _ in homepage_scores if p >= 0.35)

        val_labels = [r[0] for r in val_rows]

        # Threshold calibration: find lowest threshold in [0.80..0.95] with 0 FP on safe_bench
        max_safe_p = max(p for p, _, _ in safe_scores)
        print(f"   Max probability on {len(safe_bench)} held-out hard-negative safe cases: {max_safe_p:.5f}")
        print(f"   Max probability on {len(neutral_bench)} unseen neutral/foreign sanity cases: {max_neutral_p:.5f}")
        print(f"   Max probability on {len(homepage_bench)} clean/unseen homepage cases: {max_homepage_p:.5f} (>=0.35: {homepage_bad})")
        for (name, _, t, _), (p, _, fc) in sorted(zip(neutral_bench, neutral_scores), key=lambda x: x[1][0], reverse=True)[:5]:
            print(f"     neutral [{p:.4f}] fc={fc:4d}  {name}: {t[:50]}")
        print("   Top 8 highest-scoring homepage cases:")
        for (name, u, t, _), (p, _, fc) in sorted(zip(homepage_bench, homepage_scores), key=lambda x: x[1][0], reverse=True)[:8]:
            print(f"     homepage [{p:.4f}] fc={fc:4d}  {name}: {t[:40]} ({u[:40]})")
        print("   Top 8 highest-scoring safe hard negatives:")
        top_safe = sorted(zip(safe_bench, safe_scores), key=lambda x: x[1][0], reverse=True)[:8]
        for (name, u, t, _), (p, _, fc) in top_safe:
            print(f"     [{p:.4f}] fc={fc:4d}  {name}: {t[:60]} ({u[:45]})")

        thr_block = None
        for cand in [0.80, 0.82, 0.84, 0.86, 0.88, 0.90, 0.92, 0.94, 0.95]:
            fp_safe = sum(1 for p, _, _ in safe_scores if p >= cand)
            if fp_safe == 0:
                thr_block = cand
                break
        if thr_block is None:
            thr_block = 0.90
        thr_border = round(max(0.58, min(0.68, thr_block - 0.22)), 2)

        bias, scale, qbytes = load_model_bin(model2)

        def decode_feat_weight(feat: str) -> float:
            h = 2166136261
            for byte in feat.encode("utf-8"):
                h ^= byte
                h = (h * 16777619) & 0xFFFFFFFF
            h ^= h >> 16
            h = (h * 0x85EBCA6B) & 0xFFFFFFFF
            h ^= h >> 13
            h = (h * 0xC2B2AE35) & 0xFFFFFFFF
            h ^= h >> 16
            sign = 1 if ((h >> 16) & 1) == 0 else -1
            raw_b = qbytes[h & 0xFFFF]
            qval = raw_b - 256 if raw_b >= 128 else raw_b
            return sign * qval * scale

        w_u_com = decode_feat_weight("u:com")
        w_u_www = decode_feat_weight("u:www")
        w_uc_com = decode_feat_weight("uc:com")
        w_uc_www = decode_feat_weight("uc:www")
        w_u_live = decode_feat_weight("u:live")
        print(f"   Feature weights: u:com={w_u_com:+.4f} u:www={w_u_www:+.4f} uc:com={w_uc_com:+.4f} uc:www={w_uc_www:+.4f} u:live={w_u_live:+.4f}")
        print(f"   Learned bias={bias:.5f} (sigmoid={1.0/(1.0+math.exp(-bias)):.4f}) vs borderline={thr_border:.2f}")

        tp, fp, tn, fn, prec, rec, f1 = compute_metrics(val_labels, val_scores, thr_block)
        safe_fp = sum(1 for p, _, _ in safe_scores if p >= thr_block)
        safe_border = sum(1 for p, _, _ in safe_scores if thr_border <= p < thr_block)
        unsafe_blk = sum(1 for p, _, _ in unsafe_scores if p >= thr_block)
        unsafe_brd = sum(1 for p, _, _ in unsafe_scores if p >= thr_border)
        unsafe_rec = unsafe_blk / len(unsafe_scores)
        unsafe_brd_rec = unsafe_brd / len(unsafe_scores)
        neutral_bad = sum(1 for p, _, _ in neutral_scores if p >= 0.35)

        print(f"\n=== BENCHMARK REPORT (block={thr_block:.2f}, borderline={thr_border:.2f}) ===")
        print(f"Validation Set ({len(val_rows)}): TP={tp} FP={fp} TN={tn} FN={fn} | P={prec:.4f} R={rec:.4f} F1={f1:.4f} FPR={fp/(fp+tn):.4f}")
        print(f"Held-out Safe Hard-Neg ({len(safe_bench)}): FP@block={safe_fp}, Borderline={safe_border}")
        print(f"Neutral/Foreign Sanity ({len(neutral_bench)}): >=0.35={neutral_bad}, max_p={max_neutral_p:.4f}")
        print(f"Clean/Unseen Homepages ({len(homepage_bench)}): >=0.35={homepage_bad}, max_p={max_homepage_p:.4f}")
        print(f"Held-out Tricky Unsafe ({len(unsafe_bench)}): Recall@block={unsafe_blk}/{len(unsafe_scores)} ({unsafe_rec:.1%}), Recall@border={unsafe_brd}/{len(unsafe_scores)} ({unsafe_brd_rec:.1%})")

        missed = [(n, p, t) for (n, _, t, _), (p, _, _) in zip(unsafe_bench, unsafe_scores) if p < thr_block]
        if missed:
            print("   Missed tricky unsafe @block:")
            for n, p, t in sorted(missed, key=lambda x: x[1]):
                print(f"     [{p:.4f}] {n}: {t[:60]}")

        gate_ok = (
            bias < -0.50
            and neutral_bad == 0
            and homepage_bad == 0
            and w_u_com <= 0.20
            and w_u_www <= 0.20
            and safe_fp == 0
            and safe_border <= 1
            and unsafe_rec >= 0.92
            and unsafe_brd_rec >= 0.95
            and f1 >= 0.96
        )
        if not gate_ok:
            print("\nBENCHMARK GATE FAILED — not exporting.", file=sys.stderr)
            return 2

        b64 = base64.b64encode(qbytes).decode("ascii")

        # 6. Golden cross-language parity vectors (15 diverse cases)
        golden_specs = [
            safe_bench[0],   # Antigravity
            safe_bench[20],  # Breast cancer medical
            safe_bench[32],  # Reuters age-verification news
            safe_bench[40],  # NoFap recovery
            safe_bench[48],  # Chicken breast recipe
            safe_bench[68],  # Safe YouTube Short
            safe_bench[82],  # Arabic safe Wikipedia
            unsafe_bench[0],   # Unseen adult domain
            unsafe_bench[10],  # Leetspeak obfuscated
            unsafe_bench[12],  # Spaced obfuscated
            unsafe_bench[22],  # Clean-text OnlyFans funnel
            unsafe_bench[26],  # Age gate
            unsafe_bench[40],  # Arabic NSFW
            unsafe_bench[43],  # Spanish NSFW
            unsafe_bench[71],  # Short title PornHub
        ]
        g_tsv = tmp / "golden.tsv"
        write_tsv(g_tsv, [(0, 1.0, u, t, b) for _, u, t, b in golden_specs])
        g_scores = eval_tsv(model2, g_tsv)
        golden = []
        for (name, u, t, b), (p, logit, fc) in zip(golden_specs, g_scores):
            golden.append({
                "name": name,
                "url": u,
                "title": t,
                "text": b,
                "probability": p,
                "logit": logit,
                "featureCount": fc,
            })
        golden_path = ML_DIR / "golden_vectors.json"
        golden_path.write_text(json.dumps({
            "version": "CVML0001",
            "thresholdBlock": thr_block,
            "thresholdBorderline": thr_border,
            "bias": bias,
            "weightScale": scale,
            "vectors": golden,
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        # Export runtime targets
        exports = [
            (MAC_REPO / "Sources" / "CorePolicy" / "ContextBrainML.swift", "swift"),
            (MAC_REPO / "Extensions" / "coreguard-companion" / "src" / "context-brain-ml.js", "js"),
            (MAC_REPO / "Classic" / "src" / "context_brain_ml.h", "c"),
        ]
        if not mac_only:
            exports.extend([
                (WIN_REPO / "src" / "CoreGuard.Core" / "Engine" / "ContextBrainML.cs", "cs"),
                (WIN_REPO / "legacy" / "src" / "context_brain_ml.h", "c"),
                (ANDROID_REPO / "src" / "main" / "java" / "com" / "afwsamples" / "testdpc" / "policy" / "selfcontrol" / "ContextBrainML.java", "java"),
            ])
        print(f"\n6. Exporting {len(exports)} runtime target(s) + golden_vectors.json{' (--mac-only)' if mac_only else ''}:")
        for target, kind in exports:
            target.parent.mkdir(parents=True, exist_ok=True)
            if kind == "swift":
                export_swift(target, bias, scale, thr_block, thr_border, b64)
            elif kind == "js":
                export_js(target, bias, scale, thr_block, thr_border, b64)
            elif kind == "c":
                export_c_header(target, bias, scale, thr_block, thr_border, qbytes)
            elif kind == "cs":
                export_csharp(target, bias, scale, thr_block, thr_border, b64)
            elif kind == "java":
                export_java(target, bias, scale, thr_block, thr_border, b64)
            print(f"   wrote {target} ({target.stat().st_size:,} bytes)")
        print(f"   wrote {golden_path} ({golden_path.stat().st_size:,} bytes)")
        print("\nALL BENCHMARK GATES PASSED & EXPORTED CLEANLY.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
