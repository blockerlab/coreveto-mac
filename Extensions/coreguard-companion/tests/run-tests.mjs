// SPDX-License-Identifier: Apache-2.0
// Zero-dependency test runner for CoreVeto (compatible with both macOS `jsc -m` and Node.js).

import { runRuleCompilerTests } from "./rule-compiler.test.mjs";
import { runCooldownQueueTests } from "./cooldown-queue.test.mjs";
import { runVisualClassifierTests } from "./visual-classifier.test.mjs";
import { runKeywordMatcherTests } from "./keyword-matcher.test.mjs";
import { runCrossPlatformTests } from "./cross-platform.test.mjs";
import { runBackgroundSmokeTests } from "./background-smoke.test.mjs";
import { runMixedSiteAndBrainTests } from "./mixed-site-and-brain.test.mjs";

const log = typeof print === "function" ? print : console.log;

let passed = 0;
let failed = 0;
const asyncJobs = [];

function createHarness() {
  return {
    test(name, fn) {
      try {
        fn();
        passed += 1;
        log(`PASS  ${name}`);
      } catch (err) {
        failed += 1;
        log(`FAIL  ${name}\n      ${err && err.message ? err.message : err}`);
      }
    },
    asyncTest(name, fn) {
      asyncJobs.push({ name, fn });
    },
    assert(cond, msg = "Assertion failed") {
      if (!cond) throw new Error(msg);
    },
    assertEqual(actual, expected, msg = "") {
      if (actual !== expected) {
        throw new Error(`${msg ? msg + ": " : ""}expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
      }
    },
    assertDeepEqual(actual, expected, msg = "") {
      const a = JSON.stringify(actual);
      const b = JSON.stringify(expected);
      if (a !== b) throw new Error(`${msg ? msg + ": " : ""}expected ${b}, got ${a}`);
    },
    assertIncludes(arr, val, msg = "") {
      if (!arr || !arr.includes(val)) {
        throw new Error(`${msg ? msg + ": " : ""}expected ${JSON.stringify(arr)} to include ${JSON.stringify(val)}`);
      }
    },
    assertThrows(fn, substr, msg = "") {
      let threw = false;
      try {
        fn();
      } catch (err) {
        threw = true;
        if (substr && !String(err && err.message || err).includes(substr)) {
          throw new Error(`${msg ? msg + ": " : ""}expected error containing "${substr}", got "${err.message || err}"`);
        }
      }
      if (!threw) throw new Error(`${msg ? msg + ": " : ""}expected function to throw`);
    }
  };
}

const h = createHarness();
log("=== CoreVeto Extension — Unit Test Suite ===");
runRuleCompilerTests(h);
runCooldownQueueTests(h);
runVisualClassifierTests(h);
runKeywordMatcherTests(h);
runCrossPlatformTests(h);
runBackgroundSmokeTests(h);
runMixedSiteAndBrainTests(h);

(async () => {
  for (const job of asyncJobs) {
    try {
      await job.fn();
      passed += 1;
      log(`PASS  ${job.name}`);
    } catch (err) {
      failed += 1;
      log(`FAIL  ${job.name}\n      ${err && err.message ? err.message : err}`);
    }
  }
  log(`\nSummary: ${passed} passed, ${failed} failed`);
  if (failed > 0) {
    if (typeof process !== "undefined" && typeof process.exit === "function") {
      process.exit(1);
    }
    if (typeof quit === "function") {
      quit(1);
    }
    throw new Error(`${failed} unit test(s) failed.`);
  }
  if (typeof process !== "undefined" && typeof process.exit === "function") {
    process.exit(0);
  }
})();
