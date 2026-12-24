import test from "node:test";
import assert from "node:assert/strict";
import { classifyEvent } from "../src/classifier.js";

test("CISA KEV is critical", () => {
  assert.equal(classifyEvent({ kev: true, cvss: 4 }), "critical");
});

test("CVSS 8.0 and above is critical", () => {
  assert.equal(classifyEvent({ cvss: 8 }), "critical");
});

test("CVSS 6.0 to 7.9 is important", () => {
  assert.equal(classifyEvent({ cvss: 6 }), "important");
  assert.equal(classifyEvent({ cvss: 7.9 }), "important");
});

test("low severity otherwise", () => {
  assert.equal(classifyEvent({ cvss: 5.9, vendorSeverity: "normal" }), "low");
});
