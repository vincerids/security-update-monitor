import test from "node:test";
import assert from "node:assert/strict";
import { formatAlert } from "../src/telegram.js";

test("formatAlert uses compact update format", () => {
  const text = formatAlert({
    severity: "critical",
    title: "Update iOS: 27.2.1 closes a hole",
    platform: "iOS",
    description: "The bug sits in Brotli, a data decoder.",
    cves: ["CVE-2026-111497"],
    kev: true,
    fixedVersion: "27.2.1",
    discoveredAt: "2026-11-09T12:00:00.000Z",
    url: "https://support.apple.com/example"
  });

  assert.match(text, /^🔴 iOS 27\.2\.1 Update\n/);
  assert.match(text, /The bug sits in Brotli/);
  assert.match(text, /CVE-2026-111497 · CISA KEV/);
  assert.match(text, /Fixed in 27\.2\.1/);
  assert.doesNotMatch(text, /Update details/);
});

test("low severity update is formatted as an update", () => {
  const text = formatAlert({
    severity: "low",
    title: "Chrome Stable Channel",
    platform: "Chrome",
    fixedVersion: "157.0.8104.0",
    description: "Chrome extensions and minor browser fixes.",
    discoveredAt: "2026-12-24T13:00:00.000Z",
    url: "https://chromereleases.googleblog.com"
  });

  assert.match(text, /^⚪ Chrome 157\.0\.8104\.0 Update\n/);
  assert.match(text, /Chrome extensions and minor browser fixes/);
});

test("formatAlert does not include more than five CVEs", () => {
  const text = formatAlert({
    severity: "critical",
    title: "Chrome update",
    platform: "Chrome",
    fixedVersion: "1.2.3.4",
    cves: [
      "CVE-2026-0001",
      "CVE-2026-0002",
      "CVE-2026-0003",
      "CVE-2026-0004",
      "CVE-2026-0005",
      "CVE-2026-0006"
    ],
    discoveredAt: "2026-12-25T13:54:00.000Z"
  });

  assert.match(text, /CVE-2026-0001/);
  assert.doesNotMatch(text, /CVE-2026-0006/);
});

test("formatAlert keeps descriptions short", () => {
  const text = formatAlert({
    severity: "low",
    title: "Chrome update",
    platform: "Chrome",
    fixedVersion: "1.2.3.4",
    description: "A".repeat(500),
    discoveredAt: "2026-12-25T13:58:21.000Z"
  });

  assert.ok(text.includes("A".repeat(240)));
  assert.doesNotMatch(text, /A{241}/);
});
