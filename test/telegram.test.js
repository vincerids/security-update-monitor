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

  assert.match(text, /^🔴 iOS 27\.2\.1 Обновление\n/);
  assert.match(text, /The bug sits in Brotli/);
  assert.match(text, /CVE-2026-111497 · CISA KEV/);
  assert.match(text, /Исправлено в 27\.2\.1/);
  assert.doesNotMatch(text, /Подробнее об обновлении/);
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

  assert.match(text, /^⚪ Chrome 157\.0\.8104\.0 Обновление\n/);
  assert.match(text, /Chrome extensions and minor browser fixes/);
});
