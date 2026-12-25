import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Storage } from "../src/storage.js";

test("deduplication is retained for 24 hours", () => {
  const dir = mkdtempSync(join(tmpdir(), "security-monitor-"));
  const storage = new Storage(join(dir, "monitor.sqlite"));
  try {
    assert.equal(storage.seenRecently("Android|CVE-2025-0001|unknown"), false);
    storage.markSeen("Android|CVE-2025-0001|unknown", { title: "test" });
    assert.equal(storage.seenRecently("Android|CVE-2025-0001|unknown"), true);
  } finally {
    storage.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an update is never sent again after it has been seen", () => {
  const dir = mkdtempSync(join(tmpdir(), "security-monitor-"));
  const storage = new Storage(join(dir, "monitor.sqlite"));
  try {
    const key = "Chrome|CVE-2026-0001|157.0.8104.78";
    assert.equal(storage.seenEver(key), false);
    storage.markSeen(key, { title: "test" });
    assert.equal(storage.seenEver(key), true);
  } finally {
    storage.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
