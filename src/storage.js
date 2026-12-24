import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export class Storage {
  constructor(dbPath) {
    mkdirSync(dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS alerts (
        key TEXT PRIMARY KEY,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        payload TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS source_runs (
        source TEXT PRIMARY KEY,
        last_success TEXT,
        last_error TEXT
      );
    `);
  }

  seenRecently(key, hours = 24) {
    const row = this.db.prepare(`
      SELECT last_seen FROM alerts
      WHERE key = ? AND last_seen >= datetime('now', ?)
    `).get(key, `-${hours} hours`);
    return Boolean(row);
  }

  markSeen(key, payload) {
    const now = new Date().toISOString();
    this.db.prepare(`
      INSERT INTO alerts (key, first_seen, last_seen, payload)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET last_seen = excluded.last_seen, payload = excluded.payload
    `).run(key, now, now, JSON.stringify(payload));
  }

  sourceSuccess(source) {
    this.db.prepare(`
      INSERT INTO source_runs (source, last_success, last_error)
      VALUES (?, ?, NULL)
      ON CONFLICT(source) DO UPDATE SET last_success = excluded.last_success, last_error = NULL
    `).run(source, new Date().toISOString());
  }

  sourceIsNew(source) {
    const row = this.db.prepare(
      "SELECT last_success FROM source_runs WHERE source = ?"
    ).get(source);
    return !row?.last_success;
  }

  sourceError(source, error) {
    this.db.prepare(`
      INSERT INTO source_runs (source, last_success, last_error)
      VALUES (?, NULL, ?)
      ON CONFLICT(source) DO UPDATE SET last_error = excluded.last_error
    `).run(source, String(error));
  }

  close() {
    this.db.close();
  }
}
