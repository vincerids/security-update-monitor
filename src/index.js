import { mkdirSync } from "node:fs";
import { config } from "./config.js";
import { Storage } from "./storage.js";
import { classifyEvent } from "./classifier.js";
import { formatAlert, sendTelegram } from "./telegram.js";
import { fetchAppleEvents, fetchAndroidEvents, fetchChromeEvents, fetchKevCves } from "./sources.js";
import { enrichEvent } from "./enrich.js";

mkdirSync("data", { recursive: true });
const storage = new Storage(config.dbPath);

function alertKey(event) {
  const cve = event.cves?.[0];
  const identity = cve || event.url;
  return `${event.platform}|${identity}|${event.fixedVersion || "unknown"}`;
}

async function runOnce() {
  let kevCves = new Set();
  try {
    kevCves = await fetchKevCves();
  } catch (error) {
    console.error(`[CISA KEV] ${error.message}`);
  }

  const sources = [
    ["Apple", fetchAppleEvents],
    ["Android", fetchAndroidEvents],
    ["Chrome", fetchChromeEvents]
  ];

  for (const [name, source] of sources) {
    try {
      const events = await source();
      const baselineRun = storage.sourceIsNew(name);
      storage.sourceSuccess(name);
      for (let event of events) {
        event = await enrichEvent(event, { kevCves, nvdApiKey: config.nvdApiKey });
        event.severity = classifyEvent(event);

        const key = alertKey(event);
        if (baselineRun) {
          storage.markSeen(key, event);
          continue;
        }
        if (event.severity === "low") continue;
        if (storage.seenRecently(key)) continue;

        await sendTelegram(
          config.telegramToken,
          config.telegramChannelId,
          formatAlert(event)
        );
        storage.markSeen(key, event);
      }
    } catch (error) {
      storage.sourceError(name, error);
      const message = `[${name}] ${error.message}`;
      console.error(message);
      if (config.telegramAdminId) {
        try {
          await sendTelegram(config.telegramToken, config.telegramAdminId, `Ошибка парсера:\n${message}\nПовтор через 5 минут.`);
        } catch (adminError) {
          console.error(`[admin] ${adminError.message}`);
        }
      }
    }
  }
}

const once = process.argv.includes("--once");
if (once) {
  await runOnce();
  storage.close();
} else {
  await runOnce();
  setInterval(runOnce, config.intervalMs).unref();
}
