export const config = {
  intervalMs: Number(process.env.POLL_INTERVAL_MS || 30 * 60 * 1000),
  retryMs: Number(process.env.RETRY_INTERVAL_MS || 5 * 60 * 1000),
  dbPath: process.env.DB_PATH || "data/monitor.sqlite",
  telegramToken: process.env.TELEGRAM_BOT_TOKEN,
  telegramChannelId: process.env.TELEGRAM_CHANNEL_ID,
  telegramAdminId: process.env.TELEGRAM_ADMIN_CHAT_ID,
  nvdApiKey: process.env.NVD_API_KEY
};
