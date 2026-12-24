# Security Update Monitor

Сервис раз в 30 минут проверяет официальные релизные источники Apple, Android и Chrome, обогащает CVE данными CISA KEV/NVD и отправляет критические и важные обновления в Telegram.

## Запуск

1. Создать бота через @BotFather и добавить бота администратором канала.
2. Скопировать `.env.example` в `.env`.
3. Указать `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHANNEL_ID` и, опционально, `TELEGRAM_ADMIN_CHAT_ID` и `NVD_API_KEY`.
4. Запустить:

```powershell
npm start
```

Однократная проверка:

```powershell
node src/index.js --once
```

Docker:

```powershell
docker build -t security-update-monitor .
docker run -d --name security-monitor --env-file .env -v security-monitor-data:/app/data security-update-monitor
```

SQLite хранит ключи дедупликации в `data/monitor.sqlite`. Повторный алерт для одного ключа подавляется в течение 24 часов.
