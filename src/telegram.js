const escapeHtml = (value) =>
  String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");

export async function sendTelegram(token, chatId, text) {
  if (!token || !chatId) {
    console.log(text);
    return;
  }

  const response = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      parse_mode: "HTML",
      disable_web_page_preview: true
    })
  });

  if (!response.ok) {
    throw new Error(`Telegram API ${response.status}: ${await response.text()}`);
  }
}

export function formatAlert(event) {
  const lines = [
    `${event.severity === "critical" ? "🔴 Критично" : "🟠 Важно"}: ${escapeHtml(event.title)}`
  ];
  lines.push(`Платформа: ${escapeHtml(event.platform)}`);
  if (event.affectedRange) lines.push(`Затронутые версии: ${escapeHtml(event.affectedRange)}`);
  if (event.fixedVersion) lines.push(`Исправлено в: ${escapeHtml(event.fixedVersion)}`);
  if (event.cves?.length) lines.push(`CVE: ${event.cves.map(escapeHtml).join(", ")}`);
  if (event.cvss !== null) lines.push(`CVSS: ${escapeHtml(event.cvss.toFixed(1))}`);
  if (event.kev) lines.push("CISA KEV: да");
  lines.push(`Описание: ${escapeHtml(event.description)}`);
  lines.push(`Обновиться можно здесь: ${escapeHtml(event.url)}`);
  lines.push(`Обнаружено: ${escapeHtml(event.discoveredAt)}`);
  lines.push("Рекомендация: установить обновление как можно быстрее.");
  return lines.join("\n");
}
