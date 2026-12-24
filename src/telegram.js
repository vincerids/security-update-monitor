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
  const marker =
    event.severity === "critical"
      ? "🔴"
      : event.severity === "important"
        ? "🟢"
        : "⚪";
  const platform = escapeHtml(event.platform || event.title);
  const fixedVersion = escapeHtml(event.fixedVersion);
  const updateTitle = fixedVersion
    ? `${platform} ${fixedVersion} Обновление`
    : `${platform} Обновление`;
  const lines = [`${marker} ${updateTitle}`];

  if (event.description) lines.push("", escapeHtml(event.description));

  if (event.cves?.length) {
    const cveText = event.cves.map(escapeHtml).join(", ");
    lines.push(cveText + (event.kev ? " · CISA KEV" : ""));
  }

  if (event.fixedVersion || event.discoveredAt) {
    const footer = [];
    if (event.fixedVersion) footer.push(`Исправлено в ${escapeHtml(event.fixedVersion)}`);
    if (event.discoveredAt) {
      const date = new Date(event.discoveredAt);
      if (!Number.isNaN(date.valueOf())) {
        footer.push(date.toLocaleDateString("ru-RU", {
          day: "numeric",
          month: "short",
          year: "numeric"
        }));
      }
    }
    lines.push("", footer.join(" · "));
  }

  return lines.join("\n");
}
