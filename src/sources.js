const decoder = new TextDecoder();

export async function fetchText(url) {
  const response = await fetch(url, {
    headers: { "user-agent": "security-update-monitor/1.0" },
    signal: AbortSignal.timeout(20_000)
  });
  if (!response.ok) throw new Error(`HTTP ${response.status} ${url}`);
  return decoder.decode(await response.arrayBuffer());
}

export async function fetchJson(url) {
  const response = await fetch(url, {
    headers: { "user-agent": "security-update-monitor/1.0" },
    signal: AbortSignal.timeout(20_000)
  });
  if (!response.ok) throw new Error(`HTTP ${response.status} ${url}`);
  return response.json();
}

function decodeHtml(value) {
  return value
    .replaceAll(/&amp;/gi, "&")
    .replaceAll(/&lt;/gi, "<")
    .replaceAll(/&gt;/gi, ">")
    .replaceAll(/&#x27;/gi, "'")
    .replaceAll(/&quot;/gi, '"')
    .replaceAll(/&nbsp;/gi, " ")
    .replaceAll(/<[^>]+>/g, " ")
    .replaceAll(/\s+/g, " ")
    .trim();
}

function rssTag(item, tag) {
  const match = item.match(new RegExp(`<${tag}(?:[^>]*)>([\\s\\S]*?)<\\/${tag}>`, "i"));
  return match ? decodeHtml(match[1].replace(/^<!\[CDATA\[|\]\]>$/g, "")) : "";
}

export async function fetchChromeEvents() {
  const url = "https://chromereleases.googleblog.com/feeds/posts/default?alt=rss";
  const xml = await fetchText(url);
  const entries = xml.includes("<entry")
    ? [...xml.matchAll(/<entry>([\s\S]*?)<\/entry>/gi)]
    : [...xml.matchAll(/<item>([\s\S]*?)<\/item>/gi)];
  return entries.map((match) => {
    const item = match[1];
    const title = rssTag(item, "title");
    const links = [...item.matchAll(/<link\b([^>]*)>/gi)]
      .map((linkMatch) => {
        const attributes = linkMatch[1];
        const href = attributes.match(/href=["']([^"']+)["']/i)?.[1];
        const rel = attributes.match(/rel=["']([^"']+)["']/i)?.[1];
        return { href, rel };
      })
      .filter((link) => link.href);
    const link =
      links.find((link) => link.rel === "alternate")?.href ||
      links.find((link) => link.href && !link.href.includes("/comments/"))?.href ||
      rssTag(item, "link");
    const description = rssTag(item, "content") || rssTag(item, "description") || rssTag(item, "summary");
    const pubDate = rssTag(item, "published") || rssTag(item, "updated") || rssTag(item, "pubDate");
    const fixed = description.match(/\b\d+\.\d+\.\d+\.\d+\b/)?.[0];
    const platform = /ChromeOS/i.test(`${title} ${description}`)
      ? "ChromeOS"
      : /iOS/i.test(`${title} ${description}`)
        ? "Chrome on iOS"
        : /Android/i.test(`${title} ${description}`)
          ? "Chrome on Android"
          : "Chrome Desktop";
    return {
      platform,
      title,
      affectedRange: "Не указано в релизном сообщении",
      fixedVersion: fixed || null,
      description: description.slice(0, 500),
      url: link,
      cves: [...new Set((`${title} ${description}`).match(/CVE-\d{4}-\d+/gi) || [])],
      cvss: null,
      kev: false,
      exploited: false,
      vendorSeverity: title,
      discoveredAt: pubDate ? new Date(pubDate).toISOString() : new Date().toISOString()
    };
  }).filter((event) => event.title && /Chrome|Stable Channel/i.test(event.title));
}

export async function fetchAppleEvents() {
  const url = "https://support.apple.com/en-us/100100";
  const html = await fetchText(url);
  const events = [];
  for (const match of html.matchAll(/<a[^>]+href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi)) {
    const title = decodeHtml(match[2]);
    if (!/(iOS|iPadOS|macOS|watchOS|tvOS|visionOS)/i.test(title)) continue;
    if (!/security/i.test(title)) continue;
    const fixed = title.match(/\b\d+(?:\.\d+){1,3}\b/)?.[0];
    const platform = /iOS|iPadOS/i.test(title) ? "iOS/iPadOS" : "Apple OS";
    const href = match[1].startsWith("http") ? match[1] : new URL(match[1], url).href;
    events.push({
      platform,
      title,
      affectedRange: "Не указано в сводке; уточняется в advisory",
      fixedVersion: fixed || null,
      description: title,
      url: href,
      cves: [],
      cvss: null,
      kev: false,
      exploited: false,
      vendorSeverity: null,
      discoveredAt: new Date().toISOString()
    });
  }
  return events.filter((event, index, all) => all.findIndex((item) => item.url === event.url) === index);
}

export async function fetchAndroidEvents() {
  const events = [];
  const now = new Date();
  for (let offset = 0; offset < 3; offset++) {
    const date = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - offset, 1));
    const month = `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, "0")}`;
    const absolute = `https://source.android.com/docs/security/bulletin/${month}-01`;
    try {
      const html = await fetchText(absolute);
      if (!html.includes("Android Security Bulletin")) continue;
      events.push({
        platform: "Android",
        title: `Android Security Bulletin ${month}`,
        affectedRange: "Затронутые версии перечислены в security bulletin",
        fixedVersion: "Обновление security patch level",
        description: "Официальный бюллетень безопасности Android.",
        url: absolute,
        cves: [],
        cvss: null,
        kev: false,
        exploited: false,
        vendorSeverity: null,
        discoveredAt: new Date().toISOString()
      });
    } catch {
      // A future or unpublished bulletin may not exist yet.
    }
  }
  return events;
}

export async function fetchKevCves() {
  const data = await fetchJson("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
  return new Set((data.vulnerabilities || []).map((item) => item.cveID));
}
