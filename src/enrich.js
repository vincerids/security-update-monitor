import { fetchJson, fetchText } from "./sources.js";

export async function enrichEvent(event, { kevCves = new Set(), nvdApiKey } = {}) {
  let cves = event.cves || [];

  if (event.url && cves.length === 0) {
    try {
      const details = await fetchText(event.url);
      cves = [...new Set(details.match(/CVE-\d{4}-\d+/gi) || [])].slice(0, 5);
    } catch {
      // The source alert remains useful even if the advisory page is unavailable.
    }
  }

  cves = cves.map((cve) => cve.toUpperCase()).slice(0, 5);
  let maxCvss = event.cvss;

  for (const cve of cves.slice(0, 5)) {
    try {
      const headers = nvdApiKey ? { "apiKey": nvdApiKey } : {};
      const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cve)}`;
      const response = await fetch(url, { headers, signal: AbortSignal.timeout(20_000) });
      if (!response.ok) continue;
      const data = await response.json();
      const metrics = data.vulnerabilities?.[0]?.cve?.metrics;
      const cvssScore =
        metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
        metrics?.cvssMetricV40?.[0]?.cvssData?.baseScore ??
        metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
        metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore ??
        null;
      if (cvssScore !== null) maxCvss = Math.max(maxCvss ?? 0, cvssScore);
    } catch {
      // One unavailable CVE enrichment must not block the alert.
    }
  }

  return {
    ...event,
    cves,
    cvss: maxCvss,
    kev: cves.some((cve) => kevCves.has(cve)),
    exploited: cves.some((cve) => kevCves.has(cve))
  };
}
