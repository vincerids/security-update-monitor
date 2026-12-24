export function classifyEvent({ cvss = null, kev = false, exploited = false, vendorSeverity = null }) {
  if (kev || exploited || (Number.isFinite(cvss) && cvss >= 8)) return "critical";
  if ((Number.isFinite(cvss) && cvss >= 6) || /critical/i.test(vendorSeverity || "")) return "important";
  return "low";
}
