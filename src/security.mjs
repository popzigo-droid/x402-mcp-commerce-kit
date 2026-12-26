/**
 * SSRF guards and Base Builder Code attribution tag validator.
 */

const BLOCKED_SUFFIXES = [
  ".local",
  ".localhost",
  ".internal",
  ".lan",
  ".home",
  ".corp",
  ".arpa",
];

function isPrivateOrReservedIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

export function validatePublicHttpsEndpoint(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { ok: false, error: "empty_url" };
  }
  const candidate = rawUrl.trim();
  if (candidate.length > 2048) {
    return { ok: false, error: "url_too_long" };
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, error: "invalid_url_syntax" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "https_required" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "credentials_in_url_forbidden" };
  }
  if (parsed.port && parsed.port !== "443") {
    return { ok: false, error: "non_standard_port_blocked" };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host === "localhost" || !host.includes(".")) {
    return { ok: false, error: "internal_host_blocked" };
  }
  if (BLOCKED_SUFFIXES.some((sfx) => host.endsWith(sfx))) {
    return { ok: false, error: "private_suffix_blocked" };
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return { ok: false, error: isPrivateOrReservedIPv4(host) ? "private_ipv4_blocked" : "raw_ip_literal_blocked" };
  }
  if (host.includes(":") || /^0x[0-9a-f]+$/i.test(host) || /^\d+$/.test(host)) {
    return { ok: false, error: "encoded_or_ipv6_literal_blocked" };
  }
  return { ok: true, url: parsed.toString().replace(/\/$/, ""), origin: parsed.origin, host };
}

/**
 * Validate an optional Base Builder Code attribution tag (ERC-8021 compatible ASCII slug).
 */
export function validateBuilderCode(code) {
  if (code === undefined || code === null || code === "") {
    return { ok: true, code: null };
  }
  if (typeof code !== "string") {
    return { ok: false, error: "builder_code_must_be_string" };
  }
  const trimmed = code.trim();
  if (!/^[A-Za-z0-9_-]{3,32}$/.test(trimmed)) {
    return { ok: false, error: "builder_code_invalid_format" };
  }
  return { ok: true, code: trimmed };
}
