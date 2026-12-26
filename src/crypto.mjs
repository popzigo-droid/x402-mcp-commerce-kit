/**
 * Pure Web Crypto helpers (compatible with Node.js >=22 and edge runtimes).
 * Zero node:* dependencies.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export function bytesToHex(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function encodeBase64Utf8(str) {
  const bytes = encoder.encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function decodeBase64Utf8Strict(b64) {
  if (typeof b64 !== "string") return null;
  const trimmed = b64.trim();
  if (!trimmed || trimmed.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    return null;
  }
  let binary;
  try {
    binary = atob(trimmed);
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  try {
    return decoder.decode(bytes);
  } catch {
    return null;
  }
}

export async function sha256Hex(input) {
  const data = typeof input === "string" ? encoder.encode(input) : input;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return bytesToHex(digest);
}

export async function timingSafeEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const [ha, hb] = await Promise.all([
    globalThis.crypto.subtle.digest("SHA-256", encoder.encode(a)),
    globalThis.crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  const aa = new Uint8Array(ha);
  const bb = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < aa.length; i++) {
    diff |= aa[i] ^ bb[i];
  }
  return diff === 0;
}

export function isValidEvmAddress(addr) {
  return typeof addr === "string" && /^0x[a-fA-F0-9]{40}$/.test(addr.trim());
}

export function isValidHex32(val) {
  return typeof val === "string" && /^0x[a-fA-F0-9]{64}$/.test(val.trim());
}

export function isValidEvmSignatureHex(sig) {
  // Standard 65-byte ECDSA signature (r+s+v) or ERC-1271/6492 wrapped hex signature (min 65 bytes).
  return typeof sig === "string" && /^0x[a-fA-F0-9]{130,}$/.test(sig.trim()) && sig.trim().length % 2 === 0;
}
