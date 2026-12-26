/**
 * x402 v2 challenge, payment-signature, and receipt codecs using exact BigInt USDC math.
 */

import {
  BASE_MAINNET_CAIP2,
  DEFAULT_MAX_TIMEOUT_SECONDS,
  MAX_PAYMENT_HEADER_BYTES,
  NETWORK_USDC_MAP,
  X402_VERSION,
} from "./constants.mjs";
import {
  decodeBase64Utf8Strict,
  encodeBase64Utf8,
  isValidEvmAddress,
  isValidEvmSignatureHex,
  isValidHex32,
} from "./crypto.mjs";
import { validateBuilderCode } from "./security.mjs";

export function parseUsdcUnits(value) {
  const s = typeof value === "bigint" ? value.toString() : String(value ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new TypeError(`Invalid USDC base-unit integer string: '${s}'`);
  }
  return BigInt(s);
}

export function formatUsdcUnits(units) {
  const n = parseUsdcUnits(units);
  const whole = n / 1_000_000n;
  const frac = (n % 1_000_000n).toString().padStart(6, "0");
  return `${whole}.${frac}`;
}

export function buildPaymentRequiredChallenge({
  resourceUrl,
  payTo,
  priceUsdcUnits,
  network = BASE_MAINNET_CAIP2,
  asset = null,
  description = "Metered MCP tool call via x402 v2 on Base",
  maxTimeoutSeconds = DEFAULT_MAX_TIMEOUT_SECONDS,
  builderCode = null,
  reason = "payment_required",
  toolName = null,
}) {
  if (!isValidEvmAddress(payTo)) {
    throw new Error("x402 payTo must be a valid EVM address (fail-closed).");
  }
  const units = parseUsdcUnits(priceUsdcUnits);
  if (units <= 0n) {
    throw new RangeError("x402 challenge amount must be strictly positive.");
  }
  const resolvedAsset = asset || NETWORK_USDC_MAP[network];
  if (!isValidEvmAddress(resolvedAsset)) {
    throw new Error(`Unsupported or missing USDC asset contract for network '${network}'.`);
  }
  const bc = validateBuilderCode(builderCode);
  if (!bc.ok) {
    throw new Error(`Invalid builderCode: ${bc.error}`);
  }
  const extra = { name: "USD Coin", version: "2" };
  if (bc.code) {
    extra.builderCode = bc.code;
  }

  return {
    x402Version: X402_VERSION,
    error: "Payment Required — attach a valid x402 v2 PAYMENT-SIGNATURE header.",
    reason,
    ...(toolName ? { tool: toolName } : {}),
    accepts: [
      {
        scheme: "exact",
        network,
        maxAmountRequired: units.toString(),
        resource: String(resourceUrl),
        description,
        mimeType: "application/json",
        payTo: payTo.trim(),
        maxTimeoutSeconds,
        asset: resolvedAsset,
        extra,
      },
    ],
  };
}

export function encodePaymentRequiredHeader(challenge) {
  return encodeBase64Utf8(JSON.stringify(challenge));
}

export function decodePaymentRequiredHeader(headerValue) {
  if (typeof headerValue !== "string" || headerValue.length > MAX_PAYMENT_HEADER_BYTES * 2) {
    return { ok: false, error: "invalid_payment_required_header_size" };
  }
  const text = decodeBase64Utf8Strict(headerValue);
  if (!text) return { ok: false, error: "invalid_base64_payment_required" };
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, error: "invalid_json_payment_required" };
  }
  if (!parsed || parsed.x402Version !== X402_VERSION || !Array.isArray(parsed.accepts) || parsed.accepts.length === 0) {
    return { ok: false, error: "unsupported_x402_challenge_schema" };
  }
  return { ok: true, challenge: parsed };
}

export function encodePaymentSignatureHeader(payload) {
  return encodeBase64Utf8(JSON.stringify(payload));
}

/**
 * Strictly decode and structurally validate an x402 v2 PAYMENT-SIGNATURE payload
 * carrying an EIP-3009 transferWithAuthorization descriptor.
 */
export function decodePaymentSignatureHeader(headerValue) {
  if (typeof headerValue !== "string") {
    return { ok: false, error: "missing_payment_header" };
  }
  const raw = headerValue.trim();
  if (!raw || raw.length < 16 || raw.length > MAX_PAYMENT_HEADER_BYTES) {
    return { ok: false, error: "invalid_payment_header_length" };
  }
  const jsonText = decodeBase64Utf8Strict(raw);
  if (!jsonText) {
    return { ok: false, error: "invalid_payment_header_base64" };
  }
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return { ok: false, error: "invalid_payment_header_json" };
  }
  if (!parsed || parsed.x402Version !== X402_VERSION || parsed.scheme !== "exact") {
    return { ok: false, error: "unsupported_payment_version_or_scheme" };
  }
  const auth = parsed?.payload?.authorization;
  const signature = parsed?.payload?.signature;
  if (!auth || typeof auth !== "object") {
    return { ok: false, error: "missing_eip3009_authorization" };
  }
  if (!isValidEvmAddress(auth.from) || !isValidEvmAddress(auth.to)) {
    return { ok: false, error: "invalid_authorization_address" };
  }
  let valueUnits;
  try {
    valueUnits = parseUsdcUnits(auth.value);
  } catch {
    return { ok: false, error: "invalid_authorization_value" };
  }
  if (valueUnits <= 0n) {
    return { ok: false, error: "authorization_value_must_be_positive" };
  }
  const validAfter = Number(auth.validAfter);
  const validBefore = Number(auth.validBefore);
  if (!Number.isInteger(validAfter) || !Number.isInteger(validBefore) || validBefore <= validAfter) {
    return { ok: false, error: "invalid_authorization_time_window" };
  }
  if (!isValidHex32(auth.nonce)) {
    return { ok: false, error: "invalid_authorization_nonce" };
  }
  if (!isValidEvmSignatureHex(signature)) {
    return { ok: false, error: "invalid_authorization_signature" };
  }
  if (!isValidEvmAddress(parsed.asset)) {
    return { ok: false, error: "invalid_payment_asset" };
  }
  if (typeof parsed.network !== "string" || !/^eip155:\d+$/.test(parsed.network)) {
    return { ok: false, error: "invalid_payment_network" };
  }
  return { ok: true, raw, payment: parsed, valueUnits };
}

export function validatePaymentAgainstRequirement(decodedPayment, requirement, nowSec = Math.floor(Date.now() / 1000)) {
  const { payment, valueUnits } = decodedPayment;
  const auth = payment.payload.authorization;

  if (payment.network !== requirement.network) {
    return { ok: false, error: "network_mismatch" };
  }
  if (payment.asset.toLowerCase() !== requirement.asset.toLowerCase()) {
    return { ok: false, error: "asset_mismatch" };
  }
  if (auth.to.toLowerCase() !== requirement.payTo.toLowerCase()) {
    return { ok: false, error: "pay_to_mismatch" };
  }
  const requiredUnits = parseUsdcUnits(requirement.maxAmountRequired);
  if (valueUnits < requiredUnits) {
    return { ok: false, error: "insufficient_payment_amount" };
  }
  if (nowSec < Number(auth.validAfter)) {
    return { ok: false, error: "authorization_not_yet_valid" };
  }
  if (nowSec >= Number(auth.validBefore)) {
    return { ok: false, error: "authorization_expired" };
  }
  return { ok: true };
}

export function buildReceipt({
  paymentHash,
  txHash = null,
  payer,
  payTo,
  amountUnits,
  network,
  asset,
  resourceUrl,
  toolName = null,
  builderCode = null,
  mode = "remote_facilitator",
  settledAt = new Date().toISOString(),
}) {
  return {
    x402Version: X402_VERSION,
    status: "settled",
    mode,
    paymentHash,
    txHash,
    payer,
    payTo,
    amountUnits: parseUsdcUnits(amountUnits).toString(),
    amountUsdc: formatUsdcUnits(amountUnits),
    network,
    asset,
    resource: resourceUrl,
    tool: toolName,
    ...(builderCode ? { builderCode } : {}),
    settledAt,
  };
}

export function encodePaymentResponseHeader(receipt) {
  return encodeBase64Utf8(JSON.stringify(receipt));
}

export function decodePaymentResponseHeader(headerValue) {
  const text = decodeBase64Utf8Strict(headerValue);
  if (!text) return { ok: false, error: "invalid_payment_response_base64" };
  try {
    const parsed = JSON.parse(text);
    if (!parsed || parsed.x402Version !== X402_VERSION || parsed.status !== "settled") {
      return { ok: false, error: "invalid_payment_response_schema" };
    }
    return { ok: true, receipt: parsed };
  } catch {
    return { ok: false, error: "invalid_payment_response_json" };
  }
}
