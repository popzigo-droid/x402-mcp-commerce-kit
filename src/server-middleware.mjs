/**
 * Server-side HTTP 402 (x402 v2) middleware for MCP JSON-RPC 2.0 endpoints.
 *
 * - Free discovery methods (initialize, ping, tools/list) bypass payment.
 * - Paid tools/call invocations require a valid PAYMENT-SIGNATURE header.
 * - Fail-closed when payTo is missing or invalid (returns 503, never gives paid tools away).
 * - Atomic replay protection across both payment-header SHA-256 and EIP-3009 nonce.
 */

import {
  BASE_MAINNET_CAIP2,
  DEFAULT_FACILITATOR_URL,
  DEFAULT_PRICE_USDC_UNITS,
  FREE_MCP_METHODS,
  HEADER_LEGACY_X_PAYMENT,
  HEADER_PAYMENT_REQUIRED,
  HEADER_PAYMENT_RESPONSE,
  HEADER_PAYMENT_SIGNATURE,
  MAX_MCP_REQUEST_BYTES,
} from "./constants.mjs";
import { isValidEvmAddress, sha256Hex } from "./crypto.mjs";
import { verifyAndSettleWithFacilitator } from "./facilitator.mjs";
import {
  buildPaymentRequiredChallenge,
  buildReceipt,
  decodePaymentSignatureHeader,
  encodePaymentRequiredHeader,
  encodePaymentResponseHeader,
  parseUsdcUnits,
  validatePaymentAgainstRequirement,
} from "./protocol.mjs";
import { ReplayProtectionCache } from "./replay-cache.mjs";
import { validateBuilderCode } from "./security.mjs";

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Access-Control-Expose-Headers": `${HEADER_PAYMENT_REQUIRED}, ${HEADER_PAYMENT_RESPONSE}`,
      ...headers,
    },
  });
}

function resolveToolPriceUnits(toolName, defaultPriceUnits, toolPricing) {
  if (toolPricing && Object.prototype.hasOwnProperty.call(toolPricing, toolName)) {
    return parseUsdcUnits(toolPricing[toolName]);
  }
  return parseUsdcUnits(defaultPriceUnits);
}

export function createX402McpMiddleware({
  payTo,
  priceUsdcUnits = DEFAULT_PRICE_USDC_UNITS,
  network = BASE_MAINNET_CAIP2,
  asset = null,
  toolPricing = {},
  facilitatorUrl = DEFAULT_FACILITATOR_URL,
  facilitatorImpl = null,
  fetchImpl = globalThis.fetch,
  replayCache = new ReplayProtectionCache(),
  allowLegacyXPaymentHeader = false,
  builderCode = null,
  settle = true,
  nowMsFn = () => Date.now(),
  handler,
}) {
  if (typeof handler !== "function") {
    throw new TypeError("handler function is required.");
  }
  const bc = validateBuilderCode(builderCode);
  if (!bc.ok) {
    throw new Error(`Invalid builderCode: ${bc.error}`);
  }
  const defaultUnits = parseUsdcUnits(priceUsdcUnits);

  return async function handleMcpRequest(request) {
    if (request.method !== "POST") {
      return jsonResponse({ error: "Method Not Allowed — use POST for MCP JSON-RPC 2.0." }, 405);
    }

    const contentLen = Number(request.headers.get("content-length") || "0");
    if (Number.isFinite(contentLen) && contentLen > MAX_MCP_REQUEST_BYTES) {
      return jsonResponse({ error: "Request body exceeds maximum allowed size." }, 413);
    }

    let rawBody;
    try {
      rawBody = await request.text();
    } catch {
      return jsonResponse({ error: "Failed to read request body." }, 400);
    }
    if (new TextEncoder().encode(rawBody).byteLength > MAX_MCP_REQUEST_BYTES) {
      return jsonResponse({ error: "Request body exceeds maximum allowed size." }, 413);
    }

    let rpc;
    try {
      rpc = JSON.parse(rawBody);
    } catch {
      return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
    }
    if (!rpc || rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
      return jsonResponse({ jsonrpc: "2.0", id: rpc?.id ?? null, error: { code: -32600, message: "Invalid Request" } }, 400);
    }

    // Free MCP lifecycle / discovery calls pass straight through.
    if (FREE_MCP_METHODS.has(rpc.method)) {
      const result = await handler(rpc, { paid: false, receipt: null });
      return jsonResponse(result, 200);
    }

    if (rpc.method !== "tools/call") {
      const result = await handler(rpc, { paid: false, receipt: null });
      return jsonResponse(result, 200);
    }

    const toolName = String(rpc?.params?.name || "");
    const priceUnits = resolveToolPriceUnits(toolName, defaultUnits, toolPricing);
    if (priceUnits === 0n) {
      const result = await handler(rpc, { paid: false, receipt: null });
      return jsonResponse(result, 200);
    }

    // Fail-closed when merchant wallet is not properly configured.
    if (!isValidEvmAddress(payTo)) {
      return jsonResponse(
        { error: "x402 gateway misconfigured: payTo EVM address unset or invalid (fail-closed)." },
        503
      );
    }

    const challenge = buildPaymentRequiredChallenge({
      resourceUrl: request.url,
      payTo,
      priceUsdcUnits: priceUnits,
      network,
      asset,
      description: `MCP tool '${toolName || "unknown"}' call on Base`,
      builderCode: bc.code,
      toolName: toolName || null,
    });
    const requirement = challenge.accepts[0];
    const challengeHeader = encodePaymentRequiredHeader(challenge);

    let paymentHeader = request.headers.get(HEADER_PAYMENT_SIGNATURE);
    if (!paymentHeader && allowLegacyXPaymentHeader) {
      paymentHeader = request.headers.get(HEADER_LEGACY_X_PAYMENT);
    }
    if (!paymentHeader) {
      return jsonResponse(challenge, 402, { [HEADER_PAYMENT_REQUIRED]: challengeHeader });
    }

    const decoded = decodePaymentSignatureHeader(paymentHeader);
    if (!decoded.ok) {
      return jsonResponse(
        { ...challenge, reason: decoded.error },
        402,
        { [HEADER_PAYMENT_REQUIRED]: challengeHeader }
      );
    }

    const nowMs = nowMsFn();
    const nowSec = Math.floor(nowMs / 1000);
    const localMatch = validatePaymentAgainstRequirement(decoded, requirement, nowSec);
    if (!localMatch.ok) {
      return jsonResponse(
        { ...challenge, reason: localMatch.error },
        402,
        { [HEADER_PAYMENT_REQUIRED]: challengeHeader }
      );
    }

    const paymentHash = await sha256Hex(decoded.raw);
    const auth = decoded.payment.payload.authorization;
    const nonceKey = `nonce:${decoded.payment.network}:${auth.from.toLowerCase()}:${auth.nonce.toLowerCase()}`;
    const replayKeys = [`sig:${paymentHash}`, nonceKey];

    const reservation = replayCache.reserve(replayKeys, nowMs);
    if (!reservation.ok) {
      return jsonResponse(
        {
          error: "Payment proof replay rejected.",
          reason: reservation.reason,
        },
        409
      );
    }

    let verification;
    try {
      if (typeof facilitatorImpl === "function") {
        verification = await facilitatorImpl({
          paymentHeader: decoded.raw,
          decodedPayment: decoded,
          requirements: requirement,
        });
      } else {
        verification = await verifyAndSettleWithFacilitator({
          paymentHeader: decoded.raw,
          requirements: requirement,
          facilitatorUrl,
          fetchImpl,
          settle,
        });
      }
    } catch (err) {
      replayCache.release(replayKeys);
      return jsonResponse(
        { ...challenge, reason: `facilitator_exception:${err instanceof Error ? err.message : String(err)}` },
        402,
        { [HEADER_PAYMENT_REQUIRED]: challengeHeader }
      );
    }

    if (!verification?.ok) {
      replayCache.release(replayKeys);
      return jsonResponse(
        { ...challenge, reason: String(verification?.reason || "verification_failed") },
        402,
        { [HEADER_PAYMENT_REQUIRED]: challengeHeader }
      );
    }

    const receipt = buildReceipt({
      paymentHash,
      txHash: verification.txHash || null,
      payer: verification.payer || auth.from,
      payTo: requirement.payTo,
      amountUnits: decoded.valueUnits,
      network: requirement.network,
      asset: requirement.asset,
      resourceUrl: request.url,
      toolName: toolName || null,
      builderCode: bc.code,
      mode: verification.mode || "remote_facilitator",
      settledAt: new Date(nowMs).toISOString(),
    });

    replayCache.commit(replayKeys, receipt, nowMs);

    const result = await handler(rpc, { paid: true, receipt });
    return jsonResponse(result, 200, {
      [HEADER_PAYMENT_RESPONSE]: encodePaymentResponseHeader(receipt),
    });
  };
}
