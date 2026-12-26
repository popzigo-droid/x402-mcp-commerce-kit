/**
 * Remote x402 facilitator HTTP client (SSRF-safe, fail-closed) plus a clearly labeled
 * deterministic local test facilitator for CI and offline demos.
 */

import { DEFAULT_FACILITATOR_TIMEOUT_MS, DEFAULT_FACILITATOR_URL, X402_VERSION } from "./constants.mjs";
import { sha256Hex } from "./crypto.mjs";
import { validatePaymentAgainstRequirement } from "./protocol.mjs";
import { validatePublicHttpsEndpoint } from "./security.mjs";

export async function verifyAndSettleWithFacilitator({
  paymentHeader,
  requirements,
  facilitatorUrl = DEFAULT_FACILITATOR_URL,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_FACILITATOR_TIMEOUT_MS,
  settle = true,
}) {
  const check = validatePublicHttpsEndpoint(facilitatorUrl);
  if (!check.ok) {
    return { ok: false, reason: `facilitator_blocked:${check.error}` };
  }

  const verifyUrl = `${check.url}/verify`;
  let verifyData;
  try {
    const resp = await fetchImpl(verifyUrl, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "x402-mcp-commerce-kit/1.0",
      },
      body: JSON.stringify({
        x402Version: X402_VERSION,
        paymentHeader,
        paymentRequirements: requirements,
      }),
    });
    if (!resp.ok) {
      return { ok: false, reason: `facilitator_verify_http_${resp.status}` };
    }
    verifyData = await resp.json();
  } catch (err) {
    return { ok: false, reason: `facilitator_verify_error:${err instanceof Error ? err.message : String(err)}` };
  }

  if (!(verifyData?.isValid === true || verifyData?.valid === true)) {
    return { ok: false, reason: String(verifyData?.invalidReason || "facilitator_rejected") };
  }

  if (!settle) {
    return {
      ok: true,
      mode: "remote_facilitator",
      txHash: verifyData?.txHash ? String(verifyData.txHash) : null,
      payer: verifyData?.payer ? String(verifyData.payer) : null,
    };
  }

  const settleUrl = `${check.url}/settle`;
  try {
    const resp = await fetchImpl(settleUrl, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": "x402-mcp-commerce-kit/1.0",
      },
      body: JSON.stringify({
        x402Version: X402_VERSION,
        paymentHeader,
        paymentRequirements: requirements,
      }),
    });
    if (!resp.ok) {
      return { ok: false, reason: `facilitator_settle_http_${resp.status}` };
    }
    const settleData = await resp.json();
    if (!(settleData?.success === true || settleData?.settled === true)) {
      return { ok: false, reason: String(settleData?.errorReason || "facilitator_settle_failed") };
    }
    return {
      ok: true,
      mode: "remote_facilitator",
      txHash: settleData?.txHash ? String(settleData.txHash) : (settleData?.transaction ? String(settleData.transaction) : null),
      payer: settleData?.payer ? String(settleData.payer) : (verifyData?.payer ? String(verifyData.payer) : null),
    };
  } catch (err) {
    return { ok: false, reason: `facilitator_settle_error:${err instanceof Error ? err.message : String(err)}` };
  }
}

/**
 * Deterministic local facilitator ONLY for unit tests and offline demos.
 * Does NOT submit transactions on Base mainnet; clearly labels receipts as simulated.
 */
export function createLocalTestFacilitator({ nowSecFn = () => Math.floor(Date.now() / 1000) } = {}) {
  return async ({ decodedPayment, requirements }) => {
    const match = validatePaymentAgainstRequirement(decodedPayment, requirements, nowSecFn());
    if (!match.ok) {
      return { ok: false, reason: match.error };
    }
    const txHash = `0x${await sha256Hex(`sim-tx:${decodedPayment.raw}`)}`;
    return {
      ok: true,
      mode: "local_simulated_facilitator",
      txHash,
      payer: decodedPayment.payment.payload.authorization.from,
    };
  };
}
