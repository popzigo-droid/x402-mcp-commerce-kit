/**
 * Client-side AI agent adapter for calling x402 v2 paid MCP tools on Base.
 *
 * Enforces strict client-side spending policies before invoking the pluggable signer:
 * - maxPerCallUsdcUnits (exact BigInt cap per request)
 * - maxSessionUsdcUnits (exact BigInt cumulative cap per agent session)
 * - allowedNetworks (defaults strictly to ["eip155:8453"])
 * - optional allowedPayTo merchant allowlist
 * - max 1 automatic payment retry (never loops on repeated 402 responses)
 */

import {
  BASE_MAINNET_CAIP2,
  HEADER_PAYMENT_REQUIRED,
  HEADER_PAYMENT_RESPONSE,
  HEADER_PAYMENT_SIGNATURE,
  NETWORK_USDC_MAP,
} from "./constants.mjs";
import {
  decodePaymentRequiredHeader,
  decodePaymentResponseHeader,
  encodePaymentSignatureHeader,
  formatUsdcUnits,
  parseUsdcUnits,
} from "./protocol.mjs";

export class X402PolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "X402PolicyError";
    this.code = code;
  }
}

export class X402McpAgentClient {
  constructor({
    signer,
    fetchImpl = globalThis.fetch,
    maxPerCallUsdcUnits = "100000", // $0.10 default safety cap per call
    maxSessionUsdcUnits = "1000000", // $1.00 default safety cap per session
    allowedNetworks = [BASE_MAINNET_CAIP2],
    allowedPayTo = null,
  }) {
    if (typeof signer !== "function") {
      throw new TypeError("A pluggable signer callback function is required.");
    }
    this.signer = signer;
    this.fetchImpl = fetchImpl;
    this.maxPerCallUsdcUnits = parseUsdcUnits(maxPerCallUsdcUnits);
    this.maxSessionUsdcUnits = parseUsdcUnits(maxSessionUsdcUnits);
    this.allowedNetworks = new Set(allowedNetworks);
    this.allowedPayTo = allowedPayTo ? new Set(allowedPayTo.map((a) => a.toLowerCase())) : null;
    this.spentUsdcUnits = 0n;
    this.receipts = [];
  }

  _selectOption(challenge) {
    for (const option of challenge.accepts) {
      if (option?.scheme !== "exact") continue;
      if (!this.allowedNetworks.has(option.network)) continue;
      const expectedAsset = NETWORK_USDC_MAP[option.network];
      if (!expectedAsset || String(option.asset || "").toLowerCase() !== expectedAsset.toLowerCase()) {
        continue;
      }
      if (this.allowedPayTo && !this.allowedPayTo.has(String(option.payTo || "").toLowerCase())) {
        continue;
      }
      const amount = parseUsdcUnits(option.maxAmountRequired);
      if (amount > this.maxPerCallUsdcUnits) {
        throw new X402PolicyError(
          "per_call_cap_exceeded",
          `Requested ${formatUsdcUnits(amount)} USDC exceeds per-call cap ${formatUsdcUnits(this.maxPerCallUsdcUnits)} USDC.`
        );
      }
      if (this.spentUsdcUnits + amount > this.maxSessionUsdcUnits) {
        throw new X402PolicyError(
          "session_cap_exceeded",
          `Cumulative spend would exceed session cap ${formatUsdcUnits(this.maxSessionUsdcUnits)} USDC.`
        );
      }
      return { option, amount };
    }
    throw new X402PolicyError(
      "no_acceptable_payment_option",
      "No x402 payment requirement matched the agent's network, asset, and merchant allowlists."
    );
  }

  async callTool(endpointUrl, toolName, args = {}, id = 1) {
    const rpcBody = JSON.stringify({
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name: toolName, arguments: args },
    });

    const firstResp = await this.fetchImpl(endpointUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: rpcBody,
    });

    if (firstResp.status !== 402) {
      const body = await firstResp.json();
      return { status: firstResp.status, paid: false, body, receipt: null };
    }

    const reqHeader = firstResp.headers.get(HEADER_PAYMENT_REQUIRED);
    let challenge;
    if (reqHeader) {
      const decoded = decodePaymentRequiredHeader(reqHeader);
      if (!decoded.ok) {
        throw new X402PolicyError(decoded.error, `Failed to decode PAYMENT-REQUIRED header: ${decoded.error}`);
      }
      challenge = decoded.challenge;
    } else {
      challenge = await firstResp.json();
    }

    const { option, amount } = this._selectOption(challenge);
    const signedPayload = await this.signer(option, {
      endpointUrl,
      toolName,
      amountUnits: amount,
      amountUsdc: formatUsdcUnits(amount),
    });
    const paymentHeader =
      typeof signedPayload === "string" ? signedPayload : encodePaymentSignatureHeader(signedPayload);

    const retryResp = await this.fetchImpl(endpointUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        [HEADER_PAYMENT_SIGNATURE]: paymentHeader,
      },
      body: rpcBody,
    });

    if (retryResp.status === 402) {
      const errBody = await retryResp.json().catch(() => ({}));
      throw new X402PolicyError(
        "payment_rejected_after_retry",
        `Server returned HTTP 402 again after payment attempt: ${errBody.reason || "rejected"}`
      );
    }

    const body = await retryResp.json();
    let receipt = null;
    const respHeader = retryResp.headers.get(HEADER_PAYMENT_RESPONSE);
    if (respHeader) {
      const decodedReceipt = decodePaymentResponseHeader(respHeader);
      if (decodedReceipt.ok) {
        receipt = decodedReceipt.receipt;
      }
    }

    if (retryResp.ok) {
      this.spentUsdcUnits += amount;
      if (receipt) this.receipts.push(receipt);
    }

    return { status: retryResp.status, paid: retryResp.ok, body, receipt };
  }

  getLedgerSummary() {
    return {
      spentUsdcUnits: this.spentUsdcUnits.toString(),
      spentUsdc: formatUsdcUnits(this.spentUsdcUnits),
      remainingSessionUsdcUnits: (this.maxSessionUsdcUnits - this.spentUsdcUnits).toString(),
      receiptCount: this.receipts.length,
    };
  }
}
