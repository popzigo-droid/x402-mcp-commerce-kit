import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  BASE_MAINNET_CAIP2,
  BASE_MAINNET_USDC,
  BASE_SEPOLIA_CAIP2,
  BASE_SEPOLIA_USDC,
  HEADER_LEGACY_X_PAYMENT,
  HEADER_PAYMENT_REQUIRED,
  HEADER_PAYMENT_RESPONSE,
  HEADER_PAYMENT_SIGNATURE,
  ReplayProtectionCache,
  X402McpAgentClient,
  X402PolicyError,
  buildPaymentRequiredChallenge,
  createLocalTestFacilitator,
  createX402McpMiddleware,
  decodePaymentRequiredHeader,
  decodePaymentResponseHeader,
  decodePaymentSignatureHeader,
  encodePaymentRequiredHeader,
  encodePaymentSignatureHeader,
  formatUsdcUnits,
  parseUsdcUnits,
  validateBuilderCode,
  validatePaymentAgainstRequirement,
  validatePublicHttpsEndpoint,
  verifyAndSettleWithFacilitator,
} from "../src/index.mjs";

const MERCHANT = "0x1111111111111111111111111111111111111111";
const OTHER_MERCHANT = "0x3333333333333333333333333333333333333333";
const PAYER = "0x2222222222222222222222222222222222222222";

function makeSignedHeader({
  to = MERCHANT,
  value = "20000",
  network = BASE_MAINNET_CAIP2,
  asset = BASE_MAINNET_USDC,
  nonce = `0x${"01".repeat(32)}`,
  validAfter = null,
  validBefore = null,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  return encodePaymentSignatureHeader({
    x402Version: 2,
    scheme: "exact",
    network,
    asset,
    payload: {
      signature: `0x${"ab".repeat(65)}`,
      authorization: {
        from: PAYER,
        to,
        value,
        validAfter: String(validAfter ?? nowSec - 10),
        validBefore: String(validBefore ?? nowSec + 60),
        nonce,
      },
    },
  });
}

function makeRpcRequest(method, params = {}, headers = {}, url = "https://mcp.example.org/mcp") {
  return new Request(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
}

function okHandler(rpc, ctx) {
  if (rpc.method === "tools/list") {
    return { jsonrpc: "2.0", id: rpc.id, result: { tools: [{ name: "audit" }, { name: "free_ping" }] } };
  }
  return {
    jsonrpc: "2.0",
    id: rpc.id,
    result: { ok: true, paid: ctx.paid, txHash: ctx.receipt?.txHash ?? null },
  };
}

describe("x402 v2 protocol codecs and exact USDC math", () => {
  it("parses and formats exact BigInt USDC base units", () => {
    assert.equal(parseUsdcUnits("20000"), 20000n);
    assert.equal(formatUsdcUnits("20000"), "0.020000");
    assert.equal(formatUsdcUnits("1500000"), "1.500000");
    assert.throws(() => parseUsdcUnits("0.02"), TypeError);
    assert.throws(() => parseUsdcUnits("-100"), TypeError);
  });

  it("builds and roundtrips PAYMENT-REQUIRED challenge with builderCode", () => {
    const ch = buildPaymentRequiredChallenge({
      resourceUrl: "https://mcp.example.org/mcp",
      payTo: MERCHANT,
      priceUsdcUnits: "25000",
      builderCode: "base_x402_kit",
      toolName: "audit",
    });
    assert.equal(ch.x402Version, 2);
    assert.equal(ch.accepts[0].network, BASE_MAINNET_CAIP2);
    assert.equal(ch.accepts[0].asset, BASE_MAINNET_USDC);
    assert.equal(ch.accepts[0].extra.builderCode, "base_x402_kit");
    const decoded = decodePaymentRequiredHeader(encodePaymentRequiredHeader(ch));
    assert.equal(decoded.ok, true);
    assert.equal(decoded.challenge.accepts[0].maxAmountRequired, "25000");
  });

  it("rejects invalid payTo or non-positive amount on challenge creation", () => {
    assert.throws(() => buildPaymentRequiredChallenge({ resourceUrl: "https://x.org", payTo: "bad", priceUsdcUnits: "100" }));
    assert.throws(() => buildPaymentRequiredChallenge({ resourceUrl: "https://x.org", payTo: MERCHANT, priceUsdcUnits: "0" }));
  });

  it("validates and rejects malformed PAYMENT-SIGNATURE payloads", () => {
    const valid = decodePaymentSignatureHeader(makeSignedHeader());
    assert.equal(valid.ok, true);
    assert.equal(valid.valueUnits, 20000n);

    assert.equal(decodePaymentSignatureHeader("short").ok, false);
    assert.equal(decodePaymentSignatureHeader("not!valid!base64!!!").ok, false);
    const badNonce = encodePaymentSignatureHeader({
      x402Version: 2,
      scheme: "exact",
      network: BASE_MAINNET_CAIP2,
      asset: BASE_MAINNET_USDC,
      payload: {
        signature: `0x${"ab".repeat(65)}`,
        authorization: {
          from: PAYER,
          to: MERCHANT,
          value: "20000",
          validAfter: "1",
          validBefore: "9999999999",
          nonce: "0x1234",
        },
      },
    });
    assert.equal(decodePaymentSignatureHeader(badNonce).error, "invalid_authorization_nonce");
  });

  it("enforces exact requirement matching including time window and amount", () => {
    const ch = buildPaymentRequiredChallenge({
      resourceUrl: "https://mcp.example.org/mcp",
      payTo: MERCHANT,
      priceUsdcUnits: "20000",
    });
    const req = ch.accepts[0];
    const now = 1_800_000_000;

    assert.equal(validatePaymentAgainstRequirement(decodePaymentSignatureHeader(makeSignedHeader({ nowSec: now })), req, now).ok, true);
    assert.equal(
      validatePaymentAgainstRequirement(decodePaymentSignatureHeader(makeSignedHeader({ value: "19999", nowSec: now })), req, now).error,
      "insufficient_payment_amount"
    );
    assert.equal(
      validatePaymentAgainstRequirement(decodePaymentSignatureHeader(makeSignedHeader({ to: OTHER_MERCHANT, nowSec: now })), req, now).error,
      "pay_to_mismatch"
    );
    assert.equal(
      validatePaymentAgainstRequirement(decodePaymentSignatureHeader(makeSignedHeader({ network: BASE_SEPOLIA_CAIP2, asset: BASE_SEPOLIA_USDC, nowSec: now })), req, now).error,
      "network_mismatch"
    );
    assert.equal(
      validatePaymentAgainstRequirement(decodePaymentSignatureHeader(makeSignedHeader({ validBefore: now - 1, nowSec: now })), req, now).error,
      "authorization_expired"
    );
    assert.equal(
      validatePaymentAgainstRequirement(decodePaymentSignatureHeader(makeSignedHeader({ validAfter: now + 30, nowSec: now })), req, now).error,
      "authorization_not_yet_valid"
    );
  });
});

describe("Security guards and replay protection", () => {
  it("blocks SSRF unsafe facilitator endpoints", () => {
    for (const bad of [
      "http://x402.org/facilitator",
      "https://localhost/facilitator",
      "https://127.0.0.1/facilitator",
      "https://10.0.0.5/facilitator",
      "https://172.16.0.1/facilitator",
      "https://user:pass@x402.org/facilitator",
      "https://x402.org:8443/facilitator",
      "https://service.internal/facilitator",
    ]) {
      assert.equal(validatePublicHttpsEndpoint(bad).ok, false, `Should block ${bad}`);
    }
    assert.equal(validatePublicHttpsEndpoint("https://x402.org/facilitator/").url, "https://x402.org/facilitator");
  });

  it("validates Base Builder Code attribution tag format", () => {
    assert.equal(validateBuilderCode("base_x402_kit").ok, true);
    assert.equal(validateBuilderCode(null).code, null);
    assert.equal(validateBuilderCode("a").ok, false);
    assert.equal(validateBuilderCode("bad code!").ok, false);
  });

  it("prevents replay and supports atomic release on failed verification", () => {
    const cache = new ReplayProtectionCache({ ttlMs: 1000, maxEntries: 3 });
    assert.equal(cache.reserve(["k1", "n1"], 100).ok, true);
    assert.equal(cache.reserve(["k1"], 200).reason, "replay_in_flight");
    cache.release(["k1", "n1"]);
    assert.equal(cache.reserve(["k1", "n1"], 250).ok, true);
    cache.commit(["k1", "n1"], { txHash: "0xabc" }, 250);
    assert.equal(cache.reserve(["n1"], 300).reason, "replay_already_settled");
    assert.equal(cache.reserve(["n1"], 1300).ok, true); // Expired cleanly
  });

  it("evicts oldest entries when replay cache reaches maxEntries", () => {
    const cache = new ReplayProtectionCache({ ttlMs: 60_000, maxEntries: 2 });
    cache.reserve(["a"], 100);
    cache.reserve(["b"], 101);
    cache.reserve(["c"], 102);
    assert.equal(cache.stats(103).size, 2);
    assert.equal(cache.reserve(["a"], 103).ok, true);
  });
});

describe("Server middleware HTTP 402 flow", () => {
  it("allows free discovery methods and free-priced tools without payment", async () => {
    const mw = createX402McpMiddleware({
      payTo: MERCHANT,
      toolPricing: { free_ping: "0" },
      facilitatorImpl: createLocalTestFacilitator(),
      handler: okHandler,
    });
    assert.equal((await mw(makeRpcRequest("initialize"))).status, 200);
    assert.equal((await mw(makeRpcRequest("ping"))).status, 200);
    assert.equal((await mw(makeRpcRequest("tools/list"))).status, 200);
    const freeRes = await mw(makeRpcRequest("tools/call", { name: "free_ping" }));
    assert.equal(freeRes.status, 200);
    assert.equal((await freeRes.json()).result.paid, false);
  });

  it("fails closed with 503 when merchant payTo address is unset or invalid", async () => {
    const mw = createX402McpMiddleware({ payTo: "", handler: okHandler });
    const res = await mw(makeRpcRequest("tools/call", { name: "audit" }));
    assert.equal(res.status, 503);
  });

  it("returns 402 with PAYMENT-REQUIRED header when payment is missing", async () => {
    const mw = createX402McpMiddleware({
      payTo: MERCHANT,
      priceUsdcUnits: "20000",
      facilitatorImpl: createLocalTestFacilitator(),
      handler: okHandler,
    });
    const res = await mw(makeRpcRequest("tools/call", { name: "audit" }));
    assert.equal(res.status, 402);
    const hdr = res.headers.get(HEADER_PAYMENT_REQUIRED);
    assert.ok(hdr);
    const decoded = decodePaymentRequiredHeader(hdr);
    assert.equal(decoded.ok, true);
    assert.equal(decoded.challenge.accepts[0].maxAmountRequired, "20000");
  });

  it("accepts valid payment, returns PAYMENT-RESPONSE receipt, and blocks replay (409)", async () => {
    const mw = createX402McpMiddleware({
      payTo: MERCHANT,
      priceUsdcUnits: "20000",
      builderCode: "base_x402",
      facilitatorImpl: createLocalTestFacilitator(),
      handler: okHandler,
    });
    const sig = makeSignedHeader({ nonce: `0x${"11".repeat(32)}` });
    const first = await mw(makeRpcRequest("tools/call", { name: "audit" }, { [HEADER_PAYMENT_SIGNATURE]: sig }));
    assert.equal(first.status, 200);
    const receiptDecoded = decodePaymentResponseHeader(first.headers.get(HEADER_PAYMENT_RESPONSE));
    assert.equal(receiptDecoded.ok, true);
    assert.equal(receiptDecoded.receipt.mode, "local_simulated_facilitator");
    assert.equal(receiptDecoded.receipt.builderCode, "base_x402");
    assert.equal(receiptDecoded.receipt.amountUsdc, "0.020000");

    // Exact header replay blocked
    const replay1 = await mw(makeRpcRequest("tools/call", { name: "audit" }, { [HEADER_PAYMENT_SIGNATURE]: sig }));
    assert.equal(replay1.status, 409);

    // Same EIP-3009 nonce with different payment header amount also blocked
    const replay2 = await mw(
      makeRpcRequest(
        "tools/call",
        { name: "audit" },
        { [HEADER_PAYMENT_SIGNATURE]: makeSignedHeader({ nonce: `0x${"11".repeat(32)}`, value: "25000" }) }
      )
    );
    assert.equal(replay2.status, 409);
  });

  it("releases replay reservation when facilitator rejects payment", async () => {
    let shouldApprove = false;
    const mw = createX402McpMiddleware({
      payTo: MERCHANT,
      facilitatorImpl: async () => (shouldApprove ? { ok: true, txHash: "0xdead", mode: "test" } : { ok: false, reason: "temporary_fail" }),
      handler: okHandler,
    });
    const sig = makeSignedHeader({ nonce: `0x${"22".repeat(32)}` });
    const fail = await mw(makeRpcRequest("tools/call", { name: "audit" }, { [HEADER_PAYMENT_SIGNATURE]: sig }));
    assert.equal(fail.status, 402);

    shouldApprove = true;
    const retry = await mw(makeRpcRequest("tools/call", { name: "audit" }, { [HEADER_PAYMENT_SIGNATURE]: sig }));
    assert.equal(retry.status, 200);
  });

  it("supports legacy X-PAYMENT header only when explicitly opted in", async () => {
    const strictMw = createX402McpMiddleware({ payTo: MERCHANT, facilitatorImpl: createLocalTestFacilitator(), handler: okHandler });
    const sig = makeSignedHeader({ nonce: `0x${"33".repeat(32)}` });
    assert.equal((await strictMw(makeRpcRequest("tools/call", { name: "audit" }, { [HEADER_LEGACY_X_PAYMENT]: sig }))).status, 402);

    const legacyMw = createX402McpMiddleware({
      payTo: MERCHANT,
      allowLegacyXPaymentHeader: true,
      facilitatorImpl: createLocalTestFacilitator(),
      handler: okHandler,
    });
    assert.equal((await legacyMw(makeRpcRequest("tools/call", { name: "audit" }, { [HEADER_LEGACY_X_PAYMENT]: sig }))).status, 200);
  });

  it("rejects GET requests and oversized bodies and invalid JSON", async () => {
    const mw = createX402McpMiddleware({ payTo: MERCHANT, facilitatorImpl: createLocalTestFacilitator(), handler: okHandler });
    assert.equal((await mw(new Request("https://mcp.example.org/mcp", { method: "GET" }))).status, 405);
    assert.equal(
      (await mw(new Request("https://mcp.example.org/mcp", { method: "POST", body: "not-json" }))).status,
      400
    );
    assert.equal(
      (await mw(new Request("https://mcp.example.org/mcp", { method: "POST", body: "x".repeat(600_000) }))).status,
      413
    );
  });

  it("calls remote facilitator /verify and /settle and blocks unsafe URLs", async () => {
    const seen = [];
    const mockFetch = async (url, init) => {
      seen.push({ url, method: init.method, redirect: init.redirect });
      if (url.endsWith("/verify")) {
        return new Response(JSON.stringify({ isValid: true, payer: PAYER }), { status: 200 });
      }
      return new Response(JSON.stringify({ success: true, txHash: "0xbeef" }), { status: 200 });
    };
    const ch = buildPaymentRequiredChallenge({ resourceUrl: "https://mcp.example.org/mcp", payTo: MERCHANT, priceUsdcUnits: "20000" });
    const res = await verifyAndSettleWithFacilitator({
      paymentHeader: makeSignedHeader(),
      requirements: ch.accepts[0],
      facilitatorUrl: "https://x402.org/facilitator",
      fetchImpl: mockFetch,
    });
    assert.equal(res.ok, true);
    assert.equal(res.txHash, "0xbeef");
    assert.equal(seen.length, 2);
    assert.equal(seen[0].redirect, "manual");

    const blocked = await verifyAndSettleWithFacilitator({
      paymentHeader: makeSignedHeader(),
      requirements: ch.accepts[0],
      facilitatorUrl: "http://localhost:8080",
      fetchImpl: mockFetch,
    });
    assert.equal(blocked.ok, false);
    assert.ok(blocked.reason.startsWith("facilitator_blocked:"));
  });
});

describe("AI Agent client adapter and spending guards", () => {
  it("completes 402 -> sign -> retry -> receipt flow and tracks exact ledger", async () => {
    const mw = createX402McpMiddleware({
      payTo: MERCHANT,
      priceUsdcUnits: "20000",
      facilitatorImpl: createLocalTestFacilitator(),
      handler: okHandler,
    });
    let counter = 1;
    const agent = new X402McpAgentClient({
      maxPerCallUsdcUnits: "25000",
      maxSessionUsdcUnits: "40000",
      allowedPayTo: [MERCHANT],
      fetchImpl: (url, init) => mw(new Request(url, init)),
      signer: async (option) => makeSignedHeader({ to: option.payTo, value: option.maxAmountRequired, nonce: `0x${String(counter++).padStart(64, "0")}` }),
    });

    const r1 = await agent.callTool("https://mcp.example.org/mcp", "audit", { target: "a" });
    assert.equal(r1.status, 200);
    assert.equal(r1.paid, true);
    assert.ok(r1.receipt?.txHash);

    const r2 = await agent.callTool("https://mcp.example.org/mcp", "audit", { target: "b" });
    assert.equal(r2.paid, true);
    assert.equal(agent.getLedgerSummary().spentUsdc, "0.040000");

    await assert.rejects(
      () => agent.callTool("https://mcp.example.org/mcp", "audit", { target: "c" }),
      (err) => err instanceof X402PolicyError && err.code === "session_cap_exceeded"
    );
  });

  it("refuses to sign when price exceeds per-call cap or merchant is not allowlisted", async () => {
    const mw = createX402McpMiddleware({
      payTo: OTHER_MERCHANT,
      priceUsdcUnits: "100000",
      facilitatorImpl: createLocalTestFacilitator(),
      handler: okHandler,
    });
    let signerCalled = false;
    const agentHigh = new X402McpAgentClient({
      maxPerCallUsdcUnits: "50000",
      fetchImpl: (url, init) => mw(new Request(url, init)),
      signer: async () => {
        signerCalled = true;
        return makeSignedHeader();
      },
    });
    await assert.rejects(
      () => agentHigh.callTool("https://mcp.example.org/mcp", "audit"),
      (err) => err instanceof X402PolicyError && err.code === "per_call_cap_exceeded"
    );
    assert.equal(signerCalled, false);

    const agentAllow = new X402McpAgentClient({
      maxPerCallUsdcUnits: "200000",
      allowedPayTo: [MERCHANT],
      fetchImpl: (url, init) => mw(new Request(url, init)),
      signer: async () => {
        signerCalled = true;
        return makeSignedHeader();
      },
    });
    await assert.rejects(
      () => agentAllow.callTool("https://mcp.example.org/mcp", "audit"),
      (err) => err instanceof X402PolicyError && err.code === "no_acceptable_payment_option"
    );
    assert.equal(signerCalled, false);
  });

  it("stops after single retry if server keeps returning 402", async () => {
    let calls = 0;
    const mw = createX402McpMiddleware({
      payTo: MERCHANT,
      facilitatorImpl: async () => ({ ok: false, reason: "insufficient_balance" }),
      handler: okHandler,
    });
    const agent = new X402McpAgentClient({
      fetchImpl: (url, init) => {
        calls += 1;
        return mw(new Request(url, init));
      },
      signer: async (option) => makeSignedHeader({ to: option.payTo, value: option.maxAmountRequired }),
    });
    await assert.rejects(
      () => agent.callTool("https://mcp.example.org/mcp", "audit"),
      (err) => err instanceof X402PolicyError && err.code === "payment_rejected_after_retry"
    );
    assert.equal(calls, 2);
  });

  it("rejects unsupported network challenge on agent side without signing", async () => {
    const mw = createX402McpMiddleware({
      payTo: MERCHANT,
      network: BASE_SEPOLIA_CAIP2,
      facilitatorImpl: createLocalTestFacilitator(),
      handler: okHandler,
    });
    let signed = false;
    const agent = new X402McpAgentClient({
      allowedNetworks: [BASE_MAINNET_CAIP2],
      fetchImpl: (url, init) => mw(new Request(url, init)),
      signer: async () => {
        signed = true;
        return makeSignedHeader();
      },
    });
    await assert.rejects(
      () => agent.callTool("https://mcp.example.org/mcp", "audit"),
      (err) => err instanceof X402PolicyError && err.code === "no_acceptable_payment_option"
    );
    assert.equal(signed, false);
  });
});
