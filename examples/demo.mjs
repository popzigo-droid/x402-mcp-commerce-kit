/**
 * Runnable offline end-to-end demo of x402 v2 agent commerce on Base (eip155:8453).
 * Uses the clearly labeled local_simulated_facilitator (zero real funds spent).
 */

import {
  BASE_MAINNET_CAIP2,
  X402McpAgentClient,
  createLocalTestFacilitator,
  createX402McpMiddleware,
} from "../src/index.mjs";

const MERCHANT = "0x1111111111111111111111111111111111111111";
const AGENT_WALLET = "0x2222222222222222222222222222222222222222";

const middleware = createX402McpMiddleware({
  payTo: MERCHANT,
  priceUsdcUnits: "20000", // $0.02 USDC
  network: BASE_MAINNET_CAIP2,
  builderCode: "demo_x402_mcp",
  facilitatorImpl: createLocalTestFacilitator(),
  handler: async (rpc, ctx) => {
    if (rpc.method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id: rpc.id,
        result: { tools: [{ name: "check_dns_policy", priceUsdc: "0.020000" }] },
      };
    }
    return {
      jsonrpc: "2.0",
      id: rpc.id,
      result: {
        content: [{ type: "text", text: `Checked ${rpc.params.arguments.domain} — PASS` }],
        paymentTx: ctx.receipt?.txHash ?? null,
      },
    };
  },
});

const agent = new X402McpAgentClient({
  maxPerCallUsdcUnits: "50000",
  maxSessionUsdcUnits: "100000",
  fetchImpl: async (url, init) => middleware(new Request(url, init)),
  signer: async (option) => {
    const now = Math.floor(Date.now() / 1000);
    const nonceHex = `0x${Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(32))).toString("hex")}`;
    return {
      x402Version: 2,
      scheme: "exact",
      network: option.network,
      asset: option.asset,
      payload: {
        signature: `0x${"ab".repeat(65)}`, // Demo placeholder (simulated facilitator only)
        authorization: {
          from: AGENT_WALLET,
          to: option.payTo,
          value: option.maxAmountRequired,
          validAfter: String(now - 5),
          validBefore: String(now + 60),
          nonce: nonceHex,
        },
      },
    };
  },
});

const resp = await agent.callTool("https://mcp.example.org/mcp", "check_dns_policy", { domain: "example.org" });
console.log("Tool call status:", resp.status, "paid:", resp.paid);
console.log("Receipt:", resp.receipt);
console.log("Ledger:", agent.getLedgerSummary());
