/**
 * x402 v2 protocol constants for Base agent commerce (zero external dependencies).
 */

export const X402_VERSION = 2;

export const BASE_MAINNET_CAIP2 = "eip155:8453";
export const BASE_SEPOLIA_CAIP2 = "eip155:84532";

export const BASE_MAINNET_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";

export const DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator";
export const DEFAULT_MAX_TIMEOUT_SECONDS = 60;
export const DEFAULT_PRICE_USDC_UNITS = "20000"; // $0.02 USDC (6 decimals)

export const MAX_PAYMENT_HEADER_BYTES = 8192;
export const MAX_MCP_REQUEST_BYTES = 524_288;
export const DEFAULT_FACILITATOR_TIMEOUT_MS = 6000;

export const HEADER_PAYMENT_REQUIRED = "PAYMENT-REQUIRED";
export const HEADER_PAYMENT_SIGNATURE = "PAYMENT-SIGNATURE";
export const HEADER_PAYMENT_RESPONSE = "PAYMENT-RESPONSE";
export const HEADER_LEGACY_X_PAYMENT = "X-PAYMENT";

export const FREE_MCP_METHODS = Object.freeze(
  new Set(["initialize", "notifications/initialized", "ping", "tools/list"])
);

export const NETWORK_USDC_MAP = Object.freeze({
  [BASE_MAINNET_CAIP2]: BASE_MAINNET_USDC,
  [BASE_SEPOLIA_CAIP2]: BASE_SEPOLIA_USDC,
});
