/**
 * Bounded TTL replay-protection cache with atomic reserve/commit/release semantics.
 * Prevents duplicate settlement and concurrent TOCTOU races on x402 payment proofs
 * and EIP-3009 authorization nonces.
 */

export class ReplayProtectionCache {
  constructor({ ttlMs = 300_000, maxEntries = 10_000 } = {}) {
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new RangeError("ttlMs must be a positive number.");
    }
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive integer.");
    }
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
    this._entries = new Map();
  }

  purgeExpired(nowMs = Date.now()) {
    let removed = 0;
    for (const [key, entry] of this._entries.entries()) {
      if (entry.expiresAt <= nowMs) {
        this._entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  _evictIfFull(nowMs) {
    if (this._entries.size < this.maxEntries) return;
    this.purgeExpired(nowMs);
    while (this._entries.size >= this.maxEntries) {
      const oldestKey = this._entries.keys().next().value;
      if (oldestKey === undefined) break;
      this._entries.delete(oldestKey);
    }
  }

  /**
   * Atomically reserve one or more replay keys (e.g., [paymentHash, nonceKey]).
   * Returns { ok: true } if all keys are fresh, otherwise { ok: false, reason, conflictKey }.
   */
  reserve(keys, nowMs = Date.now()) {
    const keyList = (Array.isArray(keys) ? keys : [keys]).filter((k) => typeof k === "string" && k.length > 0);
    if (keyList.length === 0) {
      return { ok: false, reason: "empty_replay_key" };
    }
    this.purgeExpired(nowMs);
    for (const key of keyList) {
      const existing = this._entries.get(key);
      if (existing) {
        return {
          ok: false,
          reason: existing.state === "committed" ? "replay_already_settled" : "replay_in_flight",
          conflictKey: key,
          receipt: existing.receipt ?? null,
        };
      }
    }
    for (const key of keyList) {
      this._evictIfFull(nowMs);
      this._entries.set(key, {
        state: "reserved",
        expiresAt: nowMs + this.ttlMs,
        receipt: null,
      });
    }
    return { ok: true, keys: keyList };
  }

  commit(keys, receipt = null, nowMs = Date.now()) {
    const keyList = Array.isArray(keys) ? keys : [keys];
    for (const key of keyList) {
      this._entries.set(key, {
        state: "committed",
        expiresAt: nowMs + this.ttlMs,
        receipt,
      });
    }
  }

  release(keys) {
    const keyList = Array.isArray(keys) ? keys : [keys];
    for (const key of keyList) {
      const existing = this._entries.get(key);
      if (existing && existing.state === "reserved") {
        this._entries.delete(key);
      }
    }
  }

  stats(nowMs = Date.now()) {
    this.purgeExpired(nowMs);
    let reserved = 0;
    let committed = 0;
    for (const entry of this._entries.values()) {
      if (entry.state === "committed") committed += 1;
      else reserved += 1;
    }
    return { size: this._entries.size, reserved, committed, maxEntries: this.maxEntries, ttlMs: this.ttlMs };
  }
}
