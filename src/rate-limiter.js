/**
 * Rate Limiter — Per-session sliding window rate limiting
 *
 * Detects sessions that make an abnormal number of tool calls
 * within a rolling time window. Fires a one-shot alert on the
 * first violation per burst, then stays quiet until the session
 * calms down.
 *
 * Config (all optional, sensible defaults apply):
 *   maxCalls  {number}  - Max calls allowed per window (default: 50)
 *   windowSec {number}  - Window length in seconds (default: 60)
 *   enabled   {boolean} - Master switch (default: true)
 */

class RateLimiter {
  /**
   * @param {object} config
   * @param {number} [config.maxCalls=50]
   * @param {number} [config.windowSec=60]
   * @param {boolean} [config.enabled=true]
   */
  constructor(config = {}) {
    this.maxCalls  = config.maxCalls  ?? 50;
    this.windowMs  = (config.windowSec ?? 60) * 1000;
    this.enabled   = config.enabled   !== false; // default true

    /** @type {Map<string, number[]>} sessionKey → call timestamps */
    this._windows = new Map();

    /** Sessions currently in a rate-limit violation burst */
    this._flagged = new Set();
  }

  // ─────────────────────────────────────────────
  // Public API
  // ─────────────────────────────────────────────

  /**
   * Record one tool call for a session and return the rate-limit verdict.
   *
   * @param {string} sessionKey  Unique session identifier
   * @returns {{
   *   exceeded:       boolean,  // currently over the limit?
   *   firstViolation: boolean,  // is this the first call that pushed it over?
   *   count:          number,   // active calls in the current window
   *   maxCalls:       number,
   *   windowSec:      number,
   * }}
   */
  record(sessionKey) {
    if (!this.enabled) {
      return { exceeded: false, firstViolation: false, count: 0, maxCalls: this.maxCalls, windowSec: this.windowMs / 1000 };
    }

    const now    = Date.now();
    const cutoff = now - this.windowMs;

    // Slide the window
    const prev   = this._windows.get(sessionKey) || [];
    const active = prev.filter(t => t >= cutoff);
    active.push(now);
    this._windows.set(sessionKey, active);

    const count    = active.length;
    const exceeded = count > this.maxCalls;

    const wasAlreadyFlagged = this._flagged.has(sessionKey);

    if (exceeded && !wasAlreadyFlagged) {
      this._flagged.add(sessionKey);
      return { exceeded: true, firstViolation: true, count, maxCalls: this.maxCalls, windowSec: this.windowMs / 1000 };
    }

    // Clear flag once the session drops back under the limit
    if (!exceeded && wasAlreadyFlagged) {
      this._flagged.delete(sessionKey);
    }

    return { exceeded, firstViolation: false, count, maxCalls: this.maxCalls, windowSec: this.windowMs / 1000 };
  }

  /**
   * Current call count for a session within the active window (non-destructive).
   * @param {string} sessionKey
   * @returns {number}
   */
  getCount(sessionKey) {
    const cutoff = Date.now() - this.windowMs;
    return (this._windows.get(sessionKey) || []).filter(t => t >= cutoff).length;
  }

  /**
   * Manually clear a session's window + flag (e.g. after review).
   * @param {string} sessionKey
   */
  reset(sessionKey) {
    this._windows.delete(sessionKey);
    this._flagged.delete(sessionKey);
  }

  /**
   * Snapshot of all tracked sessions.
   * @returns {Record<string, { callsInWindow: number, flagged: boolean }>}
   */
  getStats() {
    const cutoff = Date.now() - this.windowMs;
    const stats  = {};
    for (const [key, timestamps] of this._windows.entries()) {
      const active = timestamps.filter(t => t >= cutoff);
      if (active.length > 0) {
        stats[key] = {
          callsInWindow: active.length,
          flagged:       this._flagged.has(key),
        };
      }
    }
    return stats;
  }

  /** Number of sessions currently over the limit. */
  get flaggedCount() {
    return this._flagged.size;
  }
}

module.exports = { RateLimiter };
