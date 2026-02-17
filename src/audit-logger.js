/**
 * Audit Logger — Tamper-evident, append-only event logging
 * 
 * v0.1: JSON Lines file with hash chain (no SQLite dependency)
 * v0.2+: SQLite with hash chain + query interface
 * 
 * Each entry includes a SHA-256 hash of the previous entry,
 * creating a tamper-evident chain. If any entry is modified,
 * the chain breaks — detectable by verification.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class AuditLogger {
  constructor(config = {}, logger = null) {
    this.enabled = config.enabled !== false;
    this.logPath = config.path || 'sentinel-audit.jsonl';
    this.logger = logger;
    this.lastHash = '0000000000000000000000000000000000000000000000000000000000000000';
    this.eventCount = 0;
    this.securityAlerts = 0;
    this.blockedActions = 0;
    this._stream = null;
  }

  async initialize() {
    if (!this.enabled) return;

    // Resolve path relative to workspace
    const dir = path.dirname(this.logPath);
    if (dir && dir !== '.') {
      fs.mkdirSync(dir, { recursive: true });
    }

    // If existing log, read last hash for chain continuity
    if (fs.existsSync(this.logPath)) {
      try {
        const content = fs.readFileSync(this.logPath, 'utf-8').trim();
        if (content) {
          const lines = content.split('\n');
          const lastLine = lines[lines.length - 1];
          const lastEntry = JSON.parse(lastLine);
          this.lastHash = lastEntry._hash || this.lastHash;
          this.eventCount = lines.length;
        }
      } catch (err) {
        if (this.logger) this.logger.warn(`⚠️ Could not read existing audit log: ${err.message}`);
      }
    }

    // Open append stream
    this._stream = fs.createWriteStream(this.logPath, { flags: 'a' });
  }

  /**
   * Log an audit event with hash chain integrity.
   */
  async log(category, event, data = {}) {
    if (!this.enabled) return;

    const entry = {
      _seq: this.eventCount++,
      _ts: new Date().toISOString(),
      _prev: this.lastHash,
      category,
      event,
      data,
    };

    // Compute hash of this entry (excluding _hash field)
    const entryStr = JSON.stringify(entry);
    entry._hash = crypto.createHash('sha256').update(entryStr).digest('hex');
    this.lastHash = entry._hash;

    // Track stats
    if (category === 'security') this.securityAlerts++;
    if (event === 'blocked_killed' || (data && data.classification === 'blocked')) this.blockedActions++;

    // Write
    if (this._stream) {
      this._stream.write(JSON.stringify(entry) + '\n');
    }

    return entry;
  }

  /**
   * Get basic stats.
   */
  async getStats() {
    return {
      total: this.eventCount,
      securityAlerts: this.securityAlerts,
      blockedActions: this.blockedActions,
    };
  }

  /**
   * Get recent security alerts.
   */
  async getRecentAlerts(limit = 10) {
    if (!fs.existsSync(this.logPath)) return [];

    try {
      const content = fs.readFileSync(this.logPath, 'utf-8').trim();
      if (!content) return [];

      const lines = content.split('\n');
      const alerts = [];

      // Read from end
      for (let i = lines.length - 1; i >= 0 && alerts.length < limit; i--) {
        try {
          const entry = JSON.parse(lines[i]);
          if (entry.category === 'security' || entry.category === 'critical' || entry.event === 'blocked_killed') {
            alerts.push({
              timestamp: entry._ts,
              category: entry.category,
              event: entry.event,
              data: entry.data,
            });
          }
        } catch (e) { /* skip malformed lines */ }
      }

      return alerts;
    } catch (err) {
      return [];
    }
  }

  /**
   * Get audit summary.
   */
  async getSummary() {
    if (!fs.existsSync(this.logPath)) return { events: 0, categories: {} };

    try {
      const content = fs.readFileSync(this.logPath, 'utf-8').trim();
      if (!content) return { events: 0, categories: {} };

      const lines = content.split('\n');
      const categories = {};

      for (const line of lines) {
        try {
          const entry = JSON.parse(line);
          categories[entry.category] = (categories[entry.category] || 0) + 1;
        } catch (e) { /* skip */ }
      }

      return { events: lines.length, categories };
    } catch (err) {
      return { events: 0, categories: {}, error: err.message };
    }
  }

  /**
   * Verify hash chain integrity.
   */
  async verify() {
    if (!fs.existsSync(this.logPath)) return { valid: true, entries: 0 };

    const content = fs.readFileSync(this.logPath, 'utf-8').trim();
    if (!content) return { valid: true, entries: 0 };

    const lines = content.split('\n');
    let prevHash = '0000000000000000000000000000000000000000000000000000000000000000';
    let brokenAt = -1;

    for (let i = 0; i < lines.length; i++) {
      try {
        const entry = JSON.parse(lines[i]);
        if (entry._prev !== prevHash) {
          brokenAt = i;
          break;
        }
        // Recompute hash
        const storedHash = entry._hash;
        delete entry._hash;
        const computed = crypto.createHash('sha256').update(JSON.stringify(entry)).digest('hex');
        entry._hash = storedHash;

        if (computed !== storedHash) {
          brokenAt = i;
          break;
        }
        prevHash = storedHash;
      } catch (e) {
        brokenAt = i;
        break;
      }
    }

    return {
      valid: brokenAt === -1,
      entries: lines.length,
      brokenAt: brokenAt === -1 ? null : brokenAt,
    };
  }

  async close() {
    if (this._stream) {
      this._stream.end();
      this._stream = null;
    }
  }
}

module.exports = { AuditLogger };
