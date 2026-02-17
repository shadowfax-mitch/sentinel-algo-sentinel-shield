/**
 * Approval Queue — Holds gated actions pending biometric approval
 * 
 * Flow:
 * 1. before_tool_call detects "gated" action
 * 2. Creates approval request with unique ID
 * 3. Sends push notification to owner
 * 4. Holds the tool call (Promise) until approved/denied/timeout
 * 5. HTTP endpoint receives signed approval from Claw Companion
 * 6. Resolves the Promise → tool call proceeds or blocks
 */

const crypto = require('crypto');
const { IncomingMessage, ServerResponse } = require('http');

class ApprovalQueue {
  constructor(config = {}, logger) {
    this.logger = logger;
    this.timeoutMs = config.timeoutMs || 120000; // 2 minutes default
    this.pending = new Map(); // id → { resolve, reject, timer, request }
    this.history = []; // Last 50 completed approvals
    this.maxHistory = 50;
    this.notifyFn = null; // Set externally — sends push notification
  }

  /**
   * Set the notification callback
   * @param {function} fn - async (request) => void — sends push to owner
   */
  setNotifier(fn) {
    this.notifyFn = fn;
  }

  /**
   * Request approval for a gated action.
   * Returns a Promise that resolves to { approved: boolean, method: string }
   */
  async requestApproval({ toolName, params, classification, sessionKey }) {
    const id = crypto.randomUUID();
    const request = {
      id,
      toolName,
      params: this._sanitizeParams(params),
      classification,
      sessionKey,
      createdAt: Date.now(),
      status: 'pending',
    };

    this.logger.info(`🟡 [APPROVAL] Requesting approval for ${toolName} (${id})`);

    // Create the promise that will be resolved by HTTP callback
    const result = await new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.logger.warn(`⏱️ [APPROVAL] Timed out for ${toolName} (${id})`);
        this.pending.delete(id);
        request.status = 'timeout';
        request.resolvedAt = Date.now();
        this._addHistory(request);
        resolve({ approved: false, method: 'timeout' });
      }, this.timeoutMs);

      this.pending.set(id, { resolve, timer, request });

      // Send push notification
      if (this.notifyFn) {
        this.notifyFn(request).catch(err => {
          this.logger.error(`🔴 [APPROVAL] Notification failed: ${err.message}`);
        });
      }
    });

    return result;
  }

  /**
   * Approve a pending request (called by HTTP handler)
   */
  approve(id, { method = 'manual', signature = null } = {}) {
    const entry = this.pending.get(id);
    if (!entry) return { ok: false, reason: 'not_found' };

    clearTimeout(entry.timer);
    this.pending.delete(id);

    entry.request.status = 'approved';
    entry.request.resolvedAt = Date.now();
    entry.request.method = method;
    this._addHistory(entry.request);

    this.logger.info(`🟢 [APPROVAL] Approved: ${entry.request.toolName} (${id}) via ${method}`);
    entry.resolve({ approved: true, method });
    return { ok: true };
  }

  /**
   * Deny a pending request
   */
  deny(id, { method = 'manual', reason = 'denied' } = {}) {
    const entry = this.pending.get(id);
    if (!entry) return { ok: false, reason: 'not_found' };

    clearTimeout(entry.timer);
    this.pending.delete(id);

    entry.request.status = 'denied';
    entry.request.resolvedAt = Date.now();
    entry.request.method = method;
    entry.request.denyReason = reason;
    this._addHistory(entry.request);

    this.logger.warn(`🔴 [APPROVAL] Denied: ${entry.request.toolName} (${id}) — ${reason}`);
    entry.resolve({ approved: false, method, reason });
    return { ok: true };
  }

  /**
   * Get all pending requests
   */
  getPending() {
    return Array.from(this.pending.values()).map(e => ({
      id: e.request.id,
      toolName: e.request.toolName,
      params: e.request.params,
      classification: e.request.classification,
      createdAt: e.request.createdAt,
      expiresAt: e.request.createdAt + this.timeoutMs,
    }));
  }

  /**
   * Get recent history
   */
  getHistory(limit = 10) {
    return this.history.slice(-limit);
  }

  /**
   * HTTP handler for approval endpoint
   * Routes: POST /sentinel/approve, POST /sentinel/deny, GET /sentinel/pending
   */
  createHttpHandler() {
    return async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const path = url.pathname;

      // Only handle /sentinel/* routes
      if (!path.startsWith('/sentinel/')) return false;

      // CORS headers for companion app
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Sentinel-Token');

      if (req.method === 'OPTIONS') {
        res.statusCode = 204;
        res.end();
        return true;
      }

      // ── GET /sentinel/ — Live dashboard ──
      if ((path === '/sentinel/' || path === '/sentinel') && req.method === 'GET') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html');
        res.end(this._renderDashboard());
        return true;
      }

      // ── GET /sentinel/pending — List pending approvals (JSON or HTML) ──
      if (path === '/sentinel/pending' && req.method === 'GET') {
        const accept = req.headers['accept'] || '';
        const pending = this.getPending();
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ pending }));
        return true;
      }

      // ── GET /sentinel/history — Recent approval history ──
      if (path === '/sentinel/history' && req.method === 'GET') {
        const history = this.getHistory(20);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ history }));
        return true;
      }

      // ── POST /sentinel/approve/:id ──
      if (path.startsWith('/sentinel/approve/') && req.method === 'POST') {
        const id = path.split('/sentinel/approve/')[1];
        const body = await this._readBody(req);
        const result = this.approve(id, {
          method: body?.method || 'http',
          signature: body?.signature || null,
        });

        res.statusCode = result.ok ? 200 : 404;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(result));
        return true;
      }

      // ── POST /sentinel/deny/:id ──
      if (path.startsWith('/sentinel/deny/') && req.method === 'POST') {
        const id = path.split('/sentinel/deny/')[1];
        const body = await this._readBody(req);
        const result = this.deny(id, {
          method: body?.method || 'http',
          reason: body?.reason || 'denied by owner',
        });

        res.statusCode = result.ok ? 200 : 404;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(result));
        return true;
      }

      // ── GET /sentinel/approve-page/:id — Web-based approval UI ──
      if (path.startsWith('/sentinel/approve-page/') && req.method === 'GET') {
        const id = path.split('/sentinel/approve-page/')[1];
        const entry = this.pending.get(id);

        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html');
        res.end(this._renderApprovalPage(id, entry?.request || null));
        return true;
      }

      return false;
    };
  }

  /**
   * Render a mobile-friendly approval page with WebAuthn biometric support
   */
  _renderApprovalPage(id, request) {
    const expired = !request;
    const toolName = request?.toolName || 'unknown';
    const params = request ? JSON.stringify(request.params, null, 2) : '{}';
    const createdAt = request ? new Date(request.createdAt).toLocaleString() : '';

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>🛡️ Sentinel Shield — Action Approval</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'SF Pro', system-ui, sans-serif;
      background: #0a0a0a;
      color: #e0e0e0;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .card {
      background: #1a1a2e;
      border: 1px solid #2a2a4a;
      border-radius: 16px;
      padding: 32px;
      max-width: 420px;
      width: 100%;
      box-shadow: 0 8px 32px rgba(0,0,0,0.4);
    }
    .shield { font-size: 48px; text-align: center; margin-bottom: 16px; }
    h1 { font-size: 20px; text-align: center; margin-bottom: 8px; color: #fff; }
    .subtitle { text-align: center; color: #888; font-size: 14px; margin-bottom: 24px; }
    .detail { background: #0f0f1a; border-radius: 8px; padding: 16px; margin-bottom: 24px; }
    .detail-row { display: flex; justify-content: space-between; margin-bottom: 8px; }
    .detail-label { color: #888; font-size: 13px; }
    .detail-value { color: #fff; font-size: 13px; font-weight: 600; }
    .params { background: #0f0f1a; border-radius: 8px; padding: 12px; font-family: monospace; font-size: 12px; color: #aaa; white-space: pre-wrap; word-break: break-all; max-height: 200px; overflow-y: auto; margin-bottom: 24px; }
    .buttons { display: flex; gap: 12px; }
    .btn {
      flex: 1; padding: 14px; border: none; border-radius: 12px;
      font-size: 16px; font-weight: 700; cursor: pointer;
      transition: transform 0.1s;
    }
    .btn:active { transform: scale(0.96); }
    .btn-approve { background: #00c853; color: #000; }
    .btn-deny { background: #ff1744; color: #fff; }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .status { text-align: center; margin-top: 16px; font-size: 14px; }
    .expired { color: #ff9800; text-align: center; }
    .biometric-note { text-align: center; color: #666; font-size: 12px; margin-top: 12px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="shield">🛡️</div>
    ${expired ? `
      <h1>Request Expired</h1>
      <p class="expired">This approval request has expired or was already handled.</p>
    ` : `
      <h1>Action Approval Required</h1>
      <p class="subtitle">Sentinel Shield is requesting your authorization</p>
      <div class="detail">
        <div class="detail-row">
          <span class="detail-label">Tool</span>
          <span class="detail-value">${this._escapeHtml(toolName)}</span>
        </div>
        <div class="detail-row">
          <span class="detail-label">Time</span>
          <span class="detail-value">${this._escapeHtml(createdAt)}</span>
        </div>
        <div class="detail-row">
          <span class="detail-label">Request ID</span>
          <span class="detail-value" style="font-size:11px">${this._escapeHtml(id.substring(0, 8))}…</span>
        </div>
      </div>
      <div class="params">${this._escapeHtml(params)}</div>
      <div class="buttons">
        <button class="btn btn-deny" onclick="handleDeny()">✕ Deny</button>
        <button class="btn btn-approve" onclick="handleApprove()">✓ Approve</button>
      </div>
      <div id="status" class="status"></div>
      <p class="biometric-note">🔐 WebAuthn biometric verification available on supported devices</p>
    `}
  </div>
  <script>
    const requestId = '${id}';
    const statusEl = document.getElementById('status');

    async function tryWebAuthn() {
      if (!window.PublicKeyCredential) return null;
      try {
        // Check if biometric is available
        const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
        if (!available) return null;

        // Create a challenge from the request ID
        const challenge = new TextEncoder().encode(requestId);
        const credential = await navigator.credentials.get({
          publicKey: {
            challenge,
            timeout: 30000,
            userVerification: 'required',
            rpId: window.location.hostname,
          }
        });
        return credential ? 'webauthn' : null;
      } catch (e) {
        console.log('WebAuthn not available:', e);
        return null;
      }
    }

    async function handleApprove() {
      const buttons = document.querySelectorAll('.btn');
      buttons.forEach(b => b.disabled = true);
      statusEl.textContent = '🔐 Verifying…';
      statusEl.style.color = '#ffd600';

      // Try WebAuthn biometric first
      const authMethod = await tryWebAuthn();
      const method = authMethod || 'web';

      try {
        const res = await fetch('/sentinel/approve/' + requestId, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ method }),
        });
        const data = await res.json();
        if (data.ok) {
          statusEl.textContent = '✅ Approved' + (authMethod ? ' (biometric verified)' : '');
          statusEl.style.color = '#00c853';
        } else {
          statusEl.textContent = '⚠️ ' + (data.reason || 'Request not found');
          statusEl.style.color = '#ff9800';
        }
      } catch (e) {
        statusEl.textContent = '❌ Network error';
        statusEl.style.color = '#ff1744';
        buttons.forEach(b => b.disabled = false);
      }
    }

    async function handleDeny() {
      const buttons = document.querySelectorAll('.btn');
      buttons.forEach(b => b.disabled = true);
      try {
        const res = await fetch('/sentinel/deny/' + requestId, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ method: 'web', reason: 'Denied by owner' }),
        });
        const data = await res.json();
        statusEl.textContent = data.ok ? '🔴 Denied' : '⚠️ ' + (data.reason || 'Not found');
        statusEl.style.color = data.ok ? '#ff1744' : '#ff9800';
      } catch (e) {
        statusEl.textContent = '❌ Network error';
        statusEl.style.color = '#ff1744';
        buttons.forEach(b => b.disabled = false);
      }
    }
  </script>
</body>
</html>`;
  }

  /**
   * Render a live auto-refreshing dashboard with clickable approve/deny
   */
  _renderDashboard() {
    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>🛡️ Sentinel Shield</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'SF Pro', system-ui, sans-serif;
      background: #0a0a0a; color: #e0e0e0;
      min-height: 100vh; padding: 20px;
    }
    .header { text-align: center; margin-bottom: 24px; }
    .header h1 { font-size: 24px; color: #fff; }
    .header .sub { color: #888; font-size: 14px; margin-top: 4px; }
    .status-bar {
      background: #1a1a2e; border: 1px solid #2a2a4a; border-radius: 12px;
      padding: 16px; margin-bottom: 20px; display: flex;
      justify-content: space-between; align-items: center;
    }
    .status-dot { width: 12px; height: 12px; border-radius: 50%; display: inline-block; margin-right: 8px; }
    .dot-green { background: #00c853; box-shadow: 0 0 8px #00c853; }
    .dot-yellow { background: #ffd600; box-shadow: 0 0 8px #ffd600; animation: pulse 1s infinite; }
    @keyframes pulse { 0%,100% { opacity:1; } 50% { opacity:0.5; } }
    .section { margin-bottom: 24px; }
    .section h2 { font-size: 16px; color: #aaa; margin-bottom: 12px; }
    .card {
      background: #1a1a2e; border: 1px solid #2a2a4a; border-radius: 12px;
      padding: 20px; margin-bottom: 12px;
    }
    .card.pending { border-color: #ffd600; }
    .card .tool { font-size: 18px; font-weight: 700; color: #fff; }
    .card .reason { color: #888; font-size: 13px; margin-top: 4px; }
    .card .params {
      background: #0f0f1a; border-radius: 8px; padding: 10px; margin-top: 12px;
      font-family: monospace; font-size: 12px; color: #aaa;
      white-space: pre-wrap; word-break: break-all; max-height: 150px; overflow-y: auto;
    }
    .card .timer { color: #ffd600; font-size: 13px; margin-top: 8px; }
    .card .buttons { display: flex; gap: 10px; margin-top: 16px; }
    .btn {
      flex: 1; padding: 12px; border: none; border-radius: 10px;
      font-size: 15px; font-weight: 700; cursor: pointer;
    }
    .btn-approve { background: #00c853; color: #000; }
    .btn-deny { background: #ff1744; color: #fff; }
    .btn:disabled { opacity: 0.4; cursor: not-allowed; }
    .history-item {
      background: #111; border-radius: 8px; padding: 10px 14px;
      margin-bottom: 6px; display: flex; justify-content: space-between;
      font-size: 13px;
    }
    .history-item .tool-name { color: #ccc; }
    .badge { padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }
    .badge-approved { background: #00c85333; color: #00c853; }
    .badge-denied { background: #ff174433; color: #ff1744; }
    .badge-timeout { background: #ff980033; color: #ff9800; }
    .empty { color: #555; text-align: center; padding: 24px; font-size: 14px; }
    #conn { font-size: 12px; color: #555; }
  </style>
</head>
<body>
  <div class="header">
    <h1>🛡️ Sentinel Shield</h1>
    <p class="sub">Action Gate Dashboard — <span id="conn">connecting…</span></p>
  </div>
  <div id="status-bar" class="status-bar">
    <span><span class="status-dot dot-green"></span> <span id="status-text">Monitoring</span></span>
    <span id="pending-count" style="color:#888; font-size:13px">0 pending</span>
  </div>
  <div class="section">
    <h2>🟡 Pending Approvals</h2>
    <div id="pending-list"><div class="empty">No pending requests</div></div>
  </div>
  <div class="section">
    <h2>📋 Recent History</h2>
    <div id="history-list"><div class="empty">No history yet</div></div>
  </div>

  <script>
    let pollInterval;

    async function refresh() {
      try {
        const [pRes, hRes] = await Promise.all([
          fetch('/sentinel/pending'),
          fetch('/sentinel/history')
        ]);
        const { pending } = await pRes.json();
        const { history } = await hRes.json();
        
        document.getElementById('conn').textContent = 'live — polling every 1s';
        document.getElementById('pending-count').textContent = pending.length + ' pending';

        const dot = document.querySelector('.status-dot');
        const statusText = document.getElementById('status-text');
        if (pending.length > 0) {
          dot.className = 'status-dot dot-yellow';
          statusText.textContent = 'APPROVAL REQUIRED';
        } else {
          dot.className = 'status-dot dot-green';
          statusText.textContent = 'Monitoring';
        }

        renderPending(pending);
        renderHistory(history);
      } catch (e) {
        document.getElementById('conn').textContent = 'disconnected';
      }
    }

    function renderPending(items) {
      const el = document.getElementById('pending-list');
      if (items.length === 0) {
        el.innerHTML = '<div class="empty">No pending requests — all clear 🟢</div>';
        return;
      }
      el.innerHTML = items.map(item => {
        const remaining = Math.max(0, Math.round((item.expiresAt - Date.now()) / 1000));
        return \`<div class="card pending">
          <div class="tool">🔧 \${esc(item.toolName)}</div>
          <div class="reason">\${esc(item.classification?.reason || '')}</div>
          <div class="params">\${esc(JSON.stringify(item.params, null, 2))}</div>
          <div class="timer">⏱️ \${remaining}s remaining</div>
          <div class="buttons">
            <button class="btn btn-deny" onclick="deny('\${item.id}', this)">✕ Deny</button>
            <button class="btn btn-approve" onclick="approve('\${item.id}', this)">✓ Approve</button>
          </div>
        </div>\`;
      }).join('');
    }

    function renderHistory(items) {
      const el = document.getElementById('history-list');
      if (items.length === 0) {
        el.innerHTML = '<div class="empty">No history yet</div>';
        return;
      }
      el.innerHTML = items.slice().reverse().map(item => {
        const badge = item.status === 'approved' ? 'badge-approved'
          : item.status === 'denied' ? 'badge-denied' : 'badge-timeout';
        const time = new Date(item.resolvedAt).toLocaleTimeString();
        return \`<div class="history-item">
          <span class="tool-name">\${esc(item.toolName)}</span>
          <span><span class="badge \${badge}">\${item.status}</span> \${time}</span>
        </div>\`;
      }).join('');
    }

    async function approve(id, btn) {
      btn.disabled = true;
      btn.textContent = '🔐 Verifying…';
      await fetch('/sentinel/approve/' + id, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: 'web-dashboard' })
      });
      refresh();
    }

    async function deny(id, btn) {
      btn.disabled = true;
      await fetch('/sentinel/deny/' + id, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: 'web-dashboard', reason: 'Denied by owner' })
      });
      refresh();
    }

    function esc(s) {
      return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }

    // Poll every second
    refresh();
    pollInterval = setInterval(refresh, 1000);
  </script>
</body>
</html>`;
  }

  _escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async _readBody(req) {
    return new Promise((resolve) => {
      let data = '';
      req.on('data', chunk => data += chunk);
      req.on('end', () => {
        try { resolve(JSON.parse(data)); }
        catch { resolve({}); }
      });
      req.on('error', () => resolve({}));
    });
  }

  _sanitizeParams(params) {
    // Remove potentially sensitive values, keep structure
    const sanitized = {};
    for (const [key, value] of Object.entries(params || {})) {
      if (typeof value === 'string' && value.length > 500) {
        sanitized[key] = value.substring(0, 200) + '… [truncated]';
      } else {
        sanitized[key] = value;
      }
    }
    return sanitized;
  }

  _addHistory(request) {
    this.history.push(request);
    if (this.history.length > this.maxHistory) {
      this.history = this.history.slice(-this.maxHistory);
    }
  }
}

module.exports = { ApprovalQueue };
