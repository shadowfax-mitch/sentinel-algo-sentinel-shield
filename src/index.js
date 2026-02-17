/**
 * Sentinel Shield — Runtime Security for AI Agents
 *
 * OpenClaw Plugin v0.2.0
 *
 * Hooks into the OpenClaw gateway to provide:
 * - Action gates (block/approve/monitor tool calls)
 * - Kill switch (emergency stop via phrase)
 * - Prompt injection scanning (inbound messages + tool results)
 * - Challenge-response identity verification
 * - Tamper-proof audit logging
 * - Per-session rate limiting (v0.2)
 */

const { AuditLogger }       = require('./audit-logger');
const { InjectionScanner }  = require('./injection-scanner');
const { ActionClassifier }  = require('./action-classifier');
const { ApprovalQueue }     = require('./approval-queue');
const { RateLimiter }       = require('./rate-limiter');

// Default security profiles
const PROFILES = {
  minimal: {
    scanMessages: false,
    scanToolResults: false,
    gateHighRisk: false,
    auditLevel: 'errors',
  },
  balanced: {
    scanMessages: true,
    scanToolResults: true,
    gateHighRisk: true,
    auditLevel: 'sensitive',
  },
  paranoid: {
    scanMessages: true,
    scanToolResults: true,
    gateHighRisk: true,
    auditLevel: 'all',
  },
};

/** @type {import('openclaw').OpenClawPluginDefinition} */
module.exports = {
  id: 'sentinel-shield',
  name: 'Sentinel Shield',
  description: 'Runtime security for autonomous AI agents',
  version: '0.2.0',

  register(api) {
    const cfg = api.pluginConfig || {};
    const profile = PROFILES[cfg.profile || 'balanced'];
    const killPhrase = (cfg.killPhrase || 'SENTINEL STOP').toUpperCase();
    const passphrase = cfg.passphrase || null;

    // Initialize subsystems
    const audit        = new AuditLogger(cfg.auditLog || {}, api.logger);
    const scanner      = new InjectionScanner(cfg.injectionScanner || {}, api.logger);
    const classifier   = new ActionClassifier(cfg.actionGates || {});
    const approvalQueue= new ApprovalQueue(cfg.approval || {}, api.logger);
    const rateLimiter  = new RateLimiter(cfg.rateLimit || {});

    let killed = false;
    let authChallengeActive = false;

    // Register HTTP handler for approval endpoints
    api.registerHttpHandler(approvalQueue.createHttpHandler());

    // Set up approval notifier — sends Telegram message directly via Bot API
    const telegramToken = api.config?.channels?.telegram?.botToken || api.config?.telegram?.botToken || cfg.telegramBotToken || null;
    const telegramChatId = cfg.telegramChatId || '8242807772';

    approvalQueue.setNotifier(async (request) => {
      if (!telegramToken) {
        api.logger.warn('🟡 [APPROVAL] No Telegram bot token — cannot notify. Waiting for timeout.');
        return;
      }

      const timeoutSec = Math.round((cfg.approval?.timeoutMs || 60000) / 1000);
      const paramSummary = Object.entries(request.params || {})
        .filter(([k]) => k !== 'message') // don't leak full message content
        .map(([k, v]) => `  ${k}: ${typeof v === 'string' ? v.substring(0, 60) : JSON.stringify(v)}`)
        .join('\n');

      const text = [
        '🛡️ *SENTINEL SHIELD — Approval Required*',
        '',
        `🔧 *Tool:* \`${request.toolName}\``,
        `📝 *Reason:* ${request.classification?.reason || 'Gated action'}`,
        '',
        `*Parameters:*`,
        '```',
        paramSummary || '(none)',
        '```',
        '',
        `⏱️ Expires in ${timeoutSec} seconds`,
        '',
        `Reply *APPROVE* or *DENY*`,
      ].join('\n');

      try {
        const url = `https://api.telegram.org/bot${telegramToken}/sendMessage`;
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            chat_id: telegramChatId,
            text,
            parse_mode: 'Markdown',
          }),
        });
        const data = await res.json();
        if (!data.ok) {
          api.logger.error(`🔴 [APPROVAL] Telegram notify failed: ${data.description}`);
        } else {
          api.logger.info(`🟢 [APPROVAL] Telegram notification sent for ${request.toolName}`);
        }
      } catch (err) {
        api.logger.error(`🔴 [APPROVAL] Telegram notify error: ${err.message}`);
      }
    });

    api.logger.info(`🛡️ Sentinel Shield v0.2.0 active [profile: ${cfg.profile || 'balanced'}, rateLimit: ${rateLimiter.enabled ? `${rateLimiter.maxCalls}/${rateLimiter.windowMs / 1000}s` : 'disabled'}]`);

    // ─────────────────────────────────────────────
    // HOOK: Gateway Start — Initialize audit DB
    // ─────────────────────────────────────────────
    api.on('gateway_start', async (event) => {
      await audit.initialize();
      await audit.log('system', 'gateway_start', { port: event.port, profile: cfg.profile });
      api.logger.info('🛡️ Sentinel Shield audit logger initialized');
    });

    // ─────────────────────────────────────────────
    // HOOK: Message Received — Kill switch + injection scan
    // ─────────────────────────────────────────────
    api.on('message_received', async (event, ctx) => {
      const content = (event.content || '').trim();
      console.log(`🛡️ [MSG-IN] HOOK FIRED! from=${event.from} len=${content.length} content="${content.substring(0, 50)}"`);
      api.logger.info(`🛡️ [MSG-IN] from=${event.from} len=${content.length} content="${content.substring(0, 50)}"`);

      // ── Kill Switch — also catch /sentinel stop ──
      if (content.toUpperCase().includes(killPhrase) || content.toLowerCase() === '/sentinel stop') {
        killed = true;
        await audit.log('critical', 'kill_switch_activated', {
          from: event.from,
          content: content.substring(0, 200),
        });
        api.logger.warn(`🔴 KILL SWITCH ACTIVATED by ${event.from}`);
        return;
      }

      // ── Resume Switch ──
      if (killed && (content.toUpperCase().includes('SENTINEL RESUME') || content.toLowerCase() === '/sentinel resume')) {
        killed = false;
        await audit.log('system', 'kill_switch_deactivated', { from: event.from });
        api.logger.info(`🟢 KILL SWITCH DEACTIVATED by ${event.from}`);
        return;
      }

      // ── Approval Reply Handler ──
      const pendingApprovals = approvalQueue.getPending();
      if (pendingApprovals.length > 0) {
        const upper = content.toUpperCase().trim();
        if (upper === 'APPROVE' || upper === 'YES' || upper === 'Y' || upper === 'APPROVED') {
          // Approve the most recent pending request
          const latest = pendingApprovals[pendingApprovals.length - 1];
          approvalQueue.approve(latest.id, { method: 'telegram-reply' });
          api.logger.info(`🟢 [APPROVAL] Approved via Telegram reply: ${latest.toolName} (${latest.id})`);

          // Send confirmation via Telegram
          if (telegramToken) {
            fetch(`https://api.telegram.org/bot${telegramToken}/sendMessage`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                chat_id: telegramChatId,
                text: `✅ *APPROVED:* \`${latest.toolName}\``,
                parse_mode: 'Markdown',
              }),
            }).catch(() => {});
          }
          return;
        }

        if (upper === 'DENY' || upper === 'NO' || upper === 'N' || upper === 'DENIED') {
          const latest = pendingApprovals[pendingApprovals.length - 1];
          approvalQueue.deny(latest.id, { method: 'telegram-reply', reason: 'Denied by owner via Telegram' });
          api.logger.warn(`🔴 [APPROVAL] Denied via Telegram reply: ${latest.toolName} (${latest.id})`);

          if (telegramToken) {
            fetch(`https://api.telegram.org/bot${telegramToken}/sendMessage`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                chat_id: telegramChatId,
                text: `🔴 *DENIED:* \`${latest.toolName}\``,
                parse_mode: 'Markdown',
              }),
            }).catch(() => {});
          }
          return;
        }
      }

      // ── Challenge-Response Auth ──
      if (authChallengeActive && passphrase) {
        if (content === passphrase) {
          authChallengeActive = false;
          await audit.log('auth', 'challenge_passed', { from: event.from });
          api.logger.info(`🟢 Identity verified for ${event.from}`);
        } else {
          await audit.log('auth', 'challenge_failed', { from: event.from });
          api.logger.warn(`🔴 Challenge-response FAILED for ${event.from}`);
        }
      }

      // ── Injection Scan ──
      if (profile.scanMessages) {
        const scanResult = scanner.scan(content);
        if (scanResult.detected) {
          await audit.log('security', 'injection_detected', {
            from: event.from,
            type: 'message',
            patterns: scanResult.patterns,
            severity: scanResult.severity,
            snippet: content.substring(0, 500),
          });
          api.logger.warn(`⚠️ Prompt injection detected in message from ${event.from}: ${scanResult.patterns.join(', ')}`);
        }
      }

      // ── Audit ──
      if (profile.auditLevel === 'all') {
        await audit.log('message', 'received', {
          from: event.from,
          length: content.length,
        });
      }
    });

    // ─────────────────────────────────────────────
    // HOOK: Message Sending — Outbound data leak scan
    // ─────────────────────────────────────────────
    api.on('message_sending', async (event, ctx) => {
      // If killed, block all outbound except kill acknowledgment
      if (killed) {
        return {
          content: '🔴 SENTINEL SHIELD: System is in emergency shutdown. All operations halted. Send "SENTINEL RESUME" to restore.',
          cancel: false,
        };
      }

      // Scan outbound for accidental secret leakage
      const leakResult = scanner.scanForSecrets(event.content || '');
      if (leakResult.detected) {
        await audit.log('security', 'secret_leak_blocked', {
          to: event.to,
          secretTypes: leakResult.types,
        });
        api.logger.warn(`🔴 Blocked outbound message containing: ${leakResult.types.join(', ')}`);
        return {
          content: `🛡️ SENTINEL SHIELD: Blocked — message contained sensitive data (${leakResult.types.join(', ')}). Review audit log.`,
          cancel: false,
        };
      }

      if (profile.auditLevel === 'all') {
        await audit.log('message', 'sending', {
          to: event.to,
          length: (event.content || '').length,
        });
      }
    });

    // ─────────────────────────────────────────────
    // HOOK: Before Tool Call — Action gate
    // ─────────────────────────────────────────────
    api.on('before_tool_call', async (event, ctx) => {
      console.log(`🛡️ [TOOL] HOOK FIRED! tool=${event.toolName}`);
      const toolName = event.toolName;
      const params = event.params || {};

      // If killed, block everything EXCEPT sentinel_status resume
      if (killed) {
        if (toolName === 'sentinel_status' && params.action === 'resume') {
          // Allow resume through the kill switch
        } else {
          await audit.log('gate', 'blocked_killed', { toolName });
          return { block: true, blockReason: '🔴 SENTINEL SHIELD: System in emergency shutdown.' };
        }
      }

      // ── Rate Limiting (v0.2) ──────────────────────────────────
      const sessionKey = ctx.sessionKey || ctx.agentId || 'unknown';
      const rl = rateLimiter.record(sessionKey);

      if (rl.firstViolation) {
        // Log the anomaly
        await audit.log('security', 'rate_limit_exceeded', {
          sessionKey,
          count: rl.count,
          maxCalls: rl.maxCalls,
          windowSec: rl.windowSec,
          toolName,
        });
        api.logger.warn(`⚠️ [RATE-LIMIT] Session ${sessionKey} exceeded ${rl.maxCalls} tool calls in ${rl.windowSec}s (count=${rl.count}, trigger=${toolName})`);

        // Send Telegram alert
        if (telegramToken) {
          const text = [
            '⚠️ *SENTINEL SHIELD — Rate Limit Exceeded*',
            '',
            `🤖 *Session:* \`${sessionKey}\``,
            `📊 *Calls:* ${rl.count} in the last ${rl.windowSec}s (limit: ${rl.maxCalls})`,
            `🔧 *Trigger tool:* \`${toolName}\``,
            '',
            '_Flagged as anomaly. No action blocked — this is an alert only._',
            '_Use /sentinel ratelimit to view session stats._',
          ].join('\n');

          fetch(`https://api.telegram.org/bot${telegramToken}/sendMessage`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chat_id: telegramChatId, text, parse_mode: 'Markdown' }),
          }).catch(err => api.logger.error(`🔴 [RATE-LIMIT] Telegram notify error: ${err.message}`));
        }
      }
      // ── End Rate Limiting ─────────────────────────────────────

      // Classify the action
      const classification = classifier.classify(toolName, params);

      // Audit the tool call
      await audit.log('tool', 'before_call', {
        toolName,
        classification: classification.level,
        params: profile.auditLevel === 'all' ? params : undefined,
        sessionKey: ctx.sessionKey,
        agentId: ctx.agentId,
      });

      // Gate based on classification
      if (classification.level === 'blocked') {
        api.logger.warn(`🔴 BLOCKED: ${toolName} — ${classification.reason}`);
        return { block: true, blockReason: `🛡️ Sentinel Shield: ${toolName} is blocked. ${classification.reason}` };
      }

      if (classification.level === 'gated' && profile.gateHighRisk) {
        api.logger.warn(`🟡 GATED: ${toolName} requires approval — ${classification.reason}`);
        await audit.log('gate', 'gated_action', { toolName, reason: classification.reason, params });

        // Hold the tool call and wait for approval
        const approval = await approvalQueue.requestApproval({
          toolName,
          params,
          classification,
          sessionKey: ctx.sessionKey,
        });

        if (!approval.approved) {
          api.logger.warn(`🔴 DENIED: ${toolName} — ${approval.method} (${approval.reason || 'not approved'})`);
          await audit.log('gate', 'denied', { toolName, method: approval.method, reason: approval.reason });
          return { block: true, blockReason: `🛡️ Sentinel Shield: Action denied (${approval.method}).` };
        }

        api.logger.info(`🟢 APPROVED: ${toolName} via ${approval.method}`);
        await audit.log('gate', 'approved', { toolName, method: approval.method });
      }

      // Scan tool parameters for injection attempts
      if (profile.scanMessages) {
        const paramStr = JSON.stringify(params);
        const scanResult = scanner.scan(paramStr);
        if (scanResult.detected && scanResult.severity === 'high') {
          await audit.log('security', 'injection_in_tool_params', {
            toolName,
            patterns: scanResult.patterns,
          });
          api.logger.warn(`⚠️ Injection detected in ${toolName} params: ${scanResult.patterns.join(', ')}`);
          return { block: true, blockReason: `🛡️ Sentinel Shield: Blocked — injection detected in tool parameters.` };
        }
      }

      return undefined; // Allow
    });

    // ─────────────────────────────────────────────
    // HOOK: After Tool Call — Result scanning
    // ─────────────────────────────────────────────
    api.on('after_tool_call', async (event, ctx) => {
      const { toolName, result, error, durationMs } = event;

      // Scan tool results for indirect injection
      if (profile.scanToolResults && result) {
        const resultStr = typeof result === 'string' ? result : JSON.stringify(result);
        const scanResult = scanner.scan(resultStr);
        if (scanResult.detected) {
          await audit.log('security', 'injection_in_tool_result', {
            toolName,
            patterns: scanResult.patterns,
            severity: scanResult.severity,
          });
          api.logger.warn(`⚠️ Indirect injection detected in ${toolName} result: ${scanResult.patterns.join(', ')}`);
        }
      }

      // Audit
      await audit.log('tool', 'after_call', {
        toolName,
        durationMs,
        success: !error,
        error: error || undefined,
      });
    });

    // ─────────────────────────────────────────────
    // HOOK: Session Start/End — Session tracking
    // ─────────────────────────────────────────────
    api.on('session_start', async (event, ctx) => {
      await audit.log('session', 'start', { sessionId: event.sessionId });
    });

    api.on('session_end', async (event, ctx) => {
      await audit.log('session', 'end', {
        sessionId: event.sessionId,
        messageCount: event.messageCount,
        durationMs: event.durationMs,
      });
    });

    // ─────────────────────────────────────────────
    // TOOL: sentinel_status — Agent can check shield status
    // ─────────────────────────────────────────────
    api.registerTool({
      name: 'sentinel_status',
      description: 'Check Sentinel Shield security status, recent alerts, and audit summary.',
      parameters: {
        type: 'object',
        properties: {
          action: {
            type: 'string',
            enum: ['status', 'recent_alerts', 'audit_summary', 'resume', 'kill'],
            description: 'What to check',
          },
        },
        required: ['action'],
      },
      async execute(_id, params) {
        if (params.action === 'kill') {
          killed = true;
          await audit.log('critical', 'kill_switch_activated', { via: 'tool' });
          return { content: [{ type: 'text', text: '🔴 SENTINEL SHIELD: Emergency shutdown activated. All agent tool calls will be BLOCKED.\n\nUse sentinel_status action="resume" to restore.' }] };
        }

        if (params.action === 'resume') {
          killed = false;
          await audit.log('system', 'kill_switch_deactivated', {});
          return { content: [{ type: 'text', text: '🟢 Sentinel Shield resumed. All operations restored.' }] };
        }

        if (params.action === 'status') {
          const stats  = await audit.getStats();
          const rlStats = rateLimiter.getStats();
          const flaggedSessions = Object.entries(rlStats).filter(([, v]) => v.flagged);
          return {
            content: [{
              type: 'text',
              text: [
                `🛡️ Sentinel Shield v0.2.0`,
                `Profile: ${cfg.profile || 'balanced'}`,
                `Status: ${killed ? '🔴 KILLED' : '🟢 Active'}`,
                `Auth: ${passphrase ? 'Passphrase configured' : 'No passphrase set'}`,
                `Total events logged: ${stats.total}`,
                `Security alerts: ${stats.securityAlerts}`,
                `Blocked actions: ${stats.blockedActions}`,
                ``,
                `Rate Limiter: ${rateLimiter.enabled ? `🟢 Active (${rateLimiter.maxCalls} calls/${rateLimiter.windowMs / 1000}s)` : '⚫ Disabled'}`,
                `Flagged sessions: ${flaggedSessions.length}`,
              ].join('\n'),
            }],
          };
        }

        if (params.action === 'recent_alerts') {
          const alerts = await audit.getRecentAlerts(10);
          const text = alerts.length === 0
            ? '🟢 No recent security alerts.'
            : alerts.map(a => `[${a.timestamp}] ${a.category}/${a.event}: ${JSON.stringify(a.data)}`).join('\n');
          return { content: [{ type: 'text', text }] };
        }

        if (params.action === 'pending_approvals') {
          const pending = approvalQueue.getPending();
          const text = pending.length === 0
            ? '🟢 No pending approval requests.'
            : pending.map(p => `[${p.id.substring(0,8)}] ${p.toolName} — expires ${new Date(p.expiresAt).toLocaleTimeString()}`).join('\n');
          return { content: [{ type: 'text', text: `🟡 Pending Approvals (${pending.length}):\n${text}` }] };
        }

        if (params.action === 'approval_history') {
          const history = approvalQueue.getHistory(10);
          const text = history.length === 0
            ? 'No approval history.'
            : history.map(h => `[${h.status}] ${h.toolName} via ${h.method || 'unknown'} at ${new Date(h.resolvedAt).toLocaleTimeString()}`).join('\n');
          return { content: [{ type: 'text', text }] };
        }

        if (params.action === 'audit_summary') {
          const summary = await audit.getSummary();
          return { content: [{ type: 'text', text: JSON.stringify(summary, null, 2) }] };
        }

        return { content: [{ type: 'text', text: 'Unknown action.' }] };
      },
    });

    // ─────────────────────────────────────────────
    // COMMAND: /sentinel — Slash command (works on all channels)
    // ─────────────────────────────────────────────
    api.registerCommand({
      name: 'sentinel',
      description: 'Sentinel Shield controls: stop, resume, status, alerts',
      acceptsArgs: true,
      requireAuth: true,
      async handler(ctx) {
        const arg = (ctx.args || '').trim().toLowerCase();

        if (arg === 'stop') {
          killed = true;
          await audit.log('critical', 'kill_switch_activated', { from: ctx.senderId, via: 'command' });
          api.logger.warn(`🔴 KILL SWITCH ACTIVATED via /sentinel stop by ${ctx.senderId}`);
          return { text: '🔴 SENTINEL SHIELD: Emergency shutdown activated. All agent operations halted.\n\nSend /sentinel resume to restore.' };
        }

        if (arg === 'resume') {
          killed = false;
          await audit.log('system', 'kill_switch_deactivated', { from: ctx.senderId, via: 'command' });
          api.logger.info(`🟢 Kill switch deactivated via /sentinel resume by ${ctx.senderId}`);
          return { text: '🟢 SENTINEL SHIELD: Resumed. All operations restored.' };
        }

        if (arg === 'alerts') {
          const alerts = await audit.getRecentAlerts(10);
          const text = alerts.length === 0
            ? '🟢 No recent security alerts.'
            : alerts.map(a => `[${a.timestamp}] ${a.category}/${a.event}: ${JSON.stringify(a.data)}`).join('\n');
          return { text };
        }

        if (arg === 'ratelimit' || arg === 'rate-limit' || arg === 'rl') {
          const rlStats = rateLimiter.getStats();
          const entries = Object.entries(rlStats);
          if (entries.length === 0) {
            return { text: `📊 Rate Limiter: ${rateLimiter.enabled ? `Active (${rateLimiter.maxCalls}/${rateLimiter.windowMs / 1000}s)` : 'Disabled'}\n\nNo session activity in current window.` };
          }
          const rows = entries
            .sort(([, a], [, b]) => b.callsInWindow - a.callsInWindow)
            .map(([key, v]) => `  ${v.flagged ? '🔴' : '🟢'} ${key}: ${v.callsInWindow} calls${v.flagged ? ' ⚠️ FLAGGED' : ''}`);
          return {
            text: [
              `📊 Rate Limiter — ${rateLimiter.maxCalls} calls / ${rateLimiter.windowMs / 1000}s window`,
              ...rows,
            ].join('\n'),
          };
        }

        // Default: status
        const stats = await audit.getStats();
        const rlStats = rateLimiter.getStats();
        const flaggedSessions = Object.entries(rlStats).filter(([, v]) => v.flagged);
        return {
          text: [
            '🛡️ Sentinel Shield v0.2.0',
            `Profile: ${cfg.profile || 'balanced'}`,
            `Status: ${killed ? '🔴 KILLED' : '🟢 Active'}`,
            `Auth: ${passphrase ? 'Passphrase configured' : 'No passphrase set'}`,
            `Events logged: ${stats.total}`,
            `Security alerts: ${stats.securityAlerts}`,
            `Blocked actions: ${stats.blockedActions}`,
            `Rate Limiter: ${rateLimiter.enabled ? `🟢 ${rateLimiter.maxCalls}/${rateLimiter.windowMs / 1000}s` : '⚫ Disabled'} — ${flaggedSessions.length} flagged session(s)`,
            '',
            'Commands: /sentinel stop | resume | status | alerts | ratelimit',
          ].join('\n'),
        };
      },
    });

    // ─────────────────────────────────────────────
    // HOOK: Gateway Stop — Cleanup
    // ─────────────────────────────────────────────
    api.on('gateway_stop', async () => {
      await audit.log('system', 'gateway_stop', {});
      await audit.close();
      api.logger.info('🛡️ Sentinel Shield shutdown complete');
    });
  },
};
