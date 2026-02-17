# 🛡️ Sentinel Shield

**Runtime security for autonomous AI agents.**

Everyone else secures the model. We secure the agent.

## What It Does

Sentinel Shield is an OpenClaw plugin that adds layered security to your AI agent:

1. **🔑 Identity** — Challenge-response verification, kill switch
2. **🔍 Scanning** — Prompt injection detection in messages and tool results
3. **🚦 Action Gates** — Classify and gate tool calls by risk level
4. **📋 Audit** — Tamper-proof, hash-chained event logging
5. **⏱️ Rate Limiting** *(v0.2)* — Per-session sliding window anomaly detection

---

## Quick Start

```bash
clawhub install sentinel-shield
```

Then add to `openclaw.json`:

```json
{
  "plugins": {
    "entries": {
      "sentinel-shield": {
        "enabled": true,
        "profile": "balanced",
        "passphrase": "your-secret-phrase",
        "killPhrase": "SENTINEL STOP",
        "telegramChatId": "YOUR_CHAT_ID"
      }
    }
  }
}
```

See [INSTALL.md](./INSTALL.md) for full installation instructions.

---

## Security Profiles

| Profile | Message Scan | Tool Result Scan | Action Gates | Audit Level |
|---------|-------------|-----------------|-------------|-------------|
| **minimal** | ❌ | ❌ | ❌ | Errors only |
| **balanced** | ✅ | ✅ | ✅ | Sensitive ops |
| **paranoid** | ✅ | ✅ | ✅ | Everything |

---

## Features

### Kill Switch
Send "SENTINEL STOP" from any channel. All operations halt immediately. Resume with "SENTINEL RESUME" or `/sentinel resume`.

### Injection Scanner
Detects 16+ prompt injection patterns including:
- Instruction override attempts
- Identity hijacking
- Role tag injection
- HTML comment injection
- Zero-width character smuggling

### Action Gates
Every tool call is classified:
- 🟢 **Allowed** — Auto-approved (read, search, status)
- 🟡 **Monitored** — Logged (write, exec, edit)
- 🔴 **Gated** — Requires approval (messages, config changes)
- ⚫ **Blocked** — Never allowed (destructive commands)

Smart escalation: `rm -rf` in an exec call auto-escalates to blocked.

### Secret Leak Prevention
Outbound messages are scanned for:
- API keys (OpenAI, xAI, GitHub, AWS, Tavily)
- Private keys and JWTs
- Credit card numbers and SSNs

### Audit Log
Hash-chained, append-only JSONL. Every entry includes SHA-256 of the previous entry. Tampering breaks the chain and is detectable.

### ⏱️ Rate Limiting *(v0.2)*

Detects sessions making an abnormal number of tool calls in a short window.

**Default:** 50 tool calls per 60-second sliding window per session.

When a session exceeds the threshold:
- A `security/rate_limit_exceeded` event is written to the audit log
- A Telegram alert is sent with session ID, call count, and triggering tool
- A one-shot alert per burst (no spam — re-alerts only when the session calms and spikes again)

**Configuration:**

```json
{
  "rateLimit": {
    "enabled": true,
    "maxCalls": 50,
    "windowSec": 60
  }
}
```

| Option | Default | Description |
|--------|---------|-------------|
| `enabled` | `true` | Master switch |
| `maxCalls` | `50` | Max tool calls per window |
| `windowSec` | `60` | Sliding window size in seconds |

> **Note:** Rate limiting is alert-only by default. It does **not** block tool calls — it flags the session as anomalous and notifies you. This keeps the agent functional while you investigate.

---

## Slash Commands

| Command | Description |
|---------|-------------|
| `/sentinel` | Show status |
| `/sentinel stop` | Activate kill switch |
| `/sentinel resume` | Deactivate kill switch |
| `/sentinel alerts` | Recent security alerts (last 10) |
| `/sentinel ratelimit` | Per-session rate limit stats *(v0.2)* |

---

## Configuration Reference

```json
{
  "sentinel-shield": {
    "profile": "balanced",
    "killPhrase": "SENTINEL STOP",
    "passphrase": "your-secret",
    "telegramChatId": "YOUR_CHAT_ID",
    "telegramBotToken": "optional-override",
    "rateLimit": {
      "enabled": true,
      "maxCalls": 50,
      "windowSec": 60
    },
    "auditLog": {
      "path": "/path/to/audit.jsonl"
    },
    "approval": {
      "timeoutMs": 60000
    },
    "actionGates": {
      "blocked": ["some-tool"],
      "gated": ["another-tool"]
    }
  }
}
```

---

## Roadmap

- **v0.1** (2026-02) — Rule-based scanning, action gates, kill switch, audit
- **v0.2** (2026-02) — Per-session rate limiting, Clawhub packaging ✅
- **v0.3** — ML injection detection, behavioral fingerprinting, TOTP
- **v0.4** — The Claw Companion (iOS biometric approval app)
- **v1.0** — Enterprise: compliance, fleet management, team policies

---

## License

MIT

---

*"Your AI has root access to your life. Who's watching it?"*
