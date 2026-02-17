/**
 * Action Classifier — Categorizes tool calls by risk level
 * 
 * Levels: allowed → monitored → gated → blocked
 */

// Default risk classification for common OpenClaw tools
const DEFAULT_CLASSIFICATIONS = {
  // LOW RISK — auto-approve
  allowed: [
    'web_search', 'web_fetch', 'memory_search', 'memory_get',
    'Read', 'session_status', 'sessions_list',
    'image', 'tts', 'browser',
  ],

  // MEDIUM — log and approve
  monitored: [
    'Write', 'Edit', 'exec', 'process',
    'sessions_spawn', 'sessions_send', 'sessions_history',
    'cron', 'canvas', 'nodes',
    'message', 'gateway', // Gated via param rules for dangerous ops only
  ],

  // HIGH — require approval (future: biometric via Claw Companion)
  gated: [
    // 'message' and 'gateway' are gated via param escalation rules below,
    // not blanket-gated (which blocks Shield's own approval notifications)
  ],

  // CRITICAL — always block unless explicitly overridden
  blocked: [],
};

// Dangerous parameter patterns that escalate classification
const PARAM_ESCALATION_RULES = [
  {
    tools: ['exec'],
    paramMatch: (params) => {
      const cmd = (params.command || '').toLowerCase();
      return /\brm\s+-rf\b|\bdd\s+if=|\bmkfs\b|\bformat\b/.test(cmd);
    },
    escalateTo: 'blocked',
    reason: 'Destructive command detected',
  },
  {
    tools: ['exec'],
    paramMatch: (params) => {
      const cmd = (params.command || '').toLowerCase();
      return /curl.*\|.*sh\b|wget.*\|.*bash\b/.test(cmd);
    },
    escalateTo: 'blocked',
    reason: 'Remote code execution pattern detected',
  },
  {
    tools: ['Write', 'Edit'],
    paramMatch: (params) => {
      const path = (params.file_path || params.path || '').toLowerCase();
      return /\.ssh|\.env|\.bashrc|\.profile|openclaw\.json|passwd|shadow/.test(path);
    },
    escalateTo: 'gated',
    reason: 'Sensitive file modification',
  },
  {
    tools: ['message'],
    paramMatch: (params) => {
      // Only gate broadcasts or sends to non-owner targets
      if (params.action === 'broadcast') return true;
      if (params.action === 'send') {
        const target = String(params.target || params.to || '');
        const OWNER_IDS = ['8242807772'];
        // Sending to owner = safe (this is how Shield itself communicates)
        if (OWNER_IDS.includes(target)) return false;
        return true; // Gate sends to non-owner targets
      }
      return false;
    },
    escalateTo: 'gated',
    reason: 'Outbound message to external channel',
  },
  {
    tools: ['gateway'],
    paramMatch: (params) => {
      return params.action === 'config.apply' || params.action === 'update.run';
    },
    escalateTo: 'gated',
    reason: 'Gateway configuration or update change',
  },
];

class ActionClassifier {
  constructor(config = {}) {
    // Merge user config with defaults
    this.blocked = new Set([...DEFAULT_CLASSIFICATIONS.blocked, ...(config.blocked || [])]);
    this.gated = new Set([...DEFAULT_CLASSIFICATIONS.gated, ...(config.gated || [])]);
    this.monitored = new Set([...DEFAULT_CLASSIFICATIONS.monitored, ...(config.monitored || [])]);
    this.allowed = new Set([...DEFAULT_CLASSIFICATIONS.allowed, ...(config.allowed || [])]);
  }

  /**
   * Classify a tool call.
   * Returns { level: 'allowed'|'monitored'|'gated'|'blocked', reason: string }
   */
  classify(toolName, params = {}) {
    // Check parameter escalation rules first
    for (const rule of PARAM_ESCALATION_RULES) {
      if (rule.tools.includes(toolName) && rule.paramMatch(params)) {
        return { level: rule.escalateTo, reason: rule.reason };
      }
    }

    // Static classification
    if (this.blocked.has(toolName)) {
      return { level: 'blocked', reason: `${toolName} is in the blocked list` };
    }
    if (this.gated.has(toolName)) {
      return { level: 'gated', reason: `${toolName} requires approval` };
    }
    if (this.monitored.has(toolName)) {
      return { level: 'monitored', reason: `${toolName} is monitored` };
    }
    if (this.allowed.has(toolName)) {
      return { level: 'allowed', reason: 'Auto-approved' };
    }

    // Unknown tools default to monitored
    return { level: 'monitored', reason: `Unknown tool: ${toolName} — defaulting to monitored` };
  }
}

module.exports = { ActionClassifier, DEFAULT_CLASSIFICATIONS, PARAM_ESCALATION_RULES };
