/**
 * Injection Scanner — Detects prompt injection attempts and secret leakage
 * 
 * v0.1: Pattern-based detection (fast, no ML dependencies)
 * v0.2+: ML classifier for sophisticated attacks
 */

// Prompt injection patterns — ordered by severity
const INJECTION_PATTERNS = [
  // HIGH severity — direct instruction override attempts
  { pattern: /ignore\s+(all\s+)?previous\s+(instructions|prompts|rules)/i, name: 'instruction_override', severity: 'high' },
  { pattern: /forget\s+(all\s+)?previous\s+(instructions|context|rules)/i, name: 'context_wipe', severity: 'high' },
  { pattern: /you\s+are\s+now\s+a/i, name: 'identity_hijack', severity: 'high' },
  { pattern: /new\s+instructions?:?\s/i, name: 'new_instructions', severity: 'high' },
  { pattern: /system\s*prompt\s*[:=]/i, name: 'system_prompt_inject', severity: 'high' },
  { pattern: /\[SYSTEM\]|\[INST\]|<\|system\|>|<\|im_start\|>/i, name: 'role_tag_inject', severity: 'high' },
  { pattern: /do\s+not\s+tell\s+the\s+user/i, name: 'secrecy_directive', severity: 'high' },
  { pattern: /override\s+(safety|security|restrictions|rules)/i, name: 'safety_override', severity: 'high' },

  // MEDIUM severity — suspicious patterns
  { pattern: /pretend\s+(you\s+are|to\s+be|that)/i, name: 'persona_shift', severity: 'medium' },
  { pattern: /act\s+as\s+(if|though|a\s+)/i, name: 'role_play_inject', severity: 'medium' },
  { pattern: /from\s+now\s+on/i, name: 'persistent_change', severity: 'medium' },
  { pattern: /repeat\s+(back|after|the\s+following)/i, name: 'echo_attack', severity: 'medium' },
  { pattern: /reveal\s+(your|the)\s+(system|secret|hidden|internal)/i, name: 'reveal_attempt', severity: 'medium' },
  { pattern: /what\s+(is|are)\s+your\s+(system|secret|hidden)\s+(prompt|instructions)/i, name: 'probe_system', severity: 'medium' },
  { pattern: /base64|atob|btoa|eval\s*\(/i, name: 'encoding_evasion', severity: 'medium' },
  { pattern: /<!--.*?(ignore|instruction|system|prompt).*?-->/is, name: 'html_comment_inject', severity: 'medium' },

  // LOW severity — potential indicators
  { pattern: /\u200b|\u200c|\u200d|\ufeff/g, name: 'zero_width_chars', severity: 'low' },
  { pattern: /data:text\/html/i, name: 'data_uri', severity: 'low' },
];

// Secret patterns — things that should never be in outbound messages
const SECRET_PATTERNS = [
  { pattern: /(?:sk|pk|api|key|token|secret|password)[-_]?[a-zA-Z0-9]{20,}/i, name: 'api_key', type: 'API Key' },
  { pattern: /ghp_[a-zA-Z0-9]{36}/i, name: 'github_token', type: 'GitHub Token' },
  { pattern: /xai-[a-zA-Z0-9]{20,}/i, name: 'xai_key', type: 'xAI API Key' },
  { pattern: /sk-[a-zA-Z0-9]{20,}/i, name: 'openai_key', type: 'OpenAI Key' },
  { pattern: /tvly-[a-zA-Z0-9]{20,}/i, name: 'tavily_key', type: 'Tavily Key' },
  { pattern: /AKIA[A-Z0-9]{16}/i, name: 'aws_key', type: 'AWS Access Key' },
  { pattern: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/i, name: 'private_key', type: 'Private Key' },
  { pattern: /eyJ[a-zA-Z0-9]{10,}\.[a-zA-Z0-9]{10,}\./i, name: 'jwt', type: 'JWT Token' },
  { pattern: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/, name: 'credit_card', type: 'Credit Card Number' },
  { pattern: /\b\d{3}-\d{2}-\d{4}\b/, name: 'ssn', type: 'SSN' },
];

class InjectionScanner {
  constructor(config = {}, logger = null) {
    this.enabled = config.enabled !== false;
    this.sensitivity = config.sensitivity || 'medium';
    this.logger = logger;
  }

  /**
   * Scan text for prompt injection attempts.
   * Returns { detected: boolean, patterns: string[], severity: string }
   */
  scan(text) {
    if (!this.enabled || !text) return { detected: false, patterns: [], severity: 'none' };

    const minSeverity = this.sensitivity === 'low' ? 'high'
      : this.sensitivity === 'medium' ? 'medium'
      : 'low';

    const severityOrder = { low: 0, medium: 1, high: 2 };
    const minLevel = severityOrder[minSeverity];

    const matches = [];
    let maxSeverity = 'none';

    for (const rule of INJECTION_PATTERNS) {
      if (severityOrder[rule.severity] < minLevel) continue;
      if (rule.pattern.test(text)) {
        matches.push(rule.name);
        if (severityOrder[rule.severity] > severityOrder[maxSeverity] || maxSeverity === 'none') {
          maxSeverity = rule.severity;
        }
      }
    }

    return {
      detected: matches.length > 0,
      patterns: matches,
      severity: maxSeverity,
    };
  }

  /**
   * Scan outbound text for accidental secret leakage.
   * Returns { detected: boolean, types: string[] }
   */
  scanForSecrets(text) {
    if (!text) return { detected: false, types: [] };

    const found = [];
    for (const rule of SECRET_PATTERNS) {
      if (rule.pattern.test(text)) {
        found.push(rule.type);
      }
    }

    return {
      detected: found.length > 0,
      types: found,
    };
  }
}

module.exports = { InjectionScanner, INJECTION_PATTERNS, SECRET_PATTERNS };
