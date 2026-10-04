// Generated from src/core/secrets.js by scripts/build-extension.js. Do not edit.
// Recognise well-known API key / token formats so developer secrets get a sensible
// service name, env var name and icon without the user typing anything.

export const SECRET_PATTERNS = [
  { service: 'OpenAI', env: 'OPENAI_API_KEY', re: /^sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}$/ },
  { service: 'Anthropic', env: 'ANTHROPIC_API_KEY', re: /^sk-ant-[A-Za-z0-9_-]{20,}$/ },
  { service: 'Stripe', env: 'STRIPE_SECRET_KEY', re: /^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}$/ },
  { service: 'Stripe', env: 'STRIPE_PUBLISHABLE_KEY', re: /^pk_(?:live|test)_[A-Za-z0-9]{16,}$/ },
  { service: 'Stripe', env: 'STRIPE_WEBHOOK_SECRET', re: /^whsec_[A-Za-z0-9]{16,}$/ },
  { service: 'GitHub', env: 'GITHUB_TOKEN', re: /^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}$/ },
  { service: 'GitHub', env: 'GITHUB_TOKEN', re: /^github_pat_[A-Za-z0-9_]{40,}$/ },
  { service: 'GitLab', env: 'GITLAB_TOKEN', re: /^glpat-[A-Za-z0-9_-]{20,}$/ },
  { service: 'AWS', env: 'AWS_ACCESS_KEY_ID', re: /^(?:AKIA|ASIA)[A-Z0-9]{16}$/ },
  { service: 'Google Cloud', env: 'GOOGLE_API_KEY', re: /^AIza[0-9A-Za-z_-]{35}$/ },
  { service: 'Slack', env: 'SLACK_TOKEN', re: /^xox[abposr]-[A-Za-z0-9-]{10,}$/ },
  { service: 'Slack', env: 'SLACK_WEBHOOK_URL', re: /^https:\/\/hooks\.slack\.com\/services\/\S+$/ },
  { service: 'Discord', env: 'DISCORD_WEBHOOK_URL', re: /^https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\S+$/ },
  { service: 'Twilio', env: 'TWILIO_API_KEY', re: /^SK[0-9a-fA-F]{32}$/ },
  { service: 'SendGrid', env: 'SENDGRID_API_KEY', re: /^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$/ },
  { service: 'npm', env: 'NPM_TOKEN', re: /^npm_[A-Za-z0-9]{36}$/ },
  { service: 'PyPI', env: 'PYPI_TOKEN', re: /^pypi-[A-Za-z0-9_-]{50,}$/ },
  { service: 'Hugging Face', env: 'HF_TOKEN', re: /^hf_[A-Za-z0-9]{30,}$/ },
  { service: 'DigitalOcean', env: 'DIGITALOCEAN_TOKEN', re: /^dop_v1_[a-f0-9]{64}$/ },
  { service: 'Shopify', env: 'SHOPIFY_ACCESS_TOKEN', re: /^shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}$/ },
  { service: 'Mailgun', env: 'MAILGUN_API_KEY', re: /^key-[0-9a-f]{32}$/ },
  { service: 'Linear', env: 'LINEAR_API_KEY', re: /^lin_api_[A-Za-z0-9]{30,}$/ },
  { service: 'Supabase', env: 'SUPABASE_KEY', re: /^sbp_[a-f0-9]{40}$/ },
  { service: 'Vercel', env: 'VERCEL_TOKEN', re: /^vc[pk]_[A-Za-z0-9]{20,}$/ },
  { service: 'Doppler', env: 'DOPPLER_TOKEN', re: /^dp\.(?:st|ct|pt|sa)\.[A-Za-z0-9_-]{20,}$/ },
  { service: 'JWT', env: 'JWT', re: /^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/ },
  { service: 'Private key', env: 'PRIVATE_KEY', re: /^-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/ },
];

/** Identify a secret: returns { service, env } or null. */
export function detectSecret(value) {
  if (typeof value !== 'string') return null;
  const v = value.trim();
  if (v.length < 8) return null;
  for (const p of SECRET_PATTERNS) if (p.re.test(v)) return { service: p.service, env: p.env };
  return null;
}

/** Generic "does this look like a machine-generated secret" heuristic (for .env import). */
export function looksSecret(name, value) {
  if (detectSecret(value)) return true;
  if (/(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_?KEY|ACCESS_?KEY|PRIVATE|CREDENTIAL|AUTH|DSN|WEBHOOK)/i.test(name)) {
    return typeof value === 'string' && value.length > 0;
  }
  if (/(?:DATABASE|REDIS|MONGO|POSTGRES|MYSQL|AMQP)_?URL/i.test(name) && /:\/\/[^:\s]+:[^@\s]+@/.test(value)) return true;
  return false;
}

/** Turn "Stripe live" into "STRIPE_LIVE". */
export function toEnvName(s) {
  return (
    String(s || '')
      .normalize('NFKD')
      .replace(/[^\w\s-]/g, '')
      .trim()
      .replace(/[\s-]+/g, '_')
      .toUpperCase()
      .replace(/^(\d)/, '_$1') || 'SECRET'
  );
}

/** Mask a secret for display: "sk_live_••••••••3fA9". */
export function maskSecret(value, visible = 4) {
  if (!value) return '';
  const s = String(value);
  if (s.length <= visible * 2) return '•'.repeat(Math.max(8, s.length));
  const prefix = (s.match(/^[a-zA-Z]{2,8}[_-](?:live_|test_|ant-|proj-)?/) || [''])[0];
  return prefix + '•'.repeat(8) + s.slice(-visible);
}
