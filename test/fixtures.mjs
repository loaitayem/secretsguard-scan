import { createHash } from 'node:crypto';

// These values are generated locally from public fixture labels. They have never
// been issued by a provider and are assembled only in test process memory.
export function sample(label, length, alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') {
  const blocks = [];
  while (blocks.length * 32 < length) {
    blocks.push(createHash('sha256').update(label + ':' + blocks.length).digest());
  }
  return Array.from(Buffer.concat(blocks).subarray(0, length), byte => alphabet[byte % alphabet.length]).join('');
}

export const PEM = (edge, kind = '') => ['-----', edge, ' ', kind, 'PRIVATE KEY', '-----'].join('');
const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const hex = '0123456789abcdef';
const base64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const jwtPart = value => Buffer.from(JSON.stringify(value)).toString('base64url');
export const goodJwt = [
  jwtPart({ alg: 'HS256', typ: 'JWT' }), jwtPart({ sub: 'fixture-user' }),
  Buffer.from(sample('signature', 24)).toString('base64url'),
].join('.');
export const personal = 'gh' + 'p_' + sample('github', 36);
export const generic = ['hillside', 'raven', '72'].join('-');
export const highEntropy = sample('entropy', 48, base64);
export const providerCases = [
  ['AWS long-lived ID', 'SEC-001', 'AK' + 'IA' + sample('aws', 16, alpha)],
  ['AWS session ID', 'SEC-001', 'AS' + 'IA' + sample('aws-session', 16, alpha)],
  ['GitHub PAT', 'SEC-002', personal],
  ['GitHub OAuth', 'SEC-002', 'gh' + 'o_' + sample('oauth', 40)],
  ['GitHub user-to-server', 'SEC-002', 'gh' + 'u_' + sample('user', 36)],
  ['GitHub installation', 'SEC-002', 'gh' + 's_' + sample('installation', 36)],
  ['GitHub refresh', 'SEC-002', 'gh' + 'r_' + sample('refresh', 36)],
  ['GitHub fine-grained PAT', 'SEC-002', 'github' + '_pat_' + sample('granular', 82)],
  ['Stripe live', 'SEC-003', 'sk_' + 'live_' + sample('stripe', 24)],
  ['Stripe restricted', 'SEC-003', 'rk_' + 'live_' + sample('stripe-restricted', 24)],
  ['Stripe signing secret', 'SEC-003', 'wh' + 'sec_' + sample('stripe-signing', 32)],
  ['OpenAI project', 'SEC-004', 'sk-' + 'proj-' + sample('openai', 48)],
  ['OpenAI legacy', 'SEC-004', 's' + 'k-' + sample('legacy', 24)],
  ['Anthropic API', 'SEC-004', 'sk-' + 'ant-' + 'api03-' + sample('anthropic', 90)],
  ['Google API', 'SEC-004', 'AI' + 'za' + sample('google', 35)],
  ['Hugging Face', 'SEC-004', 'h' + 'f_' + sample('hf', 34)],
  ['Slack bot', 'SEC-006', 'xo' + 'xb-' + '1234567890-1122334455-' + sample('slack', 24)],
  ['Slack user', 'SEC-006', 'xo' + 'xp-' + sample('slack-user', 20)],
  ['Slack app', 'SEC-006', 'xo' + 'xa-' + sample('slack-app', 18)],
  ['Slack incoming webhook', 'SEC-006', 'https://' + 'hooks.slack.com/services/T' +
    sample('slack-team', 8, alpha) + '/B' + sample('slack-hook', 8, alpha) + '/' + sample('slack-secret', 24)],
  ['Discord webhook', 'SEC-006', 'https://' + 'discord.com/api/webhooks/' + '125352754628543182/' + sample('discord', 68)],
  ['Discord bot', 'SEC-006', Buffer.from('125352754628543182').toString('base64url') + '.' +
    sample('discord-ts', 6) + '.' + sample('discord-sig', 38)],
  ['Telegram bot', 'SEC-006', '1253527546' + ':' + sample('telegram', 35)],
  ['Postgres URI', 'SEC-007', 'postgres://' + 'svc:fjord%21alpha@db.invalid:5432/app'],
  ['MySQL URI', 'SEC-007', 'mysql://' + 'svc:fjord-alpha@db.invalid/data'],
  ['MongoDB SRV URI', 'SEC-007', 'mongodb+srv://' + 'svc:fjord-beta@db.invalid/data'],
  ['Redis URI', 'SEC-007', 'redis://' + ':fjord-gamma@[::1]:6379/0'],
  ['JWT', 'SEC-008', goodJwt],
  ['SendGrid', 'SEC-013', 'S' + 'G.' + sample('sendgrid-id', 22) + '.' + sample('sendgrid', 43)],
  ['Twilio', 'SEC-013', 'S' + 'K' + sample('twilio', 32, hex)],
  ['Mailgun', 'SEC-013', 'key' + '-' + sample('mailgun', 32, hex)],
  ['npm', 'SEC-013', 'np' + 'm_' + sample('npm', 36)],
  ['PyPI', 'SEC-013', 'py' + 'pi-' + sample('pypi', 320)],
];
