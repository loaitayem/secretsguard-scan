import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { compileFunction } from 'node:vm';
import test from 'node:test';
import { PEM, providerCases, personal, highEntropy, generic, goodJwt, sample } from './fixtures.mjs';

const core = new URL('../src/core/', import.meta.url);
const scannerUrl = new URL('scanner.js', core);
const requireCore = createRequire(scannerUrl);
const map = Object.fromEntries(providerCases.map(([name, , token]) => [name, token]));
const scanIds = (mod, source, options) => mod.scan(source, options).map(f => f.id);
const detect = (label, id) => mod => assert.deepEqual(scanIds(mod, map[label]), [id]);

// Each case checks the healthy module first, applies one exact source mutation in
// memory, then proves that the original behavioral assertion rejects the mutant.
const cases = [
  ['byte cap', '1024 * 1024', '2 * 1024 * 1024', m => assert.deepEqual(scanIds(m, ' '.repeat(1048577)), ['SEC-000'])],
  ['NUL in bytes', 'input.includes(0) ?', 'false ?', m => assert.deepEqual(scanIds(m, Buffer.from([0])), ['SEC-000'])],
  ['fatal UTF-8', 'fatal: true', 'fatal: false', m => assert.deepEqual(scanIds(m, Uint8Array.of(0xff)), ['SEC-000'])],
  ['AWS session prefix', '(?:AKIA|ASIA)', '(?:AKIA|AMIA)', detect('AWS session ID', 'SEC-001')],
  ['AWS character precision', '([A-Z0-9]{16})', '([A-Za-z0-9]{16})', m =>
    assert.deepEqual(scanIds(m, 'AK' + 'IA' + sample('lower-case-id', 16, 'abcdefghijklmnopqrstuv')), [])],
  ['public AWS example', '|| KNOWN_SAMPLE.test(value)', '', m =>
    assert.deepEqual(scanIds(m, 'AK' + 'IA' + 'IOSFODNN7EXAMPLE'), [])],
  ['GitHub refresh prefix', 'gh[pousr]', 'gh[pous]', detect('GitHub refresh', 'SEC-002')],
  ['GitHub granular length', '[A-Za-z0-9_]{50,255}', '[A-Za-z0-9_]{90,255}', detect('GitHub fine-grained PAT', 'SEC-002')],
  ['Stripe restricted prefix', '[sr]k_live_', 'sk_live_', detect('Stripe restricted', 'SEC-003')],
  ['Stripe signing prefix', '|whsec_', '|whbad_', detect('Stripe signing secret', 'SEC-003')],
  ['Stripe minimum suffix', '([A-Za-z0-9]{16,255})', '([A-Za-z0-9]{25,255})', detect('Stripe live', 'SEC-003')],
  ['OpenAI project prefix', '(?:proj-|ant-', '(?:prjx-|ant-', detect('OpenAI project', 'SEC-004')],
  ['Anthropic prefix', 'ant-(?:api\\d{2}-)?', 'invalid-ant-(?:api\\d{2}-)?', detect('Anthropic API', 'SEC-004')],
  ['Google key width', 'AIza([A-Za-z0-9_-]{35})', 'AIza([A-Za-z0-9_-]{36})', detect('Google API', 'SEC-004')],
  ['Hugging Face minimum', 'hf_([A-Za-z0-9]{30,80})', 'hf_([A-Za-z0-9]{35,80})', detect('Hugging Face', 'SEC-004')],
  ['EC PEM', 'RSA|EC|DSA', 'RSA|DSA', m => assert.deepEqual(scanIds(m, PEM('BEGIN', 'EC ')), ['SEC-005'])],
  ['PGP KEY BLOCK', 'PGP PRIVATE KEY(?: BLOCK)?', 'PGP PRIVATE KEY', m =>
    assert.deepEqual(scanIds(m, PEM('BEGIN', 'PGP ').replace('KEY-', 'KEY BLOCK-')), ['SEC-005'])],
  ['Slack app prefix', 'xox[bpa]', 'xox[bp]', detect('Slack app', 'SEC-006')],
  ['Slack trusted host pattern', 'hooks\\.slack\\.com', 'hook\\.slack\\.com', detect('Slack incoming webhook', 'SEC-006')],
  ['Discord webhook lengths', '\\d{17,20}\\/([\\w-]{50,100})', '\\d{19,20}\\/([\\w-]{50,100})', detect('Discord webhook', 'SEC-006')],
  ['Discord bot subject shape', '^\\d{17,21}$', '^\\d{21}$', detect('Discord bot', 'SEC-006')],
  ['Telegram token width', '([A-Za-z\\d_-]{35})', '([A-Za-z\\d_-]{36})', detect('Telegram bot', 'SEC-006')],
  ['Redis URI scheme', '|rediss?', '', detect('Redis URI', 'SEC-007')],
  ['database placeholder rejection', '!placeholder(decoded) && ', '', m =>
    assert.deepEqual(scanIds(m, 'postgres://user:' + 'changeme' + '@db.invalid'), [])],
  ['JWT signature length', '([A-Za-z0-9_-]{20,512})', '([A-Za-z0-9_-]{40,512})', detect('JWT', 'SEC-008')],
  ['JWT parsed JSON', "} catch {\n    return null;\n  }\n}", "} catch {\n    return { fixture: true };\n  }\n}", m => {
    const [header, , signature] = goodJwt.split('.');
    const invalidJson = Buffer.from('{"broken":').toString('base64url');
    assert.deepEqual(scanIds(m, [header, invalidJson, signature].join('.')), []);
  }],
  ['generic exact suffix', '|passwd|secret|api_key', '|passwordd|secret|api_key', m =>
    assert.deepEqual(scanIds(m, 'passwd=' + generic), ['SEC-009'])],
  ['reference suffix boundary', 'client_secret|private_key)$/;', 'client_secret|private_key)/;', m =>
    assert.deepEqual(scanIds(m, 'API_KEY_PATH=' + highEntropy), [])],
  ['generic placeholder rejection', 'if (placeholder(value)) return null;', '', m =>
    assert.deepEqual(scanIds(m, 'password=changeme'), [])],
  ['process environment references', 'process\\.env\\b|', '', m =>
    assert.deepEqual(scanIds(m, 'password="process.env.API_KEY"'), [])],
  ['entropy minimum length', 'value.length >= 24', 'value.length >= 40', m =>
    assert.deepEqual(scanIds(m, 'credential=' + highEntropy.slice(0, 35)), ['SEC-010'])],
  ['entropy minimum diversity', 'shannonEntropy(value) >= 4.2', 'shannonEntropy(value) >= 6', m =>
    assert.deepEqual(scanIds(m, 'credential=' + highEntropy), ['SEC-010'])],
  ['entropy minimum character classes', 'classes >= 3', 'classes >= 4', m =>
    assert.deepEqual(scanIds(m, 'credential=' + sample('class-count', 52)), ['SEC-010'])],
  ['authorization header boundary', '(?<![\\w-])["\']?authorization', '["\']?authorization', m =>
    assert.deepEqual(scanIds(m, 'x-authorization: Bearer ' + highEntropy), [])],
  ['Basic Auth validates password', ' && embeddedPassword(text.slice(colon + 1))', '', m =>
    assert.deepEqual(scanIds(m, 'Authorization: Basic ' + Buffer.from('fixture:changeme').toString('base64')), [])],
  ['Cloud client secret priority', "key === 'client_secret') return 'SEC-012'", "key === 'client_secret') return 'SEC-009'", m =>
    assert.deepEqual(scanIds(m, JSON.stringify({ client_secret: generic })), ['SEC-012'])],
  ['SendGrid signature length', '([A-Za-z0-9_-]{32,80})', '([A-Za-z0-9_-]{44,80})', detect('SendGrid', 'SEC-013')],
  ['Twilio hex width', 'SK([a-f0-9]{32})', 'SK([a-f0-9]{31})', detect('Twilio', 'SEC-013')],
  ['Mailgun prefix', '(?:npm_|key-)', '(?:npm_|bad-)', detect('Mailgun', 'SEC-013')],
  ['PyPI length', '{30,1024}', '{30,255}', detect('PyPI', 'SEC-013')],
  ['committable dotenv example', 'example|sample|template|dist|defaults?', 'sample|template|dist|defaults?', m =>
    assert.deepEqual(scanIds(m, '', { filename: '.env.example' }), [])],
  ['gitignore negation', "pattern.startsWith('!')", "pattern.startsWith('~')", m =>
    assert.deepEqual(scanIds(m, '.env\n*.pem\n*.key\n!service.pem', { filename: '.gitignore' }), ['SEC-014'])],
  ['signing rule precedes generic', "if (SIGNING.test(key)) return 'SEC-015';", '', m =>
    assert.deepEqual(scanIds(m, 'jwt_secret=' + generic), ['SEC-015'])],
  ['next-line offset', 'next.set(index + 2', 'next.set(index + 1', m =>
    assert.deepEqual(scanIds(m, '// secretsguard-ignore-next-line SEC-009\npassword=' + generic), [])],
  ['file ignore is applied', '!file.has(item.id) && ', '', m =>
    assert.deepEqual(scanIds(m, '// secretsguard-ignore-file SEC-009\npassword=' + generic), [])],
  ['quoted-only code assignments', '!quoted && QUOTED_LANGUAGES.test(languageId)', 'false', m =>
    assert.deepEqual(scanIds(m, 'const password = configPassword;', { filename: 'config.js' }), [])],
  ['posture never grades skipped content', "findings.some(item => item.id === 'SEC-000')", "findings.some(item => item.id === 'SEC-099')", m =>
    assert.deepEqual(m.postureScore([{ id: 'SEC-000', severity: 'info' }]), { score: null, grade: 'N/A' }), 'auditor.js'],
  ['same-line fingerprint uniqueness', ':\${column}', '', m => {
    const scan = requireCore('./scanner').scan;
    const results = JSON.parse(m.toSarif(scan(personal + ' ' + personal))).runs[0].results;
    assert.notDeepEqual(results[0].partialFingerprints, results[1].partialFingerprints);
  }, 'pro-features.js'],
  ['formula protection', " ? \"'\" + text : text", ' ? text : text', m =>
    assert.equal(m.csvCell('=1+1'), '"\'=1+1"'), 'pro-features.js'],
  ['metadata label gate', 'const { id, severity, label } = RULES[item.id];', 'const { id, severity } = RULES[item.id]; const label = item.label;', m => {
    const [finding] = requireCore('./scanner').scan(personal);
    assert.equal(m.toSarif([{ ...finding, label: personal }]).includes(personal), false);
  }, 'pro-features.js'],
  ['redacted diff removal', ' [REDACTED]', ' [ALTERED]', m => {
    const findings = requireCore('./scanner').scan(personal);
    assert.match(m.planFixes(findings).diff, /^-SEC-002 line 1 column 1 \[REDACTED\]$/m);
  }, 'pro-features.js'],
  ['expired grant entitlement', 'state.expiresAt > now', 'state.expiresAt >= now', m =>
    assert.equal(m.checkFeatureAccess('exportReport', { valid: true, tier: 'pro', reason: 'granted', expiresAt: 10 }, 10).allowed, false), 'license.js'],
  ['grant requires exact benefit', 'grant.benefit_id.toLowerCase() !== this.benefitId', 'false', async m => {
    const organizationId = '10101010-1111-2222-3333-404040404040';
    const benefit = '20202020-3333-4444-5555-606060606060';
    const client = new m.PolarLicenseClient({ organizationId, benefitId: benefit, post: async () => ({
      status: 200, grant: { status: 'granted', organization_id: organizationId, benefit_id: organizationId, expires_at: null },
    }) });
    assert.equal((await client.validate('fixture-license')).valid, false);
  }, 'license.js'],
];

for (const [name, rawFrom, into, check, file = 'scanner.js'] of cases) {
  test('mutation killer: ' + name, async () => {
    const from = rawFrom;
    const filename = fileURLToPath(new URL(file, core));
    const source = readFileSync(filename, 'utf8');
    assert.equal(source.split(from).length, 2, 'mutation must identify one source location');
    await check(requireCore(filename));
    const mutant = { exports: {} };
    compileFunction(source.replace(from, () => into), ['require', 'module', 'exports'], { filename })(
      requireCore, mutant, mutant.exports,
    );
    await assert.rejects(async () => check(mutant.exports), { name: 'AssertionError' });
  });
}
