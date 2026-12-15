import assert from 'node:assert/strict';
import test from 'node:test';
import scanner from '../src/core/scanner.js';
import auditor from '../src/core/auditor.js';
import { PEM, providerCases, sample, generic, highEntropy, personal, goodJwt } from './fixtures.mjs';

const { scan, MAX_BYTES, RULES, shannonEntropy } = scanner;
const { audit } = auditor;
const ids = (value, options) => scan(value, options).map(item => item.id);

test('a long unquoted password retains its full length and stays out of findings', () => {
  const value = 'A' + 'b'.repeat(4094) + '1';
  const findings = scan('password=' + value);
  assert.deepEqual(findings.map(({ id, column, length }) => [id, column, length]), [['SEC-009', 10, 4096]]);
  assert.equal(JSON.stringify(findings).includes(value), false);
});

for (const [name, id, secret] of providerCases) {
  test(name + ' in plaintext', () => {
    const found = scan('value: ' + secret);
    assert.deepEqual(found.map(f => f.id), [id]);
    assert.equal(found[0].column, 8);
    assert.equal(found[0].length, secret.length);
  });
  test(name + ' after a CRLF and UTF-16 prefix', () => {
    const found = scan('note\r\n😀 "' + secret + '"');
    assert.deepEqual(found.map(f => [f.id, f.line, f.column, f.endColumn]), [[id, 2, 5, 5 + secret.length]]);
  });
}

for (const [kind, title] of [
  ['', 'PKCS8'], ['RSA ', 'RSA'], ['EC ', 'EC'], ['DSA ', 'DSA'], ['OPENSSH ', 'OpenSSH'], ['PGP ', 'PGP'],
  ['ENCRYPTED ', 'Encrypted PKCS8'],
]) {
  test(title + ' private key header', () => {
    const found = scan('header\n' + PEM('BEGIN', kind) + '\n' + sample(title, 40) + '\n' + PEM('END', kind));
    assert.deepEqual(found.map(f => [f.id, f.line, f.column]), [['SEC-005', 2, 1]]);
  });
}
test('PGP PRIVATE KEY BLOCK markers', () => {
  const pgp = edge => PEM(edge, 'PGP ').replace('KEY-', 'KEY BLOCK-');
  assert.deepEqual(ids(pgp('BEGIN') + '\n' + pgp('END')), ['SEC-005']);
});
test('private key body suppresses redundant detections', () => {
  assert.deepEqual(ids([PEM('BEGIN'), personal, PEM('END')].join('\n')), ['SEC-005']);
});
test('an unterminated PEM header leaves following lines scannable', () => {
  assert.deepEqual(ids([PEM('BEGIN'), personal].join('\n')), ['SEC-005', 'SEC-002']);
});
test('tokens on both sides of inline key blocks retain columns', () => {
  const source = personal + ' ' + PEM('BEGIN') + ' ' + PEM('END') + ' ' + personal;
  const found = scan(source);
  assert.deepEqual(found.map(f => f.id), ['SEC-002', 'SEC-005', 'SEC-002']);
  assert.equal(found[2].column, source.lastIndexOf(personal) + 1);
});
test('cloud service account key encoded in JSON', () => {
  const text = JSON.stringify({ private_key: PEM('BEGIN') + '\n' + highEntropy + '\n' + PEM('END') });
  assert.deepEqual(ids(text, { filename: 'service.json' }), ['SEC-012']);
});
test('JSON client secret is critical even if entropy is high', () => {
  assert.deepEqual(ids(JSON.stringify({ client_secret: highEntropy }), { filename: 'config.json' }), ['SEC-012']);
});
test('AWS secret access key assignment', () => {
  const value = sample('access-secret', 40, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/');
  assert.deepEqual(ids('AWS_SECRET_ACCESS_KEY=' + value), ['SEC-001']);
});
test('Bearer header is detected as a single finding when nested', () => {
  assert.deepEqual(ids('Authorization: Bearer ' + personal), ['SEC-011']);
});
test('Basic header with non-placeholder password', () => {
  const value = Buffer.from('fixture:' + generic).toString('base64');
  assert.deepEqual(ids('"Authorization": "Basic ' + value + '"'), ['SEC-011']);
});
test('unrelated Bearer phrase has no authorization context', () => {
  assert.deepEqual(ids('Guide: Bearer ' + highEntropy), []);
});
test('varying whitespace inside a Basic header is accepted', () => {
  const value = Buffer.from('fixture:' + generic).toString('base64');
  assert.deepEqual(ids('authorization =  Basic\t' + value), ['SEC-011']);
});

for (const key of ['password','passwd','secret','api_key','apikey','auth_token','access_token',
  'client_secret','private_key','DB_PASSWORD','apiKey','db.password']) {
  test('generic assignment ' + key, () => {
    assert.deepEqual(ids(key + '="' + generic + '"'), ['SEC-009']);
  });
}
for (const key of ['jwt_secret','session_secret','encryption_key','signing_key','hmac_secret','password_salt','jwtSecret']) {
  test('signing assignment ' + key, () => assert.deepEqual(ids(key + ': ' + generic), ['SEC-015']));
}
for (const key of ['refresh_token','credential','service_key','secret_value','api_key']) {
  test('entropy assignment ' + key, () => {
    assert.ok(shannonEntropy(highEntropy) >= 4.2);
    assert.deepEqual(ids(key + '="' + highEntropy + '"'), ['SEC-010']);
  });
}
for (const key of ['API_KEY_FILE','SECRET_PATH','CLIENT_SECRET_URL','PASSWORD_NAME','API_KEY_ENV',
  'secretId','PASSWORD_REF','TOKEN_CHECKSUM','PASSWORD_ALGORITHM','TOKEN_FORMAT','SECRET_TYPE','tokenCount','package_checksum']) {
  test('reference or neutral field ' + key, () => assert.deepEqual(ids(key + '="' + highEntropy + '"'), []));
}
for (const value of ['changeme','change-me','example','dummy-password','xxxx','your_key_here','PLACEHOLDER',
  '***','<set-here>','[redacted]','replace_with_your_secret','test-token','sample-password','null',
  'process.env.API_KEY','os.environ["API_KEY"]','\${VAR}','{{ .Values.Secret }}','data:image/png;base64,' + highEntropy,
  'https://example.invalid/' + highEntropy, '57d9bc81-a5d8-4e92-9ebb-c231bdd73e70']) {
  test('excludes placeholder or reference ' + value.slice(0, 20), () => {
    assert.deepEqual(ids('password=' + JSON.stringify(value)), []);
  });
}
test('does not treat bare JavaScript identifier as literal', () => {
  assert.deepEqual(ids('const password = configPassword;', { filename: 'config.js' }), []);
});
test('short quoted passwords are still findings', () => {
  assert.deepEqual(ids('const password = "ab";', { filename: 'config.js' }), ['SEC-009']);
});
test('skips YAML aliases and common test placeholders', () => {
  assert.deepEqual(ids('password: *credentials\napi_key: TEST_PLACEHOLDER\nsecret: FAKE_API_KEY'), []);
});
test('AWS acronym normalization handles cloud library key names', () => {
  assert.deepEqual(ids('AWSSecretAccessKey=' + sample('aws-camel', 40)), ['SEC-001']);
});
test('entropy alone without suspicious context is insufficient', () => {
  assert.deepEqual(ids('description="' + highEntropy + '"'), []);
});
test('arbitrary hex commit checksum is not a secret', () => {
  assert.deepEqual(ids('sha256="' + sample('ordinary-hash', 64, '0123456789abcdef') + '"'), []);
});
test('URL and UUID exclusions apply to entropy-only labels', () => {
  assert.deepEqual(ids('session_token="https://example.invalid/' + highEntropy + '"'), []);
  assert.deepEqual(ids('session_token="57d9bc81-a5d8-4e92-9ebb-c231bdd73e70"'), []);
});
test('entropy threshold and class gates both apply', () => {
  assert.deepEqual(ids('credential="' + 'Ab3'.repeat(12) + '"'), []);
  assert.deepEqual(ids('credential="' + sample('plain', 45, 'abcdefghijklmnopqrstuvwxyz') + '"'), []);
  assert.deepEqual(ids('credential="' + highEntropy.slice(0, 23) + '"'), []);
});
test('entropy ignores JavaScript template interpolation', () => {
  const backtick = String.fromCharCode(96);
  assert.deepEqual(ids('const password = ' + backtick + 'prefix-\${SECRET}' + backtick, { filename: 'config.ts' }), []);
});
test('AWS public example ID is filtered', () => {
  assert.deepEqual(ids('AK' + 'IA' + 'IOSFODNN7EXAMPLE'), []);
});
test('AWS and Google keys enforce prefix boundaries', () => {
  assert.deepEqual(ids('x' + providerCases[0][2] + '\n' + providerCases[14][2] + 'x'), []);
});
test('Stripe test prefix and low-variety examples are filtered', () => {
  assert.deepEqual(ids('sk_' + 'test_' + sample('stripe-sandbox', 25) + '\n' + 'sk_' + 'live_' + 'x'.repeat(25)), []);
});
test('provider sample prefixes do not pass token payload filters', () => {
  assert.deepEqual(ids('sk-' + 'proj-' + 'your_key_here'), []);
});
test('database URI must contain a real non-template password', () => {
  assert.deepEqual(ids('postgres://fixture@db.invalid\nredis://:change%6de@db.invalid\npostgres://user:%ZZ@db.invalid'), []);
});
test('JWT must have JSON content and a signature', () => {
  const [header, , sig] = goodJwt.split('.');
  const empty = Buffer.from('{}').toString('base64url');
  assert.deepEqual(ids([header, empty, sig].join('.')), []);
  assert.deepEqual(ids(goodJwt.slice(0, goodJwt.lastIndexOf('.') + 5)), []);
  assert.deepEqual(ids([header, 'eyJinvalid', sig].join('.')), []);
});
test('Basic auth refuses noncanonical encoding and placeholders', () => {
  const dummy = Buffer.from('fixture:changeme').toString('base64');
  assert.deepEqual(ids('Authorization: Basic ________\nAuthorization: Basic ' + dummy), []);
});
test('public key headers are outside the private key rule', () => {
  assert.deepEqual(ids(['-----', 'BEGIN ', 'PUBLIC KEY', '-----'].join('')), []);
});

for (const filename of ['.env', '.env.local', 'dir/.env.production', 'C:\\repo\\identity.pem', 'id_ed25519', 'service.key','private.pfx']) {
  test('warns on committable file class ' + filename, () => assert.deepEqual(ids('', { filename }), ['SEC-014']));
}
for (const filename of ['.env.example', 'dir/.env.local.template', '.env.local.sample', 'package.json', 'key.js']) {
  test('benign filename ' + filename, () => assert.deepEqual(ids('', { filename }), []));
}
test('gitignore missing patterns enumerate only fixed categories', () => {
  const [item] = scan('.env\n*.pem', { filename: '.gitignore' });
  assert.equal(item.reason, 'gitignore_key');
});
test('gitignore coverage supports globstar and root env', () => {
  assert.deepEqual(ids('/.env\n**/*.pem\n**/*.key\n', { filename: '.gitignore' }), []);
});
test('gitignore negation can undo protection', () => {
  const [item] = scan('.env\n*.pem\n*.key\n!upload/my.pem', { filename: '.gitignore' });
  assert.equal(item.reason, 'gitignore_pem');
});
test('gitignore later ignore restores coverage', () => {
  assert.deepEqual(ids('.env\n*.pem\n*.key\n!upload/my.pem\n*.pem', { filename: '.gitignore' }), []);
});
test('gitignore comment supplies no protection', () => {
  const [item] = scan('# .env\n*.pem\n*.key', { filename: '.gitignore' });
  assert.equal(item.reason, 'gitignore_env');
});

test('next-line ignores just the listed rule at the next line', () => {
  const found = scan('# secretsguard-ignore-next-line SEC-009\rpassword=' + generic + '\rpassword=' + generic);
  assert.deepEqual(found.map(f => [f.line, f.id]), [[3, 'SEC-009']]);
});
test('file ignore supports multiple IDs', () => {
  const text = 'password=' + generic + '\n/* secretsguard-ignore-file SEC-009, SEC-014 */';
  assert.deepEqual(ids(text, { filename: '.env' }), []);
});
test('directive needs standalone comment syntax', () => {
  assert.deepEqual(ids('label = "secretsguard-ignore-file SEC-009"\npassword=' + generic), ['SEC-009']);
});
test('dangling block comment cannot control findings', () => {
  assert.deepEqual(ids('/* secretsguard-ignore-file SEC-009\npassword=' + generic), ['SEC-009']);
});
test('blank line consumes next-line directive', () => {
  assert.deepEqual(ids('// secretsguard-ignore-next-line SEC-009\n\npassword=' + generic), ['SEC-009']);
});
test('ignore cannot silence an input guard', () => {
  const [item] = scan('/* secretsguard-ignore-file SEC-000 */\n\0');
  assert.equal(item.reason, 'binary');
});
test('NUL buffer skips before scanning', () => {
  assert.deepEqual(ids(Buffer.from(personal + '\0')), ['SEC-000']);
});
test('UTF-8 errors skip before scanning', () => {
  assert.deepEqual(ids(Uint8Array.of(0xc0, 0xaf)), ['SEC-000']);
});
test('invalid type is skipped without coercion', () => {
  assert.deepEqual(ids({ toString() { throw Error('should never be called'); } }), ['SEC-000']);
});
test('oversized text uses UTF-8 bytes', () => {
  const [item] = scan('é'.repeat(MAX_BYTES / 2 + 1));
  assert.equal(item.reason, 'oversized');
});
test('exact byte limit is scanned', () => {
  assert.deepEqual(ids(Buffer.alloc(MAX_BYTES, 32)), []);
});
test('oversized buffer skips without detection', () => {
  assert.equal(scan(Buffer.alloc(MAX_BYTES + 1))[0].reason, 'oversized');
});
test('valid UTF-8 buffer and BOM preserve editor columns', () => {
  assert.equal(scan(Buffer.from('\ufeff' + personal))[0].column, 2);
});
test('same-line findings keep distinct coordinates', () => {
  const found = scan(personal + ' ' + personal);
  assert.deepEqual(found.map(f => f.column), [1, personal.length + 2]);
});
test('fixed rule enumeration includes all 16 levels', () => {
  assert.equal(Object.keys(RULES).join(','), Array.from({ length: 16 }, (_, i) => 'SEC-' + String(i).padStart(3, '0')).join(','));
});
test('Shannon entropy measures distribution and Unicode code points', () => {
  assert.equal(shannonEntropy('😀😇😎🙂'), 2);
  assert.equal(shannonEntropy('aaaabbbb'), 1);
  assert.equal(shannonEntropy('aaaa'), 0);
  assert.equal(shannonEntropy(null), 0);
});
test('posture uses the documented deductions and ignores no coverage', () => {
  assert.deepEqual([audit('').score, audit('').grade], [100, 'A']);
  assert.deepEqual([audit(personal).score, audit(personal).grade], [75, 'C']);
  assert.deepEqual([audit(personal.repeat(5) + '\0').score, audit('\0').grade], [null, 'N/A']);
  assert.equal(audit(Array(5).fill(personal).join('\n')).score, 0);
});
test('deterministic mixed Unicode and byte fuzz never throws', () => {
  for (let index = 0; index < 600; index++) {
    const chars = sample('fuzz' + index, index % 181, 'ab8®😀\r\n\0#"/{}=:\t');
    assert.doesNotThrow(() => scan(index % 2 ? chars : Buffer.from(chars)));
  }
});
