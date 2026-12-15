import assert from 'node:assert/strict';
import test from 'node:test';
import license from '../src/core/license.js';

const { PolarLicenseClient, VALIDATE_URL, checkFeatureAccess, checkoutLink, postJson } = license;
const organizationId = '10101010-1111-2222-3333-404040404040';
const benefitId = '20202020-3333-4444-5555-606060606060';
const otherId = '30303030-4444-5555-6666-808080808080';
const date = Date.parse('2026-12-14T00:00:00Z');
const key = ['fixture', 'polar', 'license'].join('-');
const grant = { status: 'granted', organization_id: organizationId, benefit_id: benefitId, expires_at: null };
const client = (options = {}) => new PolarLicenseClient({ organizationId, benefitId, now: () => date, ...options });
const withGrant = (attributes, status = 200) => client({ post: async () => ({ status, grant: { ...grant, ...attributes } }) });

test('configuration placeholders deny without egress', async () => {
  let calls = 0;
  const instance = new PolarLicenseClient({ post: async () => calls++ });
  assert.equal(instance.checkoutUrl, null);
  assert.equal((await instance.validate(key)).reason, 'misconfigured');
  assert.equal(calls, 0);
});

test('Polar validation sends license and identifiers only to the pinned endpoint', async () => {
  const instance = client({ post: async (url, body) => {
    assert.equal(url, VALIDATE_URL);
    assert.deepEqual(body, { key, organization_id: organizationId, benefit_id: benefitId });
    return { status: 200, grant };
  } });
  assert.deepEqual(await instance.validate(' ' + key + ' '), {
    valid: true, tier: 'pro', reason: 'granted', expiresAt: null,
  });
});

for (const invalid of [null, 42, '', 'a'.repeat(5), 'a'.repeat(4097), 'key with spaces']) {
  test('malformed license rejected before request ' + String(invalid).slice(0, 10), async () => {
    const instance = client({ post: async () => assert.fail('transport called') });
    assert.equal((await instance.validate(invalid)).reason, 'invalid_key');
  });
}

for (const [title, change] of [
  ['revoked', { status: 'revoked' }], ['missing status', { status: undefined }],
  ['disabled', { disabled: true }], ['malformed disabled', { disabled: 'false' }],
  ['foreign organization', { organization_id: otherId }], ['missing organization', { organization_id: undefined }],
  ['foreign benefit', { benefit_id: otherId }], ['missing benefit', { benefit_id: undefined }],
  ['expiry missing', { expires_at: undefined }], ['expiry numeric', { expires_at: 9999999999999 }],
  ['expiry nonsense', { expires_at: 'later' }], ['expiry before now', { expires_at: '2026-12-13T23:59:59Z' }],
  ['expiry equals now', { expires_at: '2026-12-14T00:00:00Z' }],
  ['expiry missing timezone', { expires_at: '2027-01-01T00:00:00' }],
  ['expiry calendar overflow', { expires_at: '2027-02-30T00:00:00Z' }],
]) {
  test('Polar fails closed for ' + title, async () => assert.equal((await withGrant(change).validate(key)).valid, false));
}

for (const status of [201, 204, 301, 401, 403, 404, 422, 429, 500, 503]) {
  test('Polar denies status ' + status, async () => assert.equal((await withGrant({}, status).validate(key)).valid, false));
}

test('Polar future zoned dates grant access and gate expires at instant', async () => {
  const result = await withGrant({ expires_at: '2026-12-14T00:00:01+00:00' }).validate(key);
  assert.equal(result.valid, true);
  assert.equal(checkFeatureAccess('exportReport', result, date).allowed, true);
  assert.equal(checkFeatureAccess('exportReport', result, date + 1000).allowed, false);
});
test('network failures stay free with fixed reason and no error echo', async () => {
  const result = await client({ post: async () => { throw Error(key); } }).validate(key);
  assert.deepEqual(result, { valid: false, tier: 'free', reason: 'validation_unavailable' });
});
test('valid JSON grant does not turn on unknown features', async () => {
  const granted = await withGrant({}).validate(key);
  assert.equal(checkFeatureAccess('diagnostics', null).allowed, true);
  assert.equal(checkFeatureAccess('wrongFeature', granted).allowed, false);
  assert.equal(checkFeatureAccess('previewFixDiff', { ...granted, reason: 'cached' }).allowed, false);
});
for (const url of [
  'http://polar.sh/checkout/valid','https://polar.sh.evil.invalid/checkout/valid',
  'https://fixture@polar.sh/checkout/valid','https://polar.sh/checkout/valid?x=1',
  'https://polar.sh/checkout/valid#anchor','https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER',
  'https://polar.sh/settings','file:///checkout/fixture','https://polar.sh:8443/checkout/fixture',
]) {
  test('checkout refuses ' + url, () => assert.equal(checkoutLink(url), null));
}
test('checkout accepts the configured Polar path', () => {
  assert.equal(checkoutLink('https://polar.sh/checkout/sample-checkout_2'), 'https://polar.sh/checkout/sample-checkout_2');
});

test('default transport uses bounded JSON and rejects redirects', async context => {
  context.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(url, VALIDATE_URL);
    assert.equal(options.redirect, 'error');
    assert.equal(options.method, 'POST');
    assert.ok(options.signal instanceof AbortSignal);
    assert.deepEqual(JSON.parse(options.body), { key });
    return new Response(JSON.stringify(grant), { status: 200 });
  });
  assert.deepEqual(await postJson(VALIDATE_URL, { key }), { status: 200, grant });
});
test('default transport refuses oversized bodies', async context => {
  context.mock.method(globalThis, 'fetch', async () => new Response(' '.repeat(65537), { status: 200 }));
  assert.deepEqual(await postJson(VALIDATE_URL, { key }), { status: 200 });
});
test('default transport discards non-success response bodies', async context => {
  context.mock.method(globalThis, 'fetch', async () => new Response(key, { status: 422 }));
  assert.deepEqual(await postJson(VALIDATE_URL, { key }), { status: 422 });
});
test('default transport refuses malformed JSON', async context => {
  context.mock.method(globalThis, 'fetch', async () => new Response('{bad', { status: 200 }));
  await assert.rejects(() => postJson(VALIDATE_URL, { key }), SyntaxError);
});
test('default transport refuses other destinations before starting a request', async context => {
  context.mock.method(globalThis, 'fetch', () => assert.fail('unexpected transport'));
  await assert.rejects(() => postJson('https://example.invalid/', { key }), TypeError);
});
