// Proxies and signed responses (lib/proxy.js): an extension the lab defines, since AAuth signs requests only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign } from 'node:crypto';
import { ProxyCheckError, acceptProxied, issueSelective, keepOnly, signResponse, signatureBase, verifySelective } from '../lib/proxy.js';

const origin = generateKeyPairSync('ed25519');
const proxy = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const request = { method: 'GET', authority: 'origin.example', path: '/customers/42' };
const policy = { proxies: { 'privacy-proxy': { mayRemove: ['home_address'] } } };

const body = () => issueSelective({
  claims: { customer: '42', balance: 120 },
  removable: { home_address: '1 Example St', fraud_warning: 'chargeback risk' },
  key: origin.privateKey, kid: 'origin-1', iss: 'https://origin.example',
});
const signed = (text, over = {}) => signResponse({ status: 200, headers: { 'content-type': 'application/sd+jwt' }, body: text, request, key: proxy.privateKey, keyid: 'proxy-1', ...over });
const accept = (response, over = {}) => acceptProxied({ response, request, proxy: 'privacy-proxy', proxyKey: proxy.publicKey, originKey: origin.publicKey, policy, ...over });
const stageOf = async (promise) => { try { await promise; } catch (error) { if (error instanceof ProxyCheckError) return `${error.stage}: ${error.reason}`; throw error; } return 'accepted'; };

test('RFC 9421 appendix B.2.6: our signature base and an Ed25519 signature match the RFC\'s example', () => {
  const key = createPrivateKey(`-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\n-----END PRIVATE KEY-----\n`);
  const components = ['date', '@method', '@path', '@authority', 'content-type', 'content-length'];
  const values = { date: 'Tue, 20 Apr 2021 02:07:55 GMT', '@method': 'POST', '@path': '/foo', '@authority': 'example.com', 'content-type': 'application/json', 'content-length': '18' };
  const params = '("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"';
  const base = signatureBase(components, params, (name) => values[name]);
  assert.equal(base.split('\n').at(-1), `"@signature-params": ${params}`);
  assert.equal(edSign(null, Buffer.from(base), key).toString('base64'), 'wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==');
});

test('the origin\'s signature survives removing a field, and shows which one went', async () => {
  const whole = await body();
  assert.deepEqual((await verifySelective(whole, origin.publicKey)).removed, []);
  const less = keepOnly(whole, ['fraud_warning']);
  const result = await verifySelective(less, origin.publicKey);
  assert.deepEqual(result.removed, ['home_address']);
  assert.deepEqual(result.disclosed, ['fraud_warning']);
  assert.equal(result.claims.home_address, undefined);
  assert.equal(result.claims.balance, 120);
});

test('1. a proxy that changes the body and does not sign is rejected', async () => {
  const reply = { status: 200, headers: { 'content-type': 'application/sd+jwt' }, body: keepOnly(await body(), []) };
  assert.match(await stageOf(accept(reply)), /^proxy: the response is not signed/);
  // Signing nothing is no better than a signature by someone else.
  assert.match(await stageOf(accept(signed(reply.body, { key: other.privateKey }))), /^proxy: the signature does not match/);
});

test('2. a proxy that removes a field it may remove, and signs, is accepted', async () => {
  const result = await accept(signed(keepOnly(await body(), ['fraud_warning'])));
  assert.deepEqual(result.removed, ['home_address']);
  assert.equal(result.claims.fraud_warning, 'chargeback risk');
});

test('3. a proxy that removes a field it may not remove, and signs, passes every signature and fails policy', async () => {
  const reply = signed(keepOnly(await body(), ['home_address']));
  assert.match(await stageOf(accept(reply)), /^policy: privacy-proxy may not remove fraud_warning/);
  // The same bytes are accepted for a proxy the policy lets remove it: only policy told them apart.
  const lenient = { proxies: { 'privacy-proxy': { mayRemove: ['fraud_warning', 'home_address'] } } };
  assert.deepEqual((await accept(reply, { policy: lenient })).removed, ['fraud_warning']);
});

test('a proxy that is not in the policy may remove nothing', async () => {
  assert.match(await stageOf(accept(signed(keepOnly(await body(), ['fraud_warning'])), { proxy: 'unknown-proxy' })), /^policy: unknown-proxy may not remove home_address/);
});

test('changing a value, adding a field, or swapping a disclosure is caught by the origin\'s signature, not by policy', async () => {
  const whole = await body();
  const [jwt, ...disclosures] = whole.split('~').filter(Boolean);
  const forge = (name, value) => Buffer.from(JSON.stringify(['c2FsdA', name, value])).toString('base64url');
  for (const text of [`${jwt}~${forge('home_address', 'elsewhere')}~`, `${jwt}~${forge('extra', 1)}~`, `${jwt}~${disclosures[0]}~${disclosures[0]}.x~`]) {
    assert.match(await stageOf(accept(signed(text))), /^origin: /);
  }
});

test('a reply is bound to the request it answers and to the bytes it carried', async () => {
  const reply = signed(keepOnly(await body(), ['fraud_warning']));
  assert.match(await stageOf(acceptProxied({ response: reply, request: { ...request, path: '/customers/43' }, proxy: 'privacy-proxy', proxyKey: proxy.publicKey, originKey: origin.publicKey, policy })), /^proxy: the signature does not match/);
  assert.match(await stageOf(accept({ ...reply, body: reply.body + '~' })), /^proxy: the body does not match its digest/);
  assert.match(await stageOf(accept({ ...reply, status: 404 })), /^proxy: the signature does not match/);
});

test('a signature that is old, or covers too little, is refused', async () => {
  const text = keepOnly(await body(), ['fraud_warning']);
  assert.match(await stageOf(accept(signed(text, { now: 1000 }))), /^proxy: the signature is not recent/);
  const reply = signed(text);
  const narrow = { ...reply, headers: { ...reply.headers, 'signature-input': reply.headers['signature-input'].replace(' "@path;req"', '') } };
  assert.match(await stageOf(accept(narrow)), /^proxy: the signature does not cover @path;req/);
});

test('the origin must be the one that signed: another origin\'s reply through a good proxy is rejected', async () => {
  const forged = await issueSelective({ claims: { customer: '42' }, removable: { home_address: 'x' }, key: other.privateKey, iss: 'https://origin.example' });
  assert.match(await stageOf(accept(signed(forged))), /^origin: the origin's signature does not verify/);
});
