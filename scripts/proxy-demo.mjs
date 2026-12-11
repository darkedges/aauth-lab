// The three proxy examples, run and printed. See lib/proxy.js: this is an extension, not part of AAuth.
//   node scripts/proxy-demo.mjs
import { generateKeyPairSync } from 'node:crypto';
import { ProxyCheckError, acceptProxied, issueSelective, keepOnly, signResponse } from '../lib/proxy.js';

const origin = generateKeyPairSync('ed25519');
const proxy = generateKeyPairSync('ed25519');
const request = { method: 'GET', authority: 'origin.example', path: '/customers/42' };
const policy = { proxies: { 'privacy-proxy': { mayRemove: ['home_address'] } } };
const full = await issueSelective({
  claims: { customer: '42', balance: 120 },
  removable: { home_address: '1 Example St', fraud_warning: 'chargeback risk' },
  key: origin.privateKey, kid: 'origin-1', iss: 'https://origin.example',
});
const sign = (body) => signResponse({ status: 200, headers: { 'content-type': 'application/sd+jwt' }, body, request, key: proxy.privateKey, keyid: 'proxy-1' });

const cases = [
  ['1. changes the body and does not sign', { status: 200, headers: { 'content-type': 'application/sd+jwt' }, body: keepOnly(full, []) }],
  ['2. removes home_address (allowed) and signs', sign(keepOnly(full, ['fraud_warning']))],
  ['3. removes fraud_warning (not allowed) and signs', sign(keepOnly(full, ['home_address']))],
];
for (const [name, response] of cases) {
  try {
    const result = await acceptProxied({ response, request, proxy: 'privacy-proxy', proxyKey: proxy.publicKey, originKey: origin.publicKey, policy });
    console.log(`${name}\n   ACCEPTED  removed: ${result.removed.join(', ') || 'nothing'}\n`);
  } catch (error) {
    if (!(error instanceof ProxyCheckError)) throw error;
    console.log(`${name}\n   REJECTED at ${error.stage}: ${error.reason}\n`);
  }
}
