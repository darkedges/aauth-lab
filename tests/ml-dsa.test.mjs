// A guard: the services verify an agent whose key is ML-DSA-65 only with Node 24.7+ (WebCrypto) and @hellocoop/httpsig 2.8+. httpsig 2.6 answered
// unsupported_algorithm to such a request, so the planner would have refused the agent at the first hop. See docs/real-services-design.md.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { fetch as signedFetch, verify } from '@hellocoop/httpsig';

const canMake = (() => { try { generateKeyPairSync('ml-dsa-65'); return true; } catch { return false; } })();

test('a request signed with ML-DSA-65 verifies, and does not once its path changes', { skip: !canMake && 'needs Node 24.7 or later' }, async () => {
  const key = { ...generateKeyPairSync('ml-dsa-65').privateKey.export({ format: 'jwk' }), alg: 'ML-DSA-65' };
  const sent = await signedFetch('https://planner.example/plan', { method: 'GET', signingKey: key, signatureKey: { type: 'hwk' }, dryRun: true, returnSent: true });
  const headers = Object.fromEntries(sent.headers.entries());
  const good = await verify({ method: 'GET', authority: 'planner.example', path: '/plan', headers }, {});
  assert.equal(good.verified, true, JSON.stringify(good.signatureError));
  assert.equal(good.publicKey.kty, 'AKP');
  const moved = await verify({ method: 'GET', authority: 'planner.example', path: '/other', headers }, {});
  assert.equal(moved.verified, false);
});
