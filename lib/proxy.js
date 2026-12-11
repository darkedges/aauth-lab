// Proxies and signed responses: an EXTENSION, not part of AAuth. The AAuth drafts sign requests only; they say nothing about
// signed responses or about what a proxy may change in one. This module is the lab's answer, and is labelled as such.
//
// The problem: if a proxy changes a reply, the origin's signature over the whole body no longer matches, and the proxy's own
// signature does not say what it changed. So the origin signs its body so that a field can be REMOVED without breaking its
// signature, and shows which field went (selective disclosure, after RFC 9901 SD-JWT). The proxy then signs what it forwards
// (RFC 9421, over the status, the body's digest and the request it answers). A caller checks, in order: the proxy's signature
// over the bytes received; the origin's signature and disclosures; and policy, which says what THIS proxy may remove.
//
// Extension over SD-JWT: the origin's signed payload lists each removable field's name with the digest of its disclosure
// (`removable`). A removed disclosure otherwise leaves a digest with no name, and policy needs the name. The digest is of a
// salted disclosure, so it reveals nothing about the value.
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as edSign, verify as edVerify } from 'node:crypto';
import { SignJWT, jwtVerify, base64url, importJWK } from 'jose';

const SD_ALG = 'sha-256';
const SD_TYP = 'application/sd+jwt';

const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
const sha256 = (text) => createHash('sha256').update(text).digest();
const digestOf = (disclosure) => b64(sha256(disclosure));

export class ProxyCheckError extends Error {
  constructor(stage, reason) {
    super(`${stage}: ${reason}`);
    this.stage = stage;
    this.reason = reason;
  }
}

// ── Selective disclosure ────────────────────────────────────────────────────────────────────────

/**
 * An SD-JWT whose listed fields can each be removed. `claims` are always disclosed; `removable` are the claims whose disclosure a
 * proxy may drop. Returns the combined serialization with every disclosure, `jwt~d1~d2~`.
 */
export async function issueSelective({ claims, removable, key, kid, iss }) {
  const disclosures = {};
  const digests = {};
  const visible = { ...claims };
  for (const [name, value] of Object.entries(removable ?? {})) {
    if (name in visible) throw new Error(`${name} is both always disclosed and removable`);
    const disclosure = b64(Buffer.from(JSON.stringify([b64(randomBytes(16)), name, value])));
    disclosures[name] = disclosure;
    digests[name] = digestOf(disclosure);
  }
  const jwt = await new SignJWT({ ...visible, _sd: Object.values(digests).sort(), _sd_alg: SD_ALG, removable: digests })
    .setProtectedHeader({ alg: 'EdDSA', typ: SD_TYP, ...(kid ? { kid } : {}) })
    .setIssuer(iss)
    .setIssuedAt()
    .sign(key);
  return `${jwt}~${Object.values(disclosures).join('~')}${Object.keys(disclosures).length ? '~' : ''}`;
}

/** The serialization with only the named removable fields kept: what a proxy forwards after removing the rest. */
export function keepOnly(serialized, keep) {
  const [jwt, ...rest] = serialized.split('~');
  const kept = rest.filter((disclosure) => disclosure && keep.includes(JSON.parse(Buffer.from(disclosure, 'base64url').toString())[1]));
  return `${jwt}~${kept.join('~')}${kept.length ? '~' : ''}`;
}

/**
 * Checks the origin's signature and every disclosure, and reports what was removed. Throws a ProxyCheckError when the signature
 * is bad, a disclosure matches no digest (the value was changed, or it was never offered), or the payload cannot be read.
 */
export async function verifySelective(serialized, originKey) {
  const [jwt, ...rest] = serialized.split('~');
  let payload;
  try {
    ({ payload } = await jwtVerify(jwt, originKey, { algorithms: ['EdDSA'], typ: SD_TYP }));
  } catch {
    throw new ProxyCheckError('origin', 'the origin\'s signature does not verify');
  }
  const digests = new Set(payload._sd ?? []);
  const named = payload.removable ?? {};
  const disclosed = {};
  for (const disclosure of rest.filter(Boolean)) {
    if (!digests.has(digestOf(disclosure))) throw new ProxyCheckError('origin', 'a disclosure matches nothing the origin signed');
    let parsed;
    try { parsed = JSON.parse(Buffer.from(disclosure, 'base64url').toString()); } catch { throw new ProxyCheckError('origin', 'a disclosure cannot be read'); }
    const [, name, value] = parsed;
    if (named[name] !== digestOf(disclosure)) throw new ProxyCheckError('origin', `the disclosure for ${name} is not the one the origin listed`);
    disclosed[name] = value;
  }
  const { _sd, _sd_alg, removable, ...visible } = payload;
  return { claims: { ...visible, ...disclosed }, disclosed: Object.keys(disclosed).sort(), removed: Object.keys(named).filter((name) => !(name in disclosed)).sort() };
}

// ── RFC 9421 signed responses ───────────────────────────────────────────────────────────────────

const quote = (name) => `"${name}"`;

/** The signature base of RFC 9421 section 2.5, for the components given, in order. `request` names the request a response answers. */
export function signatureBase(components, params, lookup) {
  const lines = components.map((name) => `${quote(name)}: ${lookup(name)}`);
  lines.push(`"@signature-params": ${params}`);
  return lines.join('\n');
}

const paramsOf = (components, { created, keyid, nonce }) =>
  `(${components.map(quote).join(' ')});created=${created}${keyid ? `;keyid="${keyid}"` : ''}${nonce ? `;nonce="${nonce}"` : ''}`;

/** Where a signed response came from: the request it answers, so a reply cannot be moved to another request. */
const RESPONSE_COMPONENTS = ['@status', 'content-digest', '@method;req', '@authority;req', '@path;req'];

export const contentDigest = (body) => `sha-256=:${Buffer.from(sha256(Buffer.from(body))).toString('base64')}:`;

function lookupFor({ status, headers, request }) {
  return (name) => {
    if (name === '@status') return String(status);
    if (name === 'content-digest') return headers['content-digest'];
    if (name === '@method;req') return request.method.toUpperCase();
    if (name === '@authority;req') return request.authority.toLowerCase();
    if (name === '@path;req') return request.path;
    throw new Error(`cannot cover ${name}`);
  };
}

/** Signs a response: adds Content-Digest, Signature-Input and Signature (label `proxy`). `key` is a private Node KeyObject (Ed25519). */
export function signResponse({ status, headers = {}, body, request, key, keyid, now = Math.floor(Date.now() / 1000), label = 'proxy' }) {
  const withDigest = { ...headers, 'content-digest': contentDigest(body) };
  const params = paramsOf(RESPONSE_COMPONENTS, { created: now, keyid });
  const base = signatureBase(RESPONSE_COMPONENTS, params, lookupFor({ status, headers: withDigest, request }));
  const signature = edSign(null, Buffer.from(base), key).toString('base64');
  return { status, body, headers: { ...withDigest, 'signature-input': `${label}=${params}`, signature: `${label}=:${signature}:` } };
}

/**
 * Checks a response's signature over the bytes received: it covers the status, the body's digest and the request it answers,
 * the digest matches the body, and the signature is recent. Throws a ProxyCheckError naming the stage `proxy`.
 */
export function verifyResponse({ status, headers, body, request, key, label = 'proxy', now = Math.floor(Date.now() / 1000), maxAge = 300 }) {
  const fail = (reason) => { throw new ProxyCheckError('proxy', reason); };
  const input = headers['signature-input'];
  const signature = headers.signature;
  if (!input || !signature) fail('the response is not signed');
  const match = new RegExp(`^${label}=(\\((?:"[^"]+"\\s?)+\\);created=(\\d+)(?:;keyid="[^"]*")?(?:;nonce="[^"]*")?)$`).exec(input);
  const sigMatch = new RegExp(`^${label}=:([A-Za-z0-9+/=]+):$`).exec(signature);
  if (!match || !sigMatch) fail('the signature cannot be read');
  const covered = [...match[1].slice(0, match[1].indexOf(')')).matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  const missing = RESPONSE_COMPONENTS.filter((name) => !covered.includes(name));
  if (missing.length) fail(`the signature does not cover ${missing.join(', ')}`);
  if (headers['content-digest'] !== contentDigest(body)) fail('the body does not match its digest');
  if (Math.abs(now - Number(match[2])) > maxAge) fail('the signature is not recent');
  const base = signatureBase(covered, match[1], lookupFor({ status, headers, request }));
  if (!edVerify(null, Buffer.from(base), key, Buffer.from(sigMatch[1], 'base64'))) fail('the signature does not match the bytes received');
}

// ── Policy ──────────────────────────────────────────────────────────────────────────────────────

/** Which fields each proxy may remove. A proxy not listed may remove none. Everything else it removes is a violation. */
export function removalsAllowed(policy, proxy, removed) {
  const allowed = new Set(policy?.proxies?.[proxy]?.mayRemove ?? []);
  const denied = removed.filter((name) => !allowed.has(name));
  return { ok: denied.length === 0, denied };
}

/**
 * What a caller does with a reply that came through a proxy: the proxy's signature over the bytes received, then the origin's
 * signature and disclosures, then whether this proxy may remove what it removed. Returns the claims, or throws a ProxyCheckError.
 */
export async function acceptProxied({ response, request, proxy, proxyKey, originKey, policy }) {
  verifyResponse({ ...response, request, key: proxyKey });
  const sd = await verifySelective(response.body, originKey);
  const policyResult = removalsAllowed(policy, proxy, sd.removed);
  if (!policyResult.ok) throw new ProxyCheckError('policy', `${proxy} may not remove ${policyResult.denied.join(', ')}`);
  return sd;
}

// keys: helpers so callers do not need to know which representation each library wants
export const nodePrivateKey = (jwk) => createPrivateKey({ key: jwk, format: 'jwk' });
export const nodePublicKey = (jwk) => createPublicKey({ key: jwk, format: 'jwk' });
export const joseKey = (jwk) => importJWK(jwk, 'EdDSA');
export { base64url };
