// The five Relay parties as real services. Ported from lib/relay.js (Party, Agent, Resource, Operator, Clearinghouse) with the
// virtual network, the Demo object and the simulated person server removed: each party is a Request to Response handler that
// knows its own origin, keeps its own keys, and reaches the others over HTTPS like any client.
import { SignJWT, exportJWK, generateKeyPair, importJWK, calculateJwkThumbprint, createLocalJWKSet, jwtVerify, decodeJwt } from 'jose';
import { verify as verifySignature } from '@hellocoop/httpsig';
import { MemoryRevocationStore, applyRevocation, revocationResponse, verifyToken, createResourceToken, buildAAuthHeader, discoverJwks, TOKEN_TYP, DWK, SIGNING_ALG } from '@aauth/resource';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { timingSafeEqual } from 'node:crypto';
import { join } from 'node:path';
import { AgentClient } from './client.js';
import { OFFERS, OPERATORS, PARTIES, SCOPE_DESCRIPTIONS, claims, digest, id, json, now, problem, row } from './common.js';

const MAX_LOG = 500;

export class Party {
  constructor(config, name) {
    Object.assign(this, { config, name, label: PARTIES[name], host: config.hosts[name], kid: `${name}-1`, entries: [] });
    this.id = `https://${this.host}`;
    this.sub = `aauth:${name}@${this.host}`;
  }
  async init() {
    const file = this.config.dataDir ? join(this.config.dataDir, `${this.name}.keys.json`) : null;
    let saved = file && existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
    if (!saved) {
      const issuer = await generateKeyPair(SIGNING_ALG, { extractable: true });
      const signing = await generateKeyPair(SIGNING_ALG, { extractable: true });
      saved = { issuer: await exportJWK(issuer.privateKey), signing: await exportJWK(signing.privateKey) };
      if (file) { mkdirSync(this.config.dataDir, { recursive: true }); writeFileSync(file, JSON.stringify(saved), { mode: 0o600 }); }
    }
    const publicOf = ({ d, ...rest }) => rest;
    this.issuerKey = await importJWK({ ...saved.issuer, alg: SIGNING_ALG }, SIGNING_ALG);
    this.jwks = { keys: [{ ...publicOf(saved.issuer), kid: this.kid, alg: SIGNING_ALG, use: 'sig' }] };
    this.signingPublic = { ...publicOf(saved.signing), alg: SIGNING_ALG };
    this.client = new AgentClient({ ps: this.config.ps, agentToken: () => this.agentToken(), signingKey: { ...saved.signing, alg: SIGNING_ALG },
      signingPublic: this.signingPublic, record: entry => this.log('outbound', entry) });
    return this;
  }
  sign(payload, typ) { return new SignJWT(payload).setProtectedHeader({ alg: SIGNING_ALG, typ, kid: this.kid }).sign(this.issuerKey); }
  // Each party is its own agent provider: it issues itself an agent token naming the person server and the key it signs requests with.
  async agentToken() {
    if (!this.cachedToken || this.cachedToken.exp - now() < 120) {
      const exp = now() + 3600;
      this.cachedToken = { exp, jwt: await this.sign({ iss: this.id, dwk: DWK.agent, sub: this.sub, ps: this.config.ps, cnf: { jwk: this.signingPublic },
        jti: id('agt'), iat: now(), exp }, TOKEN_TYP.agent) };
    }
    return this.cachedToken.jwt;
  }
  log(kind, data = {}) { this.entries.push({ at: new Date().toISOString(), party: this.name, kind, ...data }); if (this.entries.length > MAX_LOG) this.entries.shift(); }
  url(name) { return `https://${this.config.hosts[name]}`; }
  partyNameOf(iss) {
    if (iss === this.config.assistantProvider) return 'assistant';
    return Object.keys(this.config.hosts).find(name => `https://${this.config.hosts[name]}` === iss);
  }
  metadata() { return { 'aauth-agent.json': { issuer: this.id, jwks_uri: `${this.id}/jwks`, name: this.label } }; }
  async dispatch(request) {
    const path = new URL(request.url).pathname;
    if (request.method === 'GET' && path === '/jwks') return json(this.jwks);
    if (request.method === 'GET' && path.startsWith('/.well-known/')) {
      const document = this.metadata()[path.slice('/.well-known/'.length)];
      return document ? json(document) : problem('not_found', 'Unknown metadata document', 404);
    }
    if (path.startsWith('/lab/')) return this.lab(request, path);
    return this.handle(request);
  }
  // Lab-only endpoints, closed unless a lab token is configured, for the runner to read what happened.
  async lab(request, path) {
    const token = this.config.labToken, given = request.headers.get('x-lab-token') ?? '';
    if (!token || given.length !== token.length || !timingSafeEqual(Buffer.from(given), Buffer.from(token))) return problem('denied', 'Lab endpoints need the lab token', 403);
    if (request.method === 'GET' && path === '/lab/log') return json({ entries: this.entries });
    return this.labMore(request, path);
  }
  async labMore() { return problem('not_found', 'Unknown endpoint', 404); }
  async handle() { return problem('not_found', 'Unknown endpoint', 404); }
}

// One endpoint answers all three AAuth stages:
//   agent token  → identity-based access control, then ask for a person token
//   person token → issue a resource token naming the scope and billing account
//   auth token   → hand the verified token to the endpoint's policy
// No token in the three-party flow names the agent, so caller trust is decided on the request that carries the agent token.
class Resource extends Party {
  async init() { await super.init(); this.revocation = new MemoryRevocationStore(); return this; }
  metadata() {
    return { ...super.metadata(), 'aauth-resource.json': { issuer: this.id, jwks_uri: `${this.id}/jwks`, name: this.label, access_mode: 'auth-token',
      revocation_endpoint: `${this.id}/revoke`, scope_descriptions: SCOPE_DESCRIPTIONS[this.name], accept_signature_algs: [SIGNING_ALG] } };
  }
  trusts() { return false; }
  async dispatch(request) {
    if (request.method === 'POST' && new URL(request.url).pathname === '/revoke') return this.revoke(request);
    return super.dispatch(request);
  }
  // The person server takes a token back: refuse it from now on (slice 3 of the person server).
  async revoke(request) {
    const text = await request.text();
    if (text.length > 4096) return problem('invalid_request', 'Too large', 413);
    const signature = await verifySignature({ method: 'POST', authority: new URL(request.url).host, path: '/revoke', headers: request.headers, body: text },
      { requireContentDigest: true, supportedAlgorithms: [SIGNING_ALG] });
    if (!signature.verified || signature.keyType !== 'jwks_uri') return problem('invalid_signature', 'Revocations are signed by the person server', 401);
    const outcome = await applyRevocation({ id: signature.jwks_uri.id, dwk: signature.jwks_uri.dwk }, text, { store: this.revocation, issuers: [this.config.ps, ...(this.config.accessServer ? [this.config.accessServer] : [])] });
    this.log('revocation', { status: revocationResponse(outcome).status });
    return revocationResponse(outcome);
  }
  // `audience`: whom the resource token is addressed to when it is not the person server (an access server, four-party).
  // `issuer`: who has to have signed the auth token. The three-party paths take the person server's, the four-party path the access server's.
  async gate(request, text, { scope, account, decision, audience, issuer, trusts = caller => this.trusts(caller) }) {
    const url = new URL(request.url);
    const signature = await verifySignature({ method: request.method, authority: url.host, path: url.pathname, headers: request.headers, body: text });
    if (!signature.verified) {
      Object.assign(decision, { phase: 'verification', permitted: false, summary: `HTTP signature rejected: ${signature.error}` });
      const code = signature.signatureError?.error ?? 'invalid_signature';
      return { response: problem(code, signature.error, 401, { 'signature-error': `error=${code}` }) };
    }
    let token;
    try { token = await verifyToken({ jwt: signature.jwt.raw, httpSignatureThumbprint: signature.thumbprint, resource: this.id, accept: ['agent', 'person', 'auth'], revocation: this.revocation }); }
    catch (error) {
      Object.assign(decision, { phase: 'verification', permitted: false, error: error.message, summary: `${this.label} rejected the presented token: ${error.message}` });
      const code = error.code ?? 'invalid_jwt';
      return { response: problem(code, error.message, 401, { 'signature-error': `error=${code}`, ...(code === 'revoked_jwt' ? { 'aauth-requirement': buildAAuthHeader('person-token') } : {}) }) };
    }
    if (token.type === 'agent') {
      const caller = this.partyNameOf(token.iss);
      const rows = [row('RFC 9421 HTTP signature verifies', true, 'HTTP signature'), row(`agent token: ${token.sub}`, true, 'agent provider'),
        row(`trusts_caller(${PARTIES[caller] ?? token.iss}, ${this.label})`, trusts(caller), `${this.label} policy`)];
      decision.identity_rows = rows;
      if (!trusts(caller)) {
        Object.assign(decision, { phase: 'identity', permitted: false, rows, summary: `${this.label} does not trust ${PARTIES[caller] ?? token.iss} as a caller; no person server was contacted.` });
        return { response: problem('denied', `${this.label} does not accept calls from ${token.iss}`, 403) };
      }
      return { response: problem('person_token_required', 'Present a person token', 401, { 'aauth-requirement': buildAAuthHeader('person-token') }) };
    }
    if (token.type === 'person') {
      const resourceToken = await createResourceToken({ resource: this.id, audience: audience ?? token.iss, presentedToken: token, agentJkt: signature.thumbprint,
        scope, ...(account ? { account } : {}), kid: this.kid, alg: SIGNING_ALG }, (payload, header) => new SignJWT(payload).setProtectedHeader(header).sign(this.issuerKey));
      return { response: problem('auth_token_required', 'Present an auth token', 401, { 'aauth-requirement': buildAAuthHeader('auth-token', { resourceToken }) }) };
    }
    if (issuer && token.iss !== issuer) {
      Object.assign(decision, { phase: 'verification', permitted: false, summary: `${this.label} accepts auth tokens from ${issuer} here, not from ${token.iss}` });
      return { response: problem('denied', `Auth tokens from ${issuer} only`, 403) };
    }
    if (token.ps !== this.config.ps) {
      Object.assign(decision, { phase: 'verification', permitted: false, summary: `${this.label} accepts auth tokens from ${this.config.ps} only` });
      return { response: problem('denied', `Auth tokens from ${this.config.ps} only`, 403) };
    }
    return { token, raw: signature.jwt.raw, thumbprint: signature.thumbprint };
  }
}

class Operator extends Resource {
  trusts(caller) {
    if (this.name === 'planner') return caller === 'assistant';
    return this.config.edges.some(([from, to]) => from === caller && to === this.name);
  }
  accepts() {
    const emails = this.config.people.map(person => person.email);
    return this.config.accepts?.[this.name] ?? emails;
  }
  async handle(request) {
    const action = new URL(request.url).pathname.match(/^\/tasks\/(\w+)$/)?.[1];
    if (!action) return problem('not_found', 'Unknown task', 404);
    const text = await request.text();
    let body; try { body = JSON.parse(text || '{}'); } catch { return problem('invalid_request', 'Body must be JSON', 400); }
    const decision = { phase: 'pending', rows: [] };
    const gate = await this.gate(request, text, { scope: `${action} email`, account: body.payer, decision });
    if (gate.response) { this.log('refused', { action, operation_id: body.operation_id, ...decision }); return gate.response; }
    const { token, raw, thumbprint } = gate;
    const root = action === 'plan';
    const email = token.claims?.email ?? token.email;
    const rows = [row(`RFC 9421 signature · key ${thumbprint.slice(0, 10)}…`, true, 'HTTP signature'),
      row(`auth token iss == person server, aud == ${this.label}, cnf == signing key`, true, 'PS-signed auth token'),
      row(`accepts_requester("${email}")`, this.accepts().includes(email), `${this.label} policy`, this.accepts())];
    if (!root) rows.push(
      row(`scope ∋ "${action}"`, token.scope?.split(' ').includes(action) ?? false, 'PS-signed auth token', [token.scope]),
      row(`offers("${action}")`, (OFFERS[this.name] ?? []).includes(action), `${this.label} policy`, OFFERS[this.name]),
      row(`account "${token.account}" == requested payer "${body.payer}"`, token.account === body.payer, 'PS-signed auth token', [token.account]));
    Object.assign(decision, { phase: root ? 'ingress' : 'policy', rows });
    if (rows.some(check => !check.present)) {
      Object.assign(decision, { permitted: false, summary: `${this.label}'s local policy denied this call.` });
      this.log('denied', { action, operation_id: body.operation_id, ...decision });
      return problem('denied', decision.summary, 403);
    }
    this.log('authorized', { action, operation_id: body.operation_id, mission: token.mission_s256 ?? null, rows });
    return root ? this.plan(token, raw, body) : this.work(action, token, raw, body);
  }

  // The clearinghouse needs to know which provider bills, and AAuth tokens do not name agents. The provider says so in a JWT signed
  // with its agent provider key and bound to the key signing the request. Lab-defined.
  async billing(path, upstream, payload) {
    const assertion = await this.sign({ iss: this.id, operation_id: payload.operation_id, path, jkt: await calculateJwkThumbprint(this.signingPublic),
      iat: now(), exp: now() + 300 }, 'relay-billing+jwt');
    return this.client.call(this.url('clearinghouse'), path, { ...payload, provider_assertion: assertion }, { upstream, cacheKey: `clearinghouse|${payload.operation_id}|${path}` });
  }
  async work(action, token, upstream, body) {
    const reserve = await this.billing('/reserve', upstream, { operation_id: body.operation_id, action, amount: body.amount, payer: token.account });
    if (reserve.status >= 400 || reserve.status === 0) {
      const detail = reserve.data?.detail ?? reserve.data?.error;
      this.log('denied', { action, operation_id: body.operation_id, boundary: reserve.boundary, detail });
      return problem(reserve.data?.error ?? 'denied', detail, reserve.status || 403);
    }
    if (reserve.data.duplicate && reserve.data.status === 'settled') {
      this.log('reused', { action, operation_id: body.operation_id });
      return json({ status: 'reused', operation_id: body.operation_id });
    }
    this.log('reserved', { action, operation_id: body.operation_id, amount: body.amount, payer: token.account });
    const grant = reserve.data.grant;
    if (body.simulate_failure && this.config.labScenarios) {
      await this.billing('/release', upstream, { operation_id: body.operation_id, payer: token.account });
      this.log('released', { action, operation_id: body.operation_id });
      // 500, not 502: Cloudflare swaps an origin 502 or 504 for its own error page, which hides this body from the caller.
      return problem('operation_failed', 'Simulated operation failed; reservation released', 500);
    }
    const receipt = await this.sign({ iss: this.id, operation_id: body.operation_id, provider: this.name, grant_hash: await digest(grant), result: 'completed', iat: now() }, 'relay-receipt+jwt');
    const settle = await this.billing('/settle', upstream, { operation_id: body.operation_id, receipt, payer: token.account });
    if (settle.status !== 200) {
      const why = settle.data?.detail ?? settle.data?.error ?? `HTTP ${settle.status}`;
      this.log('denied', { action, operation_id: body.operation_id, step: 'settle', status: settle.status, boundary: settle.boundary, error: settle.data?.error, detail: why });
      return problem('server_error', `Settlement failed (HTTP ${settle.status}, ${settle.boundary === 'ps' ? 'the person server' : 'the clearinghouse'}): ${why}`, 500);
    }
    this.log('settled', { action, operation_id: body.operation_id, amount: body.amount, payer: token.account });
    const tasks = this.name === 'research' ? await this.researchDelegates(token, upstream, body) : [];
    return json({ status: 'settled', operation_id: body.operation_id, tasks });
  }
  async plan(token, upstream, body) {
    this.log('accepted', { requester: token.email });
    const payer = token.account;
    const scenario = this.config.labScenarios ? body.lab_scenario : undefined;
    const research = () => this.delegate('research', 'research', 5, upstream, { payer, scenario });
    let tasks;
    if (scenario === 'overspend') tasks = await Promise.all([research(), this.delegate('compute', 'compute', 60, upstream, { payer })]);
    else { tasks = [await research()]; tasks.push(await this.delegate('compute', 'compute', 25, upstream, { payer })); }
    return json({ status: 'planned', tasks });
  }
  async researchDelegates(token, upstream, body) {
    const scenario = this.config.labScenarios ? body.lab_scenario : undefined;
    let forge;
    if (scenario === 'untrusted') {
      // A rogue key mints an auth token that claims to come from the trusted person server.
      const rogue = await generateKeyPair(SIGNING_ALG, { extractable: true });
      forge = async (resourceToken, personToken) => new SignJWT({ iss: this.config.ps, dwk: DWK.person, aud: resourceToken.iss, ps: this.config.ps,
        sub: resourceToken.sub, jti: id('at'), iat: now(), exp: now() + 600, cnf: decodeJwt(personToken).cnf, scope: resourceToken.scope,
        account: token.account, mission_s256: resourceToken.mission_s256, email: token.email })
        .setProtectedHeader({ alg: SIGNING_ALG, typ: TOKEN_TYP.auth, kid: 'rogue' }).sign(rogue.privateKey);
    }
    const options = { payer: scenario === 'payer_swap' ? 'mallory-org' : token.account, fail: scenario === 'failure', forge };
    const action = scenario === 'forbidden' ? 'delete' : 'search';
    const amount = scenario === 'overspend' ? 60 : 10;
    const first = await this.delegate('search', action, amount, upstream, options);
    const tasks = [first];
    if (scenario === 'retry' && first.status === 'settled') tasks.push(await this.delegate('search', action, amount, upstream, { ...options, operationId: first.operation_id }));
    return tasks;
  }
  // One call to another operator, as an intermediary: the auth token this operator holds goes along as the upstream token.
  async delegate(provider, action, amount, upstream, options = {}) {
    const operation_id = options.operationId ?? id('op');
    const body = { operation_id, action, amount, payer: options.payer, ...(options.fail ? { simulate_failure: true } : {}), ...(options.scenario ? { lab_scenario: options.scenario } : {}) };
    const result = await this.client.call(this.url(provider), `/tasks/${action}`, body, { upstream, forge: options.forge, cacheKey: `${provider}|${action}|${operation_id}` });
    const ok = result.status === 200;
    const task = { provider, action, amount, operation_id, status: ok ? result.data.status : 'denied', http_status: result.status, boundary: result.boundary,
      ...(ok ? { tasks: result.data.tasks ?? [] } : { error: result.data?.detail ?? result.data?.error ?? `HTTP ${result.status}`, code: result.data?.error }) };
    this.log('delegated', { provider, action, operation_id, status: task.status, error: task.error });
    return task;
  }
}

class Clearinghouse extends Resource {
  async init() {
    await super.init();
    this.operations = new Map(); this.queue = Promise.resolve();
    this.credits = new Map(this.config.people.map(person => [person.payer, person.credits ?? 100]));
    return this;
  }
  trusts(caller) { return Object.hasOwn(OPERATORS, caller); }
  async provider(assertion, thumbprint, path, operationId) {
    const issuer = decodeJwt(assertion).iss;
    const name = this.partyNameOf(issuer);
    if (!Object.hasOwn(OPERATORS, name)) throw new Error('Provider assertion is not from a registered operator');
    const keys = createLocalJWKSet(await discoverJwks({ iss: issuer, dwk: DWK.agent }));
    const { payload } = await jwtVerify(assertion, keys, { issuer, typ: 'relay-billing+jwt' });
    if (payload.jkt !== thumbprint || payload.path !== path || payload.operation_id !== operationId) throw new Error('Provider assertion is not bound to this request');
    return name;
  }
  async handle(request) {
    const path = new URL(request.url).pathname;
    const text = await request.text();
    let body; try { body = JSON.parse(text || '{}'); } catch { return problem('invalid_request', 'Body must be JSON', 400); }
    // /account is the one path a person's own agent calls directly. With an access server named it is four-party: the resource token is
    // addressed to the access server and only its auth tokens are taken. The paths the operators bill through stay three-party unless
    // ACCESS_SERVER_FOR_BILLING is set, when they are four-party as well (the operators' calls then carry an upstream token to it).
    const fourParty = !!this.config.accessServer && (path === '/account' || this.config.billingViaAccessServer === true);
    // Operators bill through the other paths; the person's own agent, the Assistant, asks about the account.
    const gate = await this.gate(request, text, { scope: 'billing', account: body.payer, decision: {}, trusts: caller => (path === '/account' ? caller === 'assistant' : this.trusts(caller)),
      audience: fourParty ? this.config.accessServer : undefined, issuer: fourParty ? this.config.accessServer : this.config.ps });
    if (gate.response) return gate.response;
    const { token, thumbprint } = gate;
    // The person server has already checked the mission and that the payer is the one the person named; this checks the account is real.
    if (!token.mission_s256 || !this.credits.has(token.account)) return problem('denied', 'Clearinghouse: the token is not for a mission paying from a known account', 403);
    // A person is known here by the person server and the identifier it gave them at this resource, together: (ps, sub). A four-party
    // token's `iss` is the access server, so `iss` and `sub` alone would not say which person server vouches for them.
    if (path === '/account') {
      const { accounts } = this.snapshot();
      this.log('account', { payer: token.account, issuer: token.iss, ps: token.ps });
      return json({ account: token.account, ...accounts[token.account], person: { ps: token.ps, sub: token.sub }, issuer: token.iss, four_party: fourParty });
    }
    let provider;
    try { provider = await this.provider(body.provider_assertion, thumbprint, path, body.operation_id); }
    catch (error) { return problem('invalid_request', error.message, 400); }
    if (path === '/reserve') return this.serialize(() => this.reserve(provider, token, body));
    if (path === '/settle') return this.settle(provider, body);
    if (path === '/release') {
      const entry = this.operations.get(body.operation_id);
      if (entry?.provider === provider && entry.status === 'reserved') entry.status = 'released';
      return json({ status: 'released' });
    }
    return problem('not_found', 'Unknown endpoint', 404);
  }
  serialize(work) { const pending = this.queue.then(work); this.queue = pending.catch(() => {}); return pending; }
  available(payer) {
    const used = [...this.operations.values()].filter(entry => entry.payer === payer && entry.status !== 'released').reduce((sum, entry) => sum + entry.amount, 0);
    return this.credits.get(payer) - used;
  }
  async reserve(provider, token, body) {
    if (!Number.isInteger(body.amount) || body.amount <= 0) return problem('invalid_request', 'Price must be a positive integer number of credits', 400);
    const fingerprint = await digest({ operation_id: body.operation_id, provider, action: body.action, amount: body.amount, payer: token.account, mission: token.mission_s256 });
    const previous = this.operations.get(body.operation_id);
    if (previous) {
      if (previous.fingerprint !== fingerprint) return problem('idempotency_conflict', 'Operation ID reused with different billing details', 409);
      if (previous.status === 'released') return problem('released', 'This operation was released; create a new operation ID', 409);
      return json({ grant: previous.grant, duplicate: true, status: previous.status });
    }
    const available = this.available(token.account);
    if (body.amount > available) return problem('insufficient_credits', `Insufficient credits: ${body.amount} requested, ${available} available`, 402, {}, { requested: body.amount, available });
    const grant = await this.sign({ iss: this.id, operation_id: body.operation_id, mission_s256: token.mission_s256, payer: token.account, provider,
      amount: body.amount, fingerprint, available_before: available, iat: now() }, 'relay-grant+jwt');
    // `issuer` is who issued the auth token this was reserved under: the person server, or the access server when billing is four-party.
    this.operations.set(body.operation_id, { id: body.operation_id, fingerprint, provider, payer: token.account, amount: body.amount, status: 'reserved', issuer: token.iss, grant, receipt: null });
    this.log('reserved', { operation_id: body.operation_id, provider, payer: token.account, amount: body.amount, available_before: available });
    return json({ grant, duplicate: false, status: 'reserved' });
  }
  async settle(provider, body) {
    const entry = this.operations.get(body.operation_id);
    try {
      const issuer = `https://${this.config.hosts[provider]}`;
      const keys = createLocalJWKSet(await discoverJwks({ iss: issuer, dwk: DWK.agent }));
      const { payload } = await jwtVerify(body.receipt, keys, { issuer, typ: 'relay-receipt+jwt' });
      if (payload.result !== 'completed') throw new Error('Receipt does not prove completion');
      if (!entry || entry.provider !== provider || payload.grant_hash !== await digest(entry.grant)) throw new Error('Receipt is not bound to this provider and reservation');
      if (entry.status === 'released') throw new Error('Cannot settle a released reservation');
    } catch (error) { return problem('invalid_receipt', error.message, 400); }
    entry.status = 'settled'; entry.receipt = body.receipt;
    this.log('settled', { operation_id: body.operation_id, provider, amount: entry.amount });
    return json({ status: 'settled', operation_id: body.operation_id, amount: entry.amount });
  }
  snapshot() {
    const operations = [...this.operations.values()];
    const sum = (payer, status) => operations.filter(entry => entry.payer === payer && entry.status === status).reduce((total, entry) => total + entry.amount, 0);
    return { accounts: Object.fromEntries([...this.credits].map(([payer, credits]) => [payer,
      { credits, settled: sum(payer, 'settled'), reserved: sum(payer, 'reserved'), available: this.available(payer) }])),
    operations: operations.map(({ grant, receipt, fingerprint, ...entry }) => entry),
    balances: Object.fromEntries(Object.keys(OPERATORS).map(name => [name, operations.filter(entry => entry.provider === name && entry.status === 'settled').reduce((total, entry) => total + entry.amount, 0)])) };
  }
  async labMore(request, path) {
    if (request.method === 'GET' && path === '/lab/state') return json(this.snapshot());
    // Start a scenario clean: forget every operation and set the accounts to the credits given.
    if (request.method === 'POST' && path === '/lab/reset') {
      let body; try { body = await request.json(); } catch { body = {}; }
      this.operations.clear();
      for (const person of this.config.people) this.credits.set(person.payer, body.credits?.[person.payer] ?? person.credits ?? 100);
      this.log('reset', { credits: Object.fromEntries(this.credits) });
      return json(this.snapshot());
    }
    return super.labMore(request, path);
  }
}

export async function createParties(config) {
  const parties = { clearinghouse: await new Clearinghouse(config, 'clearinghouse').init() };
  for (const name of Object.keys(OPERATORS)) parties[name] = await new Operator(config, name).init();
  return parties;
}
