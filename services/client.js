// The agent side: sign requests with a key bound into an agent token and walk the three-party flow, with call chaining when the
// caller holds an upstream token. Ported from Agent.authorizedCall in lib/relay.js; the person server's endpoints come from its
// metadata, so the same client talks to AuthStack and to the lab's simulated person server.
import { fetch as signedFetch } from '@hellocoop/httpsig';
import { calculateJwkThumbprint, decodeJwt } from 'jose';
import { now, requirementOf } from './common.js';

export class AgentClient {
  // agentToken: () => Promise<string>. signingKey / signingPublic: JWKs (Ed25519) the agent token's cnf names.
  constructor({ ps, agentToken, signingKey, signingPublic, record = () => {}, personTokens = new Map() }) {
    Object.assign(this, { ps, agentToken, signingKey, signingPublic, record, personTokens });
    this.authTokens = new Map();
    // A person token is for one resource and one agent key, and lasts a while: ask once, not once per call. Asking twice with the same
    // content in the same second also looks like a replay to the person server.
    this.issuedPersonTokens = new Map();
    this.metadata = null;
  }
  async endpoints() {
    if (!this.metadata) {
      const response = await fetch(`${this.ps}/.well-known/aauth-person.json`);
      if (!response.ok) throw new Error(`Person server metadata answered ${response.status}`);
      this.metadata = await response.json();
    }
    return this.metadata;
  }
  async send(url, { method = 'POST', body, token, step }) {
    const headers = body === undefined ? undefined : { 'content-type': 'application/json' };
    const response = await signedFetch(url, { method, ...(headers ? { headers, body: JSON.stringify(body) } : {}),
      signingKey: this.signingKey, signatureKey: { type: 'jwt', jwt: token } });
    const text = await response.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    // AuthStack says error_description where the simulator said detail.
    if (data && typeof data === 'object' && data.detail === undefined && data.error_description) data.detail = data.error_description;
    const header = response.headers.get('aauth-requirement');
    const requirement = header ? requirementOf(header) : null;
    this.record({ step, url, method, status: response.status, requirement: requirement?.requirement ?? null });
    return { status: response.status, data, requirement, header, location: response.headers.get('location') };
  }
  // The person server may answer 202 and wait for a person (a mission proposal); poll its Location with signed GETs.
  async deferred(response, step, { interval = 1000, polls = 600 } = {}) {
    for (let count = 0; response.status === 202 && response.location && count < polls; count++) {
      await new Promise(resolve => setTimeout(resolve, interval));
      response = await this.send(new URL(response.location, this.ps).href, { method: 'GET', token: await this.agentToken(), step });
    }
    return response;
  }
  async call(url, path, body, { upstream, mission, loginHint, cacheKey = `${url}${path}`, forge } = {}) {
    const record = {};
    const agentToken = await this.agentToken();
    const cached = this.authTokens.get(cacheKey);
    if (cached) {
      const reuse = await this.send(`${url}${path}`, { body, token: cached, step: 'auth_token_call' });
      if (reuse.status !== 401) return { ...reuse, record: { auth_token: cached, reused_token: true }, boundary: url };
      this.authTokens.delete(cacheKey);
    }
    const identity = await this.send(`${url}${path}`, { body, token: agentToken, step: 'agent_token_call' });
    if (identity.requirement?.requirement !== 'person-token') return { ...identity, record, boundary: url };
    const endpoints = await this.endpoints();
    record.person_token = upstream ? undefined : this.personTokens.get(url);
    const personKey = `${url}|${upstream ?? mission ?? ''}`;
    const remembered = this.issuedPersonTokens.get(personKey);
    if (!record.person_token && remembered && decodeJwt(remembered).exp - now() > 30) record.person_token = remembered;
    if (!record.person_token) {
      const person = await this.send(endpoints.person_token_endpoint, { token: agentToken, step: 'person_token_request',
        body: { resource: url, ...(upstream ? { upstream_token: upstream } : mission ? { mission_s256: mission } : {}), ...(loginHint ? { login_hint: loginHint } : {}) } });
      if (person.status !== 200) return { ...person, record, boundary: 'ps' };
      record.person_token = person.data.person_token;
      this.issuedPersonTokens.set(personKey, record.person_token);
    }
    const challenge = await this.send(`${url}${path}`, { body, token: record.person_token, step: 'person_token_call' });
    if (challenge.requirement?.requirement !== 'auth-token') return { ...challenge, record, boundary: url };
    record.resource_token = challenge.requirement.resourceToken;
    // Resource challenge verification, by the agent.
    const issued = decodeJwt(record.resource_token), presented = decodeJwt(record.person_token);
    const problems = [['iss', issued.iss === url], ['agent_jkt', issued.agent_jkt === await calculateJwkThumbprint(this.signingPublic)],
      ['ps', issued.ps === this.ps], ['sub', issued.sub === presented.sub], ['presented_jti', issued.presented_jti === presented.jti],
      ['exp', issued.exp > now()]].filter(([, ok]) => !ok).map(([name]) => name);
    if (problems.length) return { status: 0, data: { error: 'invalid_resource_token', detail: `Agent rejected the resource token: ${problems.join(', ')}` }, record, boundary: 'agent' };
    if (forge) record.auth_token = await forge(issued, record.person_token);
    else {
      const exchange = await this.send(endpoints.auth_token_endpoint, { token: agentToken, step: 'auth_token_request',
        body: { resource_token: record.resource_token, presented_token: record.person_token, ...(upstream ? { upstream_token: upstream } : {}) } });
      if (exchange.status !== 200) return { ...exchange, record, boundary: 'ps' };
      record.auth_token = exchange.data.auth_token;
    }
    const final = await this.send(`${url}${path}`, { body, token: record.auth_token, step: 'auth_token_call' });
    if (final.status < 400 && !forge) this.authTokens.set(cacheKey, record.auth_token);
    return { ...final, record, boundary: url };
  }
}
