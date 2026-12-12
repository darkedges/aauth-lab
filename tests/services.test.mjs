// The real services, run in one process against the lab's simulated person server. The services reach each other and the person
// server through globalThis.fetch, which is routed here by host name; nothing is mocked above the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createLab } from '../lib/relay.js';
import { createRelayServer } from '../services/server.js';
import { AgentClient } from '../services/client.js';
import { DEFAULT_EDGES } from '../services/common.js';

const ALICE = { email: 'alice@alice-org.example', name: 'Alice', payer: 'alice-org', credits: 100 };
const NAMES = ['planner', 'research', 'search', 'compute', 'clearinghouse'];

async function withServices(work, overrides = {}) {
  const lab = await createLab();
  const upstream = globalThis.fetch;
  try {
    const { assistant, ps } = lab.parties;
    ps.bind(assistant.sub, 'alice');
    const config = { ps: ps.id, assistantProvider: assistant.id, hosts: Object.fromEntries(NAMES.map(name => [name, `${name}.svc.relay.example`])),
      people: [ALICE], edges: DEFAULT_EDGES, accepts: null, labToken: 'lab-secret', labScenarios: true, ...overrides };
    const { parties, handler } = await createRelayServer(config);
    const hosts = new Set(Object.values(parties).map(party => party.host));
    globalThis.fetch = async (input, init) => { const request = new Request(input, init); return hosts.has(new URL(request.url).host) ? handler(request) : upstream(input, init); };
    const id = name => parties[name].id;
    const scopes = Object.fromEntries(NAMES.map(name => [id(name), name === 'clearinghouse' ? ['billing'] : name === 'planner' ? ['plan'] : [name, ...(name === 'search' ? [] : [])]]));
    const proposal = await lab.proposeMission(assistant, { description: 'test', tools: [], resources: [id('planner')], relay: { payer: ALICE.payer, budget: 100, scopes } });
    assert.equal(proposal.status, 200);
    const client = new AgentClient({ ps: ps.id, agentToken: async () => assistant.agentToken, signingKey: assistant.signingPrivate, signingPublic: assistant.signingPublic,
      personTokens: new Map(Object.entries(proposal.data.person_tokens)) });
    const run = (scenario, extra = {}) => client.call(id('planner'), '/tasks/plan', { payer: ALICE.payer, lab_scenario: scenario, ...extra }, { mission: proposal.data.s256 });
    const state = async () => (await (await globalThis.fetch(`${id('clearinghouse')}/lab/state`, { headers: { 'x-lab-token': 'lab-secret' } })).json());
    await work({ lab, parties, id, run, state, client, mission: proposal.data.s256 });
  } finally { globalThis.fetch = upstream; lab.close(); }
}
const flatten = tasks => tasks.flatMap(task => [task, ...flatten(task.tasks ?? [])]);

test('happy path: the planner delegates to research and compute, research delegates to search, all settle and are billed to the payer', async () => {
  await withServices(async ({ run, state }) => {
    const result = await run('happy');
    assert.equal(result.status, 200, JSON.stringify(result.data));
    const tasks = flatten(result.data.tasks);
    assert.deepEqual(tasks.map(task => [task.provider, task.status]), [['research', 'settled'], ['search', 'settled'], ['compute', 'settled']]);
    const ledger = await state();
    assert.equal(ledger.accounts['alice-org'].settled, 5 + 10 + 25);
    assert.deepEqual(ledger.balances, { planner: 0, research: 5, search: 10, compute: 25 });
  });
});

test('payer_swap: the person server refuses a resource token naming another payer', async () => {
  await withServices(async ({ run }) => {
    const search = flatten((await run('payer_swap')).data.tasks).find(task => task.provider === 'search');
    assert.deepEqual([search.status, search.code, search.boundary], ['denied', 'denied', 'ps']);
  });
});

test('forbidden: delete at search is outside the mission, and the person server says no', async () => {
  await withServices(async ({ run, state }) => {
    const search = flatten((await run('forbidden')).data.tasks).find(task => task.provider === 'search');
    assert.deepEqual([search.status, search.code, search.boundary], ['denied', 'denied', 'ps']);
    assert.equal((await state()).accounts['alice-org'].settled, 5 + 25);
  });
});

test('untrusted: an auth token signed by a rogue key is refused by the resource', async () => {
  await withServices(async ({ run }) => {
    const search = flatten((await run('untrusted')).data.tasks).find(task => task.provider === 'search');
    assert.equal(search.status, 'denied');
    assert.equal(search.http_status, 401);
  });
});

test('overspend: the clearinghouse refuses what the account cannot cover, and settled never exceeds the credits', async () => {
  await withServices(async ({ run, state }) => {
    const tasks = flatten((await run('overspend')).data.tasks);
    assert.ok(tasks.some(task => task.code === 'insufficient_credits'), JSON.stringify(tasks));
    const account = (await state()).accounts['alice-org'];
    assert.ok(account.settled + account.reserved <= 100);
  });
});

test('retry: the same operation id returns the existing settlement and is charged once', async () => {
  await withServices(async ({ run, state }) => {
    const searches = flatten((await run('retry')).data.tasks).filter(task => task.provider === 'search');
    assert.deepEqual(searches.map(task => task.status), ['settled', 'reused']);
    assert.equal((await state()).balances.search, 10);
  });
});

test('failure: a failed operation releases its reservation and charges nothing', async () => {
  await withServices(async ({ run, state }) => {
    const search = flatten((await run('failure')).data.tasks).find(task => task.provider === 'search');
    assert.deepEqual([search.status, search.code], ['denied', 'operation_failed']);
    // Not a 502 or 504: Cloudflare replaces those with its own page, and the caller never sees the reason.
    assert.equal(search.http_status, 500);
    const ledger = await state();
    assert.equal(ledger.balances.search, 0);
    assert.ok(ledger.operations.some(operation => operation.provider === 'search' && operation.status === 'released'));
  });
});

test('a requester the planner does not accept is refused before anything is delegated', async () => {
  await withServices(async ({ run, state }) => {
    const result = await run('happy');
    assert.equal(result.status, 403);
    assert.equal((await state()).accounts['alice-org'].settled, 0);
  }, { accepts: { planner: ['bob@bob-org.example'] } });
});

test('an agent that is not the Assistant is not trusted by the planner', async () => {
  await withServices(async ({ parties, id }) => {
    const intruder = new AgentClient({ ps: parties.research.config.ps, agentToken: () => parties.research.agentToken(), signingKey: parties.research.client.signingKey, signingPublic: parties.research.signingPublic });
    const result = await intruder.call(id('planner'), '/tasks/plan', { payer: ALICE.payer });
    assert.equal(result.status, 403);
  });
});

test('lab endpoints are closed without the lab token', async () => {
  await withServices(async ({ id }) => {
    const response = await globalThis.fetch(`${id('clearinghouse')}/lab/state`);
    assert.equal(response.status, 403);
  });
});

test('each party publishes its metadata and keys; resources name a revocation endpoint', async () => {
  await withServices(async ({ id }) => {
    for (const name of NAMES) {
      assert.equal((await globalThis.fetch(`${id(name)}/jwks`)).status, 200);
      assert.equal((await globalThis.fetch(`${id(name)}/.well-known/aauth-agent.json`)).status, 200);
      const resource = await (await globalThis.fetch(`${id(name)}/.well-known/aauth-resource.json`)).json();
      assert.equal(resource.revocation_endpoint, `${id(name)}/revoke`);
    }
  });
});

test('an operator asks the person server for a person token once per resource and upstream, not once per call', async () => {
  await withServices(async ({ run, lab }) => {
    assert.equal((await run('happy')).status, 200);
    const asked = lab.parties.ps.log.filter(entry => entry.type === 'person_token').map(entry => `${entry.agent}|${entry.resource}|${entry.chained}`);
    assert.equal(new Set(asked).size, asked.length, `a person token was asked for twice: ${asked}`);
  });
});

// ---- four-party: the clearinghouse's /account takes auth tokens from an access server ------------------------------------------

import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import { SIGNING_ALG, TOKEN_TYP } from '@aauth/resource';

/** A stand-in access server: it publishes its metadata and keys, and signs the auth tokens a real one (AuthStack) would. */
async function accessServer(host) {
  const { privateKey, publicKey } = await generateKeyPair(SIGNING_ALG, { extractable: true });
  const jwks = { keys: [{ ...(await exportJWK(publicKey)), kid: 'as-1', alg: SIGNING_ALG, use: 'sig' }] };
  const id = `https://${host}`;
  const documents = new Map([[`${id}/.well-known/aauth-access.json`, { issuer: id, jwks_uri: `${id}/jwks`, auth_token_endpoint: `${id}/aauth/token` }], [`${id}/jwks`, jwks]]);
  /** What the person server would have the access server sign for this resource token, as an agent's `forge` hook. */
  const forge = (ps, over = {}) => async (resourceToken, personToken) => {
    const person = (await import('jose')).decodeJwt(personToken);
    const seconds = Math.floor(Date.now() / 1000);
    return new SignJWT({ iss: id, dwk: 'aauth-access.json', aud: resourceToken.iss, ps, sub: resourceToken.sub, scope: resourceToken.scope, account: resourceToken.account,
      mission_s256: resourceToken.mission_s256, cnf: person.cnf, jti: `as-${seconds}-${Math.random()}`, iat: seconds, exp: seconds + 600, ...over })
      .setProtectedHeader({ alg: SIGNING_ALG, typ: TOKEN_TYP.auth, kid: 'as-1' }).sign(privateKey);
  };
  return { id, documents, forge };
}

const withAccessServers = async (work, hosts = ['access.svc.relay.example']) => {
  const servers = await Promise.all(hosts.map(accessServer));
  const upstream = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    for (const server of servers) if (server.documents.has(url)) return Response.json(server.documents.get(url));
    return upstream(input, init);
  };
  try { await work(servers); } finally { globalThis.fetch = upstream; }
};

test('three-party: /account tells a person their own account, keyed by the person server and the identifier it gave them', async () => {
  await withServices(async ({ client, id, mission, lab }) => {
    const result = await client.call(id('clearinghouse'), '/account', { payer: ALICE.payer }, { mission });
    assert.equal(result.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.account, 'alice-org');
    assert.equal(result.data.credits, 100);
    assert.equal(result.data.person.ps, lab.parties.ps.id);
    assert.ok(result.data.person.sub);
    assert.equal(result.data.issuer, lab.parties.ps.id);
    assert.equal(result.data.four_party, false);
  });
});

const AS_HOST = 'access.svc.relay.example';
const fourParty = (work, overrides = {}) => withAccessServers(async servers => {
  await withServices(work.bind(null, servers), { accessServer: `https://${AS_HOST}`, ...overrides });
}, [AS_HOST, 'other-access.svc.relay.example']);

test('four-party: with an access server named, the resource token is addressed to it and its auth token is taken', async () => {
  await fourParty(async ([as], { client, id, mission, lab }) => {
    let sawAudience;
    const forge = as.forge(lab.parties.ps.id);
    const result = await client.call(id('clearinghouse'), '/account', { payer: ALICE.payer },
      { mission, forge: async (resourceToken, personToken) => { sawAudience = resourceToken.aud; return forge(resourceToken, personToken); } });
    assert.equal(sawAudience, as.id, 'the resource token names the access server as its audience');
    assert.equal(result.status, 200, JSON.stringify(result.data));
    assert.equal(result.data.issuer, as.id);
    assert.equal(result.data.four_party, true);
    // The person is the person server's, with the identifier it gave them here: not the access server's.
    assert.equal(result.data.person.ps, lab.parties.ps.id);
  });
});

test('four-party: an access server it was not told about is refused, even with a valid signature', async () => {
  await fourParty(async ([, other], { client, id, mission, lab }) => {
    const result = await client.call(id('clearinghouse'), '/account', { payer: ALICE.payer }, { mission, forge: other.forge(lab.parties.ps.id) });
    assert.equal(result.status, 403);
    assert.equal(result.data.error, 'denied');
  });
});

test('four-party: a token naming another person server is refused', async () => {
  await fourParty(async ([as], { client, id, mission }) => {
    const result = await client.call(id('clearinghouse'), '/account', { payer: ALICE.payer }, { mission, forge: as.forge('https://some-other-ps.example') });
    assert.equal(result.status, 403);
  });
});

test('four-party: the paths the operators bill through still take the person server\'s tokens only', async () => {
  await fourParty(async ([as], { run, state }) => {
    // The whole chain still works, with the access server configured: /reserve, /settle and /release are three-party.
    const result = await run('happy');
    assert.equal(result.status, 200, JSON.stringify(result.data));
    assert.equal((await state()).accounts['alice-org'].settled, 5 + 10 + 25);
  });
});

test('four-party: an access server that takes a token back is heard, and the token stops working', async () => {
  await fourParty(async ([as], { client, id, parties, mission, lab }) => {
    const clearinghouse = parties.clearinghouse;
    let authToken;
    const forge = as.forge(lab.parties.ps.id);
    const first = await client.call(id('clearinghouse'), '/account', { payer: ALICE.payer }, { mission, forge: async (r, p) => (authToken = await forge(r, p)) });
    assert.equal(first.status, 200);
    // Revoking is signed by the access server (dwk aauth-access.json); the lab's stand-in cannot sign HTTP requests, so apply it directly.
    const { applyRevocation } = await import('@aauth/resource');
    const { jti, exp } = (await import('jose')).decodeJwt(authToken);
    const outcome = await applyRevocation({ id: as.id, dwk: 'aauth-access.json' }, JSON.stringify({ jti, exp }), { store: clearinghouse.revocation, issuers: [clearinghouse.config.ps, clearinghouse.config.accessServer] });
    assert.equal(outcome.ok, true);
    const again = await client.call(id('clearinghouse'), '/account', { payer: ALICE.payer }, { mission, forge: async () => authToken });
    assert.equal(again.status, 401);
    assert.equal(again.data.error, 'revoked_jwt');
  });
});

test('four-party billing: with the switch on, the billing calls are addressed to the access server, which the simulator\'s person server cannot serve', async () => {
  await fourParty(async (_servers, { run, state }) => {
    // The resource token for /reserve now names the access server as its audience. The simulator's person server only knows three-party, so
    // it refuses it: that nothing was billed shows the switch took effect (the live proof is the runner's four_party_chain scenario).
    const result = await run('happy');
    assert.ok(result.data.tasks.every(task => task.status === 'denied' && task.code === 'invalid_resource_token'), JSON.stringify(result.data));
    assert.equal((await state()).accounts['alice-org'].settled, 0);
  }, { billingViaAccessServer: true });
});
