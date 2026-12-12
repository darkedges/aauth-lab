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
