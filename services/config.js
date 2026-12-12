// What a deployment decides: who the person server is, the host of each party, who the people are. None of it is committed.
import { readFileSync } from 'node:fs';
import { DEFAULT_EDGES, OPERATORS } from './common.js';

const NAMES = [...Object.keys(OPERATORS), 'clearinghouse'];

export function configFrom(env = process.env) {
  const people = env.RELAY_PEOPLE_FILE ? JSON.parse(readFileSync(env.RELAY_PEOPLE_FILE, 'utf8')) : [];
  return {
    ps: env.PERSON_SERVER ?? 'https://person.zkp.au',
    // The clearinghouse's own access server (four-party AAuth). Absent: it is a three-party resource only, as before.
    accessServer: env.ACCESS_SERVER || undefined,
    // With an access server named, also bill through it: /reserve, /settle and /release (called by the operators, each on a chained token)
    // become four-party too. Off by default, so the three-party scenarios do not change.
    billingViaAccessServer: env.ACCESS_SERVER_FOR_BILLING === 'true',
    assistantProvider: env.ASSISTANT_PROVIDER ?? 'https://agents.zkp.au',
    hosts: Object.fromEntries(NAMES.map(name => [name, env[`RELAY_HOST_${name.toUpperCase()}`] ?? `relay-${name}.zkp.au`])),
    dataDir: env.RELAY_DATA_DIR,
    // [{ email, name, payer, credits }]: who may be served, whom each pays as, and what the payer's account holds.
    people,
    edges: env.RELAY_EDGES ? JSON.parse(env.RELAY_EDGES) : DEFAULT_EDGES,
    // Operator name to the emails it accepts as the original requester. Absent means everyone in `people`.
    accepts: env.RELAY_ACCEPTS ? JSON.parse(env.RELAY_ACCEPTS) : null,
    labToken: env.RELAY_LAB_TOKEN,
    labScenarios: env.RELAY_LAB_SCENARIOS === '1',
  };
}
