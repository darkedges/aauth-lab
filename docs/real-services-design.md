# The Relay lab as real services (design, for review)

Status: decided in review (2026-12-12), not yet built. The decisions are in section 7.

## 1. What changes and what does not

Today the lab runs every party in one process on a virtual network (`routes` in `lib/relay.js`) with its own person server
(`PersonServer`, about 250 of the 869 lines). The goal is the same story with real parties: the four operators and the clearinghouse
become services at public names, and the person server is AuthStack (`person.zkp.au`), with Alice and Bob being real people who sign in
there and approve a mission on its page.

Unchanged: `lib/relay.js`, the simulator, the web UI and `pnpm check`. The real services are added beside them under `services/`.
The simulator stays as the fast, offline version and as the reference the services are compared with.

## 2. What AuthStack's person server already provides

Built and proved live (authstack slice 4, 2026-12-12) with a planner that chains to a search resource under a mission:

- `mission_endpoint`: a signed proposal gets `202` plus an interaction page; on approval the agent receives the mission, its `s256` and a
  person token for each approved resource. Tokens carry `mission_s256`.
- Call chaining with `upstream_token`; the intermediary is its own agent provider (so each operator host is in `trustedAgentProviders`).
- A per-resource scope ceiling: an auth token is issued without asking anyone only when the scope is inside the mission's ceiling for that
  resource; with no ceiling a chained request is refused `403 denied`.
- `account`: a resource token's `account` must equal the mission's `account`, or the PS refuses.
- The `email` claim only when scope `email` was agreed (here: in the ceiling).
- Ending a mission revokes every token issued under it and tells each resource at its `revocation_endpoint`.

## 3. Mapping the lab onto it

| Lab (simulated PS) | AuthStack |
|---|---|
| `POST /missions` | `POST /aauth/mission` (discover it from person metadata) |
| `POST /person-token`, `/auth-token` | `POST /aauth/person`, `/aauth/token` |
| `relay.scopes` per resource | the mission's `scopes` ceiling (resource to scope list, resources within `resources`) |
| `relay.payer` | the mission's `account` |
| `relay.budget` | not carried by the mission: see 4 |
| `GET /missions/{s256}` read by the clearinghouse | not built: see 4 |
| `approved_resources` = planner only | all five hosts, because AuthStack requires the ceiling resources to be among them |

Scenarios, by who stops them:

| Scenario | Stopped by | Real behaviour |
|---|---|---|
| happy | nobody | full chain, settled |
| payer_swap | PS | resource token `account` is not the mission's: refused |
| forbidden (`delete` at search) | PS | scope outside the ceiling, chained, so `403 denied` |
| untrusted (forged auth token) | the resource | token not signed by the PS key in its JWKS |
| overspend (60 + 60 on 100) | clearinghouse | serialized reservations, `402 insufficient_credits` |
| retry | clearinghouse | same operation id returns the existing settlement |
| failure | operator and clearinghouse | reservation released |
| consent declined | the person | clicks Deny on the page |
| Bob as requester | the operators | `accepts_requester` list excludes the email |

## 4. The two places AuthStack differs from the simulator

**Budget.** AuthStack enforces only resources and scopes over a mission (a decision already made, authstack design doc 11). The
simulator's `relay.budget` rides in a lab extension member that AuthStack would not store, and the clearinghouse reads it back from an
unauthenticated `GET /missions/{s256}` that AuthStack does not offer. Proposal: the budget becomes the clearinghouse's own balance for
the payer account (`alice-org` has 100 credits), the way a real billing system works, and the mission description tells Alice the figure
in words. The clearinghouse accepts a request when the auth token is from `person.zkp.au`, scope `billing`, and `account` names a payer
it holds. Cost: the approved mission no longer proves the budget, only the account. This is called out on the page and in the write-up.

**Email and people.** Operators accept a requester by the `email` claim. The real address is whoever signs in at AuthStack, so the
accepted-requester lists and the email-to-payer map come from configuration on the machine running the services, not from the repository.
Bob needs a second AuthStack user. Neither address is committed.

## 5. The services

One Node container serves all five parties and chooses by `Host`, as the `tickets` and `chain` services already do. Names:

`relay-planner`, `relay-research`, `relay-search`, `relay-compute`, `relay-clearinghouse` on `zkp.au` (flat, so the existing wildcard
certificate covers them, and `planner.zkp.au` and `search.zkp.au` keep serving the agent-chain-demo proof).

Each party has an Ed25519 key kept in a volume and publishes `/.well-known/aauth-agent.json` and `/jwks.json`; resources also publish
`/.well-known/aauth-resource.json` with `scope_descriptions` and a `revocation_endpoint`. Each operator issues itself an agent token with
its own `ps` to act as an intermediary. The handler logic (`Resource.gate`, `Operator.handle` and `work`, the clearinghouse's
`reserve`/`settle`/`release`, the provider assertion and receipt JWTs) is ported from `lib/relay.js` with the virtual network and the
`Demo` object removed. It is copied and adapted, not refactored out of `relay.js`, so `pnpm check` keeps meaning what it means today.
`tests/conformance.test.mjs` is copied against the services.

Outside this repo: person server settings (`allowedResources` = the five hosts, `trustedAgentProviders` = the four operators), and
cloudflare-ssl records plus a path-limited tunnel rule per host listing every path a service serves, including `/revoke` (that gap
has bitten twice).

## 6. The runner and the trace

The Assistant runs in agent-chain-demo, which already has the blueprint, the GitHub workflow identity, `proposeMission` and the chain
step: a new `relay` step proposes one mission, Alice approves it in the browser, then it runs the scenarios in order. The services keep
the per-operation decisions the simulator shows (the red and green rows) and expose them to the runner at a lab-only endpoint guarded
by a secret, so the runner can write the same JSON the web UI already reads. Hops between services are seen only by the services that
made them; the runner stitches the log together by operation id.

Cost of approvals: one mission per runner session, not per scenario, and the runner resets the clearinghouse balance between
scenarios through the guarded lab endpoint. Declined consent and Bob are separate sessions.

## 7. Decisions (made in review)

1. Budget is the clearinghouse's own balance for the payer account, until conformance testing needs the mission to carry it.
2. Host names are `relay-*` on `zkp.au`. The cost is five reserved-host entries and one path-limited ingress rule each in cloudflare-ssl, plus the AuthStack lists; `planner.zkp.au` and `search.zkp.au` stay with the chain proof.
3. The runner lives in agent-chain-demo.
4. One mission per session, with balance resets between scenarios.
5. The handlers are copied and adapted, not refactored out of `relay.js`.

## 8. Order of building, if agreed

1. Clearinghouse and one operator pair (research and search) running locally against a test person server; conformance tests.
2. All five parties in the container, the cloudflare-ssl rules and the AuthStack settings; happy path proved live.
3. The runner step and the remaining scenarios, one at a time.
4. Replay of the live JSON in the web UI.

Not claimed until seen live: concurrency of the balance check, ML-DSA, four-party.

## 9. Proved live (2026-12-12)

The five services run at `relay-*.zkp.au` with AuthStack's person server. One mission, approved once by a person on the person server's
page, covered seven scenarios run from agent-chain-demo (`node aauth/run.js relay`): happy, payer_swap, forbidden, untrusted, overspend,
retry and failure, each starting from a reset ledger. All seven behaved as expected. Not run live: ML-DSA, four-party, a requester other
than the one who signs in (Bob), and the conformance suite (not available yet; where it disagrees with this, it wins).

What the live run found, each fixed:

- **AuthStack: chains of more than one hop** (pingone-authstack #315). A token issued to an intermediary was judged taken back, because
  the intermediary has no binding. Tokens issued down a chain now record the agent the chain began with.
- **The people file** held the example addresses, so the planner refused the real person: the `email` claim worked, the accepted-requester
  list did not match. It is a local file, not committed.
- **Settlement** failed after a successful reservation: each billing step asked the person server for the same person token twice in a
  row. The client now asks once per resource and upstream; AuthStack's `error_description` is read as the reason.
- **A 502 from a service never reached the caller**: Cloudflare replaces an origin 502 or 504 with its own page, so a failed operation is
  now reported with a 500.

- **Ending the mission did not reach the planner's last token** (pingone-authstack #316). The person server told resources about only the
  first 100 tokens a mission had issued, and seven scenarios issue about 150. It tells up to 1000 now. After the fix, one run
  (`person`, `relay`, `withdraw`) passed all seven scenarios, and after the mission was ended on the person server's page the planner
  refused the last auth token with `revoked_jwt`.

Where it differs from the simulator, as designed: the budget is the clearinghouse's balance for the payer, and the mission carries the
payer as its `account` and the scopes as its ceiling; the person server enforces those, nothing else.

### Demo users and a refused requester (2026-12-12)

The run is no longer made by one administrator account. agent-chain-demo's Terraform creates two users with an agent each: `alice.relay`
(`alice-assistant`), the only person in `services/people.json`, which Terraform also writes, and `bob.relay` (`bob-assistant`), whom the
planner does not accept. An agent acts for one person at a time, so sharing one agent made the second person's approval fail with
"This agent already acts for someone else". Run live with the workflow input `requester` = bob: Bob approved the mission, the planner
refused with 403 `denied` before delegating anything, and no credits moved. Alice, on her own agent, then ran all seven scenarios from one mission and every one behaved as expected.

## 10. Four-party: the clearinghouse behind its own access server

The clearinghouse can have its own policy server (an access server, an AuthStack issuer on `relay-access.zkp.au`). With `ACCESS_SERVER`
set, `POST /account` (a person's own agent asking about their payer account) is four-party: the resource token's `aud` is the access
server, the person server (not the agent) asks it for the auth token, and only an auth token whose `iss` is that access server is taken
there. `/reserve`, `/settle` and `/release`, which the operators call under a chain, stay three-party: the person server does not yet
pass a chained call through an access server, and they take its tokens only. Revocations are accepted from the access server too.

A person is known to a four-party resource by `(ps, sub)`, not `(iss, sub)`: `iss` is the access server. `/account` returns both so the
difference is visible. Tests (`tests/services.test.mjs`) use a stand-in access server that signs what AuthStack's would, since the
simulator's person server does not speak four-party; the real flow is proved live by the runner's `four_party` scenario.

### Billing through the access server too (ACCESS_SERVER_FOR_BILLING)

With `ACCESS_SERVER` and `ACCESS_SERVER_FOR_BILLING=true`, `/reserve`, `/settle` and `/release` are four-party as well: each operator calls the
clearinghouse as an agent with an upstream token, the person server forwards it to the access server, and the clearinghouse takes only the
access server's auth tokens there. Each reserved operation records the `issuer` of the token it was reserved under (in `/lab/state`), so a run
can show which party issued it. The operator's identity at the clearinghouse still comes from its own signed billing assertion, not from the
auth token's `iss`. The simulator's person server does not speak four-party, so the tests only show that the switch takes effect; the
live proof is the runner's `four_party_chain` scenario. Off by default so the three-party scenarios do not change.

## 11. An agent whose key is ML-DSA-65 (2026-12-21)

The services take an agent whose key is ML-DSA-65 only with **Node 24.7 or later** (the signature is checked through WebCrypto) and **`@hellocoop/httpsig` 2.8 or later**. With
2.6.0, which the services ran before, a request signed with ML-DSA-65 is answered `unsupported_algorithm` (checked), so the planner would have refused the agent at the first hop.
The services' image is now `node:24-alpine`, the libraries are `@hellocoop/httpsig` 2.8.0 and `@aauth/resource` 3.2.0 (the versions agent-chain-demo runs), and
`tests/ml-dsa.test.mjs` guards it. The operators still sign with Ed25519; only the agent at the head of the chain changes. The lab's in-process simulator (`lib/relay.js`)
still assumes Ed25519 keys (`cnf.jwk.x`) and is not changed: the ML-DSA run is against the real services and AuthStack's person server only.

Run it with `make relay-ml-dsa` in agent-chain-demo after rebuilding the services. **Not claimed until seen live.**

