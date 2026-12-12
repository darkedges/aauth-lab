// One process, five hosts: pick the party by the Host header, as the tickets and chain services do.
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { configFrom } from './config.js';
import { createParties } from './parties.js';

const MAX_BODY = 65_536;

export async function createRelayServer(config) {
  const parties = await createParties(config);
  const byHost = new Map(Object.values(parties).map(party => [party.host, party]));
  const handler = async request => {
    const party = byHost.get(new URL(request.url).host);
    if (!party) return Response.json({ error: 'not_found' }, { status: 404 });
    try { return await party.dispatch(request); }
    catch (error) { party.log('error', { detail: error.message }); return Response.json({ error: 'server_error' }, { status: 500 }); }
  };
  const server = createServer(async (req, res) => {
    const chunks = []; let size = 0;
    for await (const chunk of req) { size += chunk.length; if (size > MAX_BODY) { res.writeHead(413).end(); return; } chunks.push(chunk); }
    const host = String(req.headers.host ?? '').split(':')[0];
    const init = { method: req.method, headers: req.headers, ...(chunks.length && !['GET', 'HEAD'].includes(req.method) ? { body: Buffer.concat(chunks) } : {}) };
    const response = await handler(new Request(`https://${host}${req.url}`, init));
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  return { server, parties, handler };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const { server } = await createRelayServer(configFrom());
  const port = Number(process.env.PORT ?? 4170);
  server.listen(port, '0.0.0.0', () => console.log(`Relay services on ${port}`));
}
