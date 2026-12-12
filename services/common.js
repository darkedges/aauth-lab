// Helpers shared by the real services. Ported from lib/relay.js, without the virtual network.
import { decodeJwt, decodeProtectedHeader, base64url } from 'jose';
import { parseRequirementHeader } from '@aauth/resource';

export const OPERATORS = { planner: 'PlannerCo', research: 'ResearchCo', search: 'SearchCo', compute: 'ComputeCo' };
export const PARTIES = { ...OPERATORS, assistant: 'Assistant', clearinghouse: 'Clearinghouse' };
// SearchCo really exposes delete. Only the person server's ceiling over the mission keeps an agent from using it.
export const OFFERS = { planner: ['plan'], research: ['research'], search: ['search', 'delete'], compute: ['compute'] };
export const DEFAULT_EDGES = [['planner', 'research'], ['research', 'search'], ['planner', 'compute']];
export const SCOPE_DESCRIPTIONS = {
  planner: { plan: 'Plan and delegate research work', email: 'Your email address' },
  research: { research: 'Research a topic', email: 'Your email address' },
  search: { search: 'Search sources', delete: 'Delete indexed sources', email: 'Your email address' },
  compute: { compute: 'Run a computation', email: 'Your email address' },
  clearinghouse: { billing: 'Reserve, settle and release credits' },
};

const encoder = new TextEncoder();
export function stable(value) {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
export async function digest(value) {
  const text = typeof value === 'string' ? value : stable(value);
  return base64url.encode(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text))));
}
export const id = prefix => `${prefix}-${crypto.randomUUID().replaceAll('-', '').slice(0, 8)}`;
export const now = () => Math.floor(Date.now() / 1000);
export function claims(jwt) { try { return { header: decodeProtectedHeader(jwt), payload: decodeJwt(jwt) }; } catch { return null; } }
export const json = (body, status = 200, headers = {}) => Response.json(body, { status, headers: { 'cache-control': 'no-store', ...headers } });
// RFC 9457 problem details with an AAuth `error` member.
export function problem(error, detail, status, headers = {}, extra = {}) {
  return new Response(JSON.stringify({ error, ...(detail ? { detail } : {}), ...extra }), { status,
    headers: { 'content-type': 'application/problem+json', 'cache-control': 'no-store', ...headers } });
}
export const row = (logic, present, source, available = []) => ({ logic, present, source, available });
export const requirementOf = header => (header ? parseRequirementHeader(header) : null);
