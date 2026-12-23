/** Outbound-only agent. Configure handlers locally; jobs never supply commands or destinations. */
export interface OppJob { id: string; action: string; targetExternalId: string | null; payload: Record<string, unknown>; leaseId: string }
export type OppHandler = (job: OppJob) => Promise<{ externalId?: string } | void>;
export async function processOppBatch(baseUrl: string, token: string, handlers: Record<string, OppHandler>, request: typeof fetch = fetch): Promise<number> {
  const base = new URL(baseUrl); if (base.protocol !== 'https:' && !(base.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(base.hostname))) throw new Error('Agent server must use HTTPS');
  const call = async (path: string, body: unknown) => { const url = new URL(path, base); const response = await request(url, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(15000), headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); if (!response.ok) throw new Error(`Agent API returned ${response.status}`); return response; };
  const data = await (await call('/api/opp/poll', {})).json() as { jobs: OppJob[] };
  for (const job of data.jobs) {
    let acknowledgement: { leaseId: string; success: boolean; externalId?: string; error?: string };
    try { const handler = handlers[job.action]; if (!handler) throw new Error('Unsupported action'); const result = await handler(job); acknowledgement = { leaseId: job.leaseId, success: true, ...(result?.externalId ? { externalId: result.externalId } : {}) }; }
    catch { acknowledgement = { leaseId: job.leaseId, success: false, error: 'Handler failed' }; }
    await call(`/api/opp/jobs/${encodeURIComponent(job.id)}/ack`, acknowledgement);
  }
  return data.jobs.length;
}

if (import.meta.main) {
  const { OPP_SERVER_URL: server, OPP_AGENT_TOKEN: token, OPP_HANDLER_URL: endpoint, OPP_HANDLER_COMMAND: command, OPP_SCIM_URL: scimUrl, OPP_SCIM_TOKEN: scimToken } = process.env;
  if (!server || !token || (!endpoint && !command && !(scimUrl && scimToken))) throw new Error('Set OPP_SERVER_URL, OPP_AGENT_TOKEN and OPP_HANDLER_URL, OPP_HANDLER_COMMAND or OPP_SCIM_URL and OPP_SCIM_TOKEN');
  const handler: OppHandler = async (job) => {
    if (scimUrl && scimToken) {
      const base = new URL(scimUrl); if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash) throw new Error('Invalid SCIM URL');
      const group = job.action === 'sync_group'; const create = job.action === 'create_user' || (group && !job.targetExternalId);
      if (!create && (!job.targetExternalId || job.targetExternalId === '.' || job.targetExternalId === '..' || /[\/\\%\u0000-\u001f\u007f]/.test(job.targetExternalId))) throw new Error('Invalid target ID');
      base.pathname = `${base.pathname.replace(/\/+$/, '')}/${group ? 'Groups' : 'Users'}${create ? '' : `/${encodeURIComponent(job.targetExternalId!)}`}`;
      const body = job.action === 'deactivate_user' ? { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations: [{ op: 'replace', value: { active: false } }] } : job.payload;
      const response = await fetch(base, { method: create ? 'POST' : group ? 'PUT' : 'PATCH', redirect: 'manual', signal: AbortSignal.timeout(30000), headers: { Authorization: `Bearer ${scimToken}`, 'Content-Type': 'application/scim+json', Accept: 'application/scim+json' }, body: JSON.stringify(body) });
      if (!response.ok) throw new Error('SCIM handler failed');
      if (!create) return { externalId: job.targetExternalId! };
      const result = await response.json() as { id?: unknown }; if (typeof result.id !== 'string' || !result.id) throw new Error('Invalid SCIM response'); return { externalId: result.id };
    }
    if (command) {
      const proc = Bun.spawn([command], { stdin: 'pipe', stdout: 'pipe', stderr: 'ignore' }); proc.stdin.write(JSON.stringify(job)); proc.stdin.end();
      const output = await new Response(proc.stdout).text(); if (await proc.exited !== 0) throw new Error('Command failed'); return output.trim() ? JSON.parse(output) : {};
    }
    const response = await fetch(endpoint!, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(30000), headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(job) });
    if (!response.ok) throw new Error('Handler failed'); return response.status === 204 ? {} : await response.json() as { externalId?: string };
  };
  const handlers = Object.fromEntries(['create_user', 'update_user', 'deactivate_user', 'sync_group'].map((action) => [action, handler]));
  for (;;) { try { await processOppBatch(server, token, handlers); } catch (error) { console.error('Agent poll failed', error instanceof Error ? error.message : 'unknown error'); } await new Promise((resolve) => setTimeout(resolve, 10000)); }
}
