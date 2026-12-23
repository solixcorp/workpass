/** Parse LDIF data, including folded lines and base64-encoded UTF-8 values. */
export function parseLdifEntries(ldifText: string): { users: Array<{ externalId: string; email: string; name: string; active: boolean }>; groups: Array<{ name: string; memberExternalIds: string[] }> } {
  const lines = ldifText.replace(/\r\n/g, '\n').split('\n');
  const unfolded: string[] = [];
  for (const line of lines) {
    if (line.startsWith(' ') && unfolded.length) unfolded[unfolded.length - 1] += line.slice(1);
    else unfolded.push(line);
  }
  const entries: Array<Record<string, string[]>> = [];
  let entry: Record<string, string[]> = {};
  for (const line of [...unfolded, '']) {
    if (!line) { if (Object.keys(entry).length) entries.push(entry); entry = {}; continue; }
    if (line.startsWith('#')) continue;
    const match = /^([^:]+)(::?|:<) ?(.*)$/.exec(line);
    if (!match || match[2] === ':<') throw new Error('Invalid or unsupported LDIF value');
    const key = match[1]!.toLowerCase();
    let value = match[3]!;
    if (match[2] === '::') {
      const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
      if (key === 'objectguid' && bytes.length === 16) {
        const hex = [...bytes].map(byte => byte.toString(16).padStart(2, '0'));
        value = [hex.slice(0, 4).reverse().join(''), hex.slice(4, 6).reverse().join(''), hex.slice(6, 8).reverse().join(''), hex.slice(8, 10).join(''), hex.slice(10).join('')].join('-');
      } else value = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    }
    (entry[key] ??= []).push(value);
  }
  const users: Array<{ externalId: string; email: string; name: string; active: boolean }> = [];
  const dns = new Map<string, string>();
  for (const e of entries) {
    const externalId = e.entryuuid?.[0] ?? e.objectguid?.[0];
    const email = e.mail?.[0]; const name = e.cn?.[0];
    if (!externalId || !email || !name) continue;
    users.push({ externalId, email, name, active: ((Number(e.useraccountcontrol?.[0] ?? 0) || 0) & 2) === 0 });
    if (e.dn?.[0]) dns.set(e.dn[0].toLowerCase(), externalId);
  }
  const groups = entries.filter(e => e.objectclass?.some(v => v.toLowerCase() === 'groupofnames') && e.cn?.[0]).map(e => ({
    name: e.cn![0]!, memberExternalIds: (e.member ?? []).map(dn => dns.get(dn.toLowerCase())).filter((id): id is string => !!id),
  }));
  return { users, groups };
}

if (import.meta.main) {
  const [file, endpoint] = process.argv.slice(2);
  const token = process.env.DIRECTORY_AGENT_TOKEN;
  if (!file || !endpoint || !token || new URL(endpoint).protocol !== 'https:') throw new Error('Usage: DIRECTORY_AGENT_TOKEN=… ldap-sync-agent <file.ldif> <https://server>');
  const data = parseLdifEntries(await Bun.file(file).text());
  // Groups follow users so all member links exist, even with multiple batches.
  for (let i = 0; i < data.users.length; i += 200) {
    const response = await fetch(new URL('/api/connectors/directory/sync', endpoint), { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify({ users: data.users.slice(i, i + 200) }) });
    if (!response.ok) throw new Error(`User sync failed: ${response.status}`);
  }
  for (let i = 0; i < data.groups.length; i += 50) {
    const response = await fetch(new URL('/api/connectors/directory/sync', endpoint), { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify({ users: [], groups: data.groups.slice(i, i + 50) }) });
    if (!response.ok) throw new Error(`Group sync failed: ${response.status}`);
  }
}
