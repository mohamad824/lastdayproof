// Pure mapping helpers for the reference connectors (unit-tested).
export function mapAtlassianApiTokens(tokens, subject) {
  return (tokens || [])
    .filter(t => !subject || t.accountId === subject.accountId ||
      (subject.email && (t.email || t.userEmail) === subject.email))
    .map(t => ({ id: t.id || t.tokenId || null, name: t.name || t.label || 'api-token',
      type: 'atlassian_api_token', owner: t.accountId || subject?.accountId || null,
      status: t.status || (t.expiresAt && Date.parse(t.expiresAt) <= Date.now() ? 'expired' : 'active'),
      lastUsedAt: t.lastActiveAt || t.lastUsedAt || null,
      revocationProof: t.revokedAt ? `revokedAt=${t.revokedAt}` : null }));
}
export function paginateCursor(fetchPage, maxPages = 50) {
  return (async () => { const out = []; let cursor = null;
    for (let p = 0; p < maxPages; p++) { const page = await fetchPage(cursor);
      out.push(...(page.items || page.values || page.results || []));
      cursor = page.nextCursor || page.cursor || null; if (!cursor) return { items: out, complete: true }; }
    return { items: out, complete: false }; })();
}
