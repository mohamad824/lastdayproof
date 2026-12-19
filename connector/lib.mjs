// Pure mapping helpers for the reference connectors (unit-tested).
// Atlassian Admin API Access shape (developer.atlassian.com, checked
// 19 Dec 2026): GET /admin/api-access/v1/orgs/{orgId}/api-tokens returns
// { data: [{ id, label, status: "ALLOWED", createdAt, expiresAt,
//   lastActiveAt, user: { id, orgId, name, email }, scopes: [...] }],
//   links: { self, next, prev } }
// Forge and OAuth2 apps cannot access that resource (Atlassian's words);
// it needs an organization API key with read:tokens:admin, run outside Forge.
export function mapAtlassianApiTokens(tokens, subject, now = new Date()) {
  const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);
  return (tokens || [])
    .filter(t => {
      if (!subject) return true;
      const ownerId = t.user?.id || t.accountId || null;
      const ownerEmail = t.user?.email || t.email || t.userEmail || null;
      return ownerId === subject.accountId ||
        (!!subject.email && ownerEmail === subject.email);
    })
    .map(t => {
      const raw = String(t.status || '').toUpperCase();
      const expired = t.expiresAt && Date.parse(t.expiresAt) <= nowMs;
      // ALLOWED is Atlassian's live status. Unknown statuses stay live
      // (lowercased) so detectors fail OPEN, never silently verified.
      let status = raw === 'ALLOWED' ? 'active' : raw.toLowerCase() || 'active';
      if (expired && status === 'active') status = 'expired';
      if (raw === 'BLOCKED') status = 'disabled';
      const revocationProof = t.revokedAt ? `revokedAt=${t.revokedAt}`
        : raw === 'REVOKED' ? 'status=REVOKED in Atlassian Admin API Access list'
        : raw === 'BLOCKED' ? 'status=BLOCKED in Atlassian Admin API Access list'
        : status === 'expired' ? `expiresAt=${t.expiresAt}` : null;
      return { id: t.id || t.tokenId || null,
        name: t.label || t.name || 'api-token',
        type: 'atlassian_api_token',
        owner: t.user?.id || t.accountId || subject?.accountId || null,
        status, scopes: Array.isArray(t.scopes) ? t.scopes.slice(0, 20) : [],
        createdAt: t.createdAt || null, expiresAt: t.expiresAt || null,
        lastUsedAt: t.lastActiveAt || t.lastUsedAt || null, revocationProof };
    });
}
// Follow a paged Admin API list to exhaustion. A page whose shape carries
// no item array is malformed: throw, so the connector refuses to sign a
// completeness attestation over what might be a truncated/empty misread.
// `next` may be an absolute links.next URL (Admin API) or a cursor token.
export async function paginateCursor(fetchPage, maxPages = 50) {
  const out = []; let next = null; const seen = new Set();
  for (let p = 0; p < maxPages; p++) {
    const page = await fetchPage(next);
    const items = page?.data || page?.items || page?.values || page?.results;
    if (!Array.isArray(items))
      throw new Error('malformed Admin API page: no data/items array; refusing to attest completeness');
    out.push(...items);
    next = page.links?.next || page.nextCursor || page.cursor || null;
    if (!next) return { items: out, complete: true, pages: p + 1 };
    if (seen.has(next))
      throw new Error('Admin API pagination repeats a next link; inventory not exhaustive');
    seen.add(next);
  }
  return { items: out, complete: false, pages: maxPages };
}
