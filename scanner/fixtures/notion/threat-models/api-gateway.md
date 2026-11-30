Threat model: API gateway (packages/api-gateway)
- The only internet-facing service. Authenticates the session, then forwards a cross-service token downstream. It caches that token per user, so stale cache entries are stale permissions.
- Must not forward client-supplied identity headers.
