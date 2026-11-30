Threat model: syncing server (packages/syncing-server)
- Stores every user's encrypted items and wrapped item keys. The main risk is one user reading or overwriting another user's items (IDOR), including through shared vaults.
- Every route is behind the auth middleware; the user identity comes from the verified token (response.locals), never from the request body, path or query.
- Raw SQL is not used on request paths; queries go through the repository layer with bound parameters.
