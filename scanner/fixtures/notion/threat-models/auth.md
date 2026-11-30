Threat model: auth service (packages/auth)
- Issues session tokens and the cross-service token that other services trust without re-checking. Any claim added to that token is an authorization decision for every downstream service.
- Account takeover paths: sign-in, recovery codes, MFA, WebAuthn, session refresh. Rate limiting and lockout must not be weakened.
- Never log passwords, tokens, recovery codes or key params.
