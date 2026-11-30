Threat model: revisions service (packages/revisions)
- Holds historical versions of users' encrypted items. A user may read revisions only for items they own or for shared vaults they currently belong to.
- Trusts the cross-service token from auth for identity and vault membership.
