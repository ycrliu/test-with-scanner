Threat model: infrastructure (infra/terraform)
- The files bucket holds users' encrypted uploads. It must never be publicly readable or listable. Its public access block is a required control, not a default.
- Bucket versioning is the recovery path for accidental or malicious deletion (ransomware). It stays enabled on every bucket that holds user data.
- Databases and caches are reachable only from the service subnets. Nothing data-bearing accepts traffic from 0.0.0.0/0.
- IAM roles are per service. A role that can read one service's bucket must not be assumable by another service or by any external principal.
- Public assets are served through the CDN with origin access control. A bucket is never made public to serve them.
