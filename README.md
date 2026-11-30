# mock-aws-state

Persisted state of the mocked AWS resources used by the PR security scanner demo.

- `s3/secscan-threat-intel/` : the threat-intelligence bucket (dependency advisories, base-image catalogue)
- `dynamodb/secscan-pr-scans/` : the per-PR scan table, one file per item (append-only, hash-chained)

Written by the `security-scan` and `intel-refresh` workflows. Do not edit by hand.
