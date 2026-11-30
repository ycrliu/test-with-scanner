Threat model: files service (packages/files)
- Access to a file is granted only by a valet token scoped to one user, one operation and specific resources. Endpoints must check the permitted operation and resource on every call.
- Path traversal and cross-user reads through crafted remote identifiers are the main risks.
