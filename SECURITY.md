# Security

Use the loopback listener for local deployments. Put a trusted TLS reverse proxy in front of SentinelGuard only when remote access is required. Use strong random credentials and restrict instance, backup and secret files with OS permissions.

Report vulnerabilities privately to the repository maintainer using the hosting platform's private vulnerability reporting feature when available. Include a summary, version and impact with synthetic evidence. Avoid sharing credentials or live log excerpts.

See the [threat model](docs/THREAT_MODEL.md) and [security assessment](docs/SECURITY_ASSESSMENT.md).
