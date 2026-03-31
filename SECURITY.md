# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | ✅ Active  |
| 0.1.x   | ❌ EOL     |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

### Private Disclosure (Preferred)

1. Go to **Security → Advisories → Report a vulnerability** on the GitHub
   repository page (requires a GitHub account).
2. Alternatively, email **security@[your-domain]** with the subject line
   `[SECURITY] cyber-threat-detection — <brief description>`.

Include as much detail as possible:
- Affected version(s)
- Component / file path
- Steps to reproduce
- Potential impact
- Any suggested mitigations

### What to Expect

| Step | Timeline |
|------|----------|
| Acknowledgement | Within **48 hours** |
| Initial assessment | Within **5 business days** |
| Fix or mitigation | Within **30 days** for critical, **90 days** for others |
| Public disclosure | Coordinated with reporter after fix is released |

We follow [coordinated vulnerability disclosure](https://en.wikipedia.org/wiki/Coordinated_vulnerability_disclosure).
Reporters who follow this policy will be credited in the release notes unless
they prefer to remain anonymous.

## Security Design Notes

### Credentials & Secrets
- All secrets (API keys, passwords, tokens) are loaded **exclusively from
  environment variables**.  They must never be placed in `config.yaml` or
  committed to version control.
- API keys are stored as **salted SHA-256 hashes** only.  The raw key is
  displayed once at creation time and is not recoverable.
- The key store file (`auth/api_keys.json`) is written with mode `0o600`.

### Output Files
- All JSONL output files are written with mode `0o600` (owner read/write only).
- A SHA-256 integrity manifest is generated alongside each output file.
- Log rotation uses atomic rename to avoid partial-write corruption.

### API Server
- All endpoints except `/health` and `/metrics` require a valid Bearer token.
- Role-based access control: `read`, `write`, `admin`.
- Input validation is enforced by FastAPI/Pydantic on all request bodies.

### IOC Test Data
- The process collector includes synthetic Indicator-of-Compromise (IOC)
  samples for rule-engine testing.  These are clearly labeled with
  `is_ioc_sample: true` and `ioc_description`.  They **must not** be treated
  as real events in production metrics or alerts.

### Network
- The syslog forwarder supports both UDP and TCP; prefer TCP for reliability.
- Elasticsearch and webhook writers use HTTPS by default; CA certificate
  pinning is supported via `ELASTIC_CA_CERT`.

## Dependency Security

- Dependencies are pinned in `requirements.txt` and `pyproject.toml`.
- Dependabot is configured to open PRs for dependency updates weekly.
- `bandit` static analysis runs on every CI push.
- Container images are scanned with Trivy on every build.
- An SBOM (CycloneDX) is generated and attached to every release.

## Out of Scope

The following are **not** considered vulnerabilities for this project:

- Issues in dependencies that have no available fix.
- Theoretical attacks with no practical exploit path.
- Social engineering.
- Physical access to the host system.
