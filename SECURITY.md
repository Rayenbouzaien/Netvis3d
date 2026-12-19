# Security Policy

## Supported versions

Security fixes are developed against the latest code on the `main` branch. Older commits and unmaintained forks are not guaranteed to receive security fixes.

## Reporting a vulnerability

Do not report exploitable vulnerabilities, credentials, packet captures, or other sensitive evidence in a public GitHub issue or pull request.

1. Open the repository's **Security** tab and use **Report a vulnerability** if GitHub private vulnerability reporting is available.
2. If that option is unavailable, contact the repository owner through their GitHub profile and request a private reporting channel. Do not publish technical details until a private channel has been established.
3. Include the affected commit or version, component, impact, prerequisites, and concise reproduction steps. Redact tokens, addresses, payloads, personal data, and third-party information.

Please allow maintainers reasonable time to investigate and coordinate a fix before public disclosure. No fixed response or remediation SLA is currently promised.

## Scope and safe testing

NetVis3D inspects network traffic and can capture packet payloads. Test only against systems and traffic you own or are explicitly authorized to inspect. Do not submit real packet captures unless they have been reviewed and sanitized; packet data may contain credentials, session tokens, personal information, and confidential application content.

The following are useful report categories:

- Authentication or browser-session bypass
- Unauthorized API or WebSocket access
- Unsafe packet parsing, injection, or resource exhaustion
- Cross-site scripting or other dashboard vulnerabilities
- Sensitive-data exposure or unsafe handling of captured traffic
- Dependency or CI workflow vulnerabilities with a demonstrated impact on this repository

Automated scanner output without a demonstrated, repository-relevant impact may be closed as informational.
