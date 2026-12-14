# Security Policy

## Supported versions

The latest tagged release is supported. Security fixes are developed against the latest version on the default branch.

## Reporting a vulnerability

Please do not open a public issue for an undisclosed security vulnerability. Contact the maintainers through the private vulnerability reporting feature on [GitHub](https://github.com/MarcoDaa/GotRooted-CLI/security/advisories/new). Include a concise description, impact, affected version, and reproducible steps where safe.

Please do not include live target credentials, private keys, tokens, or personal data in a report. We will acknowledge reports as soon as practical and coordinate disclosure with the reporter.

## Client safety notes

- GotRooted CLI sends read-only GET requests to the documented GotRooted API.
- It does not download or execute exploit code.
- `ip lookup` sends the explicitly supplied IP address to the IPWHOIS service over HTTPS.
- API output contains third-party data; validate it before making security decisions.
