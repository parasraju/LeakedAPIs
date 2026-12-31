# Security and responsible disclosure

## Safe testing

Only use material you own or have explicit permission to assess. Keep test examples fictional and nonfunctional. Do not validate, use, collect, or distribute real third-party credentials.

## Report a vulnerability

If a report could reveal secrets or other private data, do not open a public issue or PR with that information. Use GitHub's private vulnerability reporting option **if it is available** under this repository's Security tab, or contact the repository owner through a verified private channel. Share only the minimum necessary, redacted information. Never attach actual credentials, logs, credential databases, or screenshots displaying sensitive values.

A safe example: "A synthetic placeholder `DEMO_ONLY_NOT_A_KEY` was visible in a test report where a redacted value was expected."

## If you accidentally expose a real credential

Stop testing. If you own the credential, revoke or rotate it with its issuer and review your own account logs. If it belongs to another person, notify the owner or issuer privately without attempting to use or test it. Removing a secret from a file or commit does not make the credential safe again.
