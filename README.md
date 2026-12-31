# API Instructor (LeakedAPIs)

A Python command-line application with a Flask dashboard for investigating accidental credential exposure in environments you own or have explicit authorization to assess.

**Winter of Code Social (WOCS):** Our contribution scope is defensive: protect sensitive values in reports, prevent accidental exposure in development, improve documentation, and make testing safe and reproducible. The existing application includes network-capable features; contributors do not need real credentials or live network scans to work on WOCS issues.

The dashboard binds strictly to loopback addresses (`127.0.0.1`, `::1`, or `localhost`). Non-loopback/wildcard bindings and remote access are unsupported and rejected at startup.

## Getting started

- Python 3 and Git
- Dependencies listed in [requirements.txt](requirements.txt)
- A local virtual environment is recommended.

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, the issue and pull request workflow, and the AI assistance policy. Use fictional test data and offline tests; never provide actual credentials to the application or a test merely to verify a contribution.

## Contribute through WOCS

1. Browse [open issues](https://github.com/parasraju/LeakedAPIs/issues?q=is%3Aissue%20is%3Aopen).
2. Read the acceptance criteria, explain your proposed approach in your own words, and wait for a maintainer to assign you.
3. Make a focused change in your fork, test it with synthetic data, and open a pull request.
4. A human maintainer reviews your work and applies the appropriate WOCS labels before merging.

| Difficulty | WOCS points for eligible merged PRs |
| --- | ---: |
| Level 1 | 2 |
| Level 2 | 5 |
| Level 3 | 11 |

Points are subject to program rules.

Following the defensive improvements? You can optionally star the repository. Starring is never required for issue assignment, contribution credit, or participation.

## Security and responsible use

Do not search for, validate, collect, use, or share someone else's credentials. Work with owned or explicitly authorized material and clearly fake test fixtures. If you discover an actual secret, stop and notify its owner privately so they can revoke or rotate it. See the [security reporting policy](SECURITY.md), including details on the minimized local record format and manual cleanup for legacy local data.

## License

[MIT](LICENSE).
