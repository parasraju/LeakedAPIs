# Contributing to API Instructor

Welcome, WOCS contributors!

## Choose an issue

Check [open WOCS issues](https://github.com/parasraju/LeakedAPIs/issues?q=is%3Aissue%20is%3Aopen%20label%3Awocs). Read its description and existing comments. On an unassigned issue, explain your approach and proposed verification in your own words, then ask to be assigned. Wait for assignment before starting. For a new bug, search existing issues and describe it using fictional data. Do not post real credentials or private data.

For public bug reports, use the [bug report form](https://github.com/parasraju/LeakedAPIs/issues/new?template=bug_report.yml) and provide only fictional, nonfunctional data. If a report involves real credentials or private information, do not submit it publicly; follow the guidance in [SECURITY.md](SECURITY.md) instead.

## Local setup

Fork the repository, clone your fork, and create a branch from `main`. From the project root:

```sh
python -m venv .venv
```

Activate the environment with `source .venv/bin/activate` on macOS/Linux or `.\.venv\Scripts\Activate.ps1` in Windows PowerShell. Install the declared runtime and development dependencies:

```sh
python -m pip install -r requirements.txt -r requirements-dev.txt
```

`requirements.txt` holds runtime dependencies only; `requirements-dev.txt` adds `pytest` for the test suite.

Follow the formatting of adjacent Python files. Avoid unnecessary new dependencies. Use the existing test suite for your change, without real credentials or network access; if a test needs a response, mock it locally. For documentation, preview Markdown and verify links.

Run the full offline test suite from the project root with:

```sh
python -m pytest
```

Outbound socket connections and external DNS lookups are denied by default via `tests/conftest.py`, while mocked responses and the in-process Flask test client remain usable.

## Safe contribution scope

Work only on authorized defensive improvements such as secret-safe reporting, local test containment, remediation documentation, or packaging hygiene. Use unambiguously fake, nonfunctional values such as `DEMO_ONLY_NOT_A_KEY`. Do not search third-party repositories for credentials, test real keys, contact real providers during tests, or read a developer's credentials. Never commit actual secrets, logs, screenshots, credential databases, or private paths. Follow [SECURITY.md](SECURITY.md) if you encounter a real exposure.

## AI assistance

AI assistance is allowed for this project within the scope above. Write issue claims yourself; personally understand, review, and test generated changes. Disclose what AI helped with and what you verified in your PR. Never share private data, code, or credentials with an AI service without permission. Human maintainer review is required.

## Pull requests

- Keep one PR focused on one assigned issue.
- Link the assignment with `Closes #<number>`.
- Describe the change, acceptance criteria, test command and results, and any limitations.
- Use synthetic examples only, and independently review generated code.
- Maintainers apply `wocs` plus exactly one of `level 1`, `level 2`, or `level 3` to eligible PRs before merging. Issue labels alone do not award points.
- No self-project points, duplicate filler PRs, or artificial score inflation.
