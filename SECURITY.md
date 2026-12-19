# [Security Policy]

## [Supported Versions]

| Version | Supported |
|---|---|
| 0.1.x (`develop`) | Yes |

## [Reporting a Vulnerability]

Please report security problems privately, through GitHub's **Report a vulnerability** button on this repository's **Security** tab. Do not open a public issue, and do not post credentials, private feeds or evidence files anywhere in the repository.

Include what you found, how to reproduce it, and which version or commit you tested. You will get an acknowledgment, and a fix or a written decision, through the same private advisory.

## [Known Limits by Design]

These are documented limits, not vulnerabilities:

- **No login.** The API trusts anyone who can reach it and takes the analyst's name on their word. `serve` binds to `127.0.0.1` by default. Don't expose it without something in front that authenticates.
- **The hash chain is not a signature.** `verify` detects edits, deletions and reordering inside the audit log, but someone who can rewrite the whole log can rewrite the chain. Keep a copy of the head hash (`threat-signal-console status`) somewhere else if that matters.
- **Feeds are untrusted input.** The STIX adapter is a structural reader, not a full validator. Ingest only feeds you have chosen and tiered.

## [What the Repository Checks]

- `pip-audit` on the pinned dependencies (`requirements*.lock`) on every push, every PR and weekly.
- `detect-secrets` on every tracked file against `.secrets.baseline`.
- CodeQL through GitHub's default setup, and GitHub secret scanning with push protection.
- Dependabot opens weekly version-update PRs into `develop`.
