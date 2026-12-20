# Security Policy

## Supported versions

Only the latest commit on `main` is supported. Security fixes are not backported.

## Reporting a vulnerability

Do not open a public issue or pull request for a security problem.

Report it privately with GitHub's **Security → Report a vulnerability** form on this repository (private vulnerability reporting). Include:

- the affected component and version or commit,
- steps to reproduce or a proof of concept,
- the impact you expect.

You should receive an acknowledgement within 3 business days. Fixes are developed in a private advisory and disclosed together with a release once a patch is available.

## Scope notes

- Secrets (`MASTER_KEY`, signing keys, `sk_` keys, SMTP and Twilio credentials) must never be committed. Report accidental exposure immediately.
- Dependency advisories are tracked through Dependabot alerts and `npm audit` in CI.
