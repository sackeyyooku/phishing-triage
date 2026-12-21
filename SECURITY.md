# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub: **Security tab, then "Report a vulnerability"**.
Do not open a public issue for a security problem.

Please include what you did, what you expected and what happened. I aim to reply within a week. This is a personal portfolio project
without a bounty programme.

## Scope

In scope: the code in this repository, for example a way to make the tool execute or fetch something from an email, leak an API key,
inject live markup into a report, or send personal data to a third party. The [threat model](docs/threat-model.md) lists what is already
known, including the open items.

Out of scope: weaknesses in the third-party services it queries, and attacks that need a compromised analyst machine.

## Handling real phishing

Treat every email as hostile. Open `.eml` files only in a text editor, never in a mail client. Reported emails contain personal data and
live malicious content, which is why `inbox/` and `cases/` are git-ignored: never commit them, and never commit `.env`.

## Supported versions

Only the latest commit on `main`.
