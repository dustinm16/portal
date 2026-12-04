# Security policy

Open Relay Portal is run by its operators on their own machines. This page says which releases get security fixes,
how to report a problem privately, and what to expect afterwards.

## Supported versions

Only the newest release gets security fixes. There are no long-term support branches: a fix ships as a new release,
and the way to receive it is to update.

| Version | Security fixes |
|---|---|
| Newest release ([releases page](https://github.com/dustinm16/portal/releases/latest)) | Yes |
| Anything older | No: update first |

Every release has upgrade notes (from 1.14.0 on with a "how to go back" part), see
[docs/upgrade-notes](docs/upgrade-notes/README.md). A release that fixes a security problem has a `## Security` heading
in its release notes on GitHub. A portal that is on 1.27.0 or later reads that heading: its update notice for
administrators says "includes security fixes", and Admin > Updates marks the release. This works only when the
release text has the heading, when the release list could be loaded and when the heading is within the first 64 KB;
a portal on an older release has no such notice, so read the releases page or watch the repository.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private reporting: **[Report a vulnerability](https://github.com/dustinm16/portal/security/advisories/new)**
(Security tab > Advisories > Report a vulnerability). The report is visible only to you and the maintainer.

Helpful in a report:

- the release or commit you tested (Admin > Updates shows it, or `git describe --tags`);
- what an attacker needs to start with (no account, a member account, a moderator, a stream key, a connection grant);
- the steps, and what you saw;
- anything about your setup that matters (reverse proxy, Cloudflare, which optional features are on).

Please test only against an installation you run yourself. Do not test against other people's portals, and do not
include other people's data in a report.

## What to expect

This is a small project with one maintainer, so these are intentions, not a service level:

- an answer within about a week;
- a fix in a new release, with the problem described in its notes once the release is out;
- credit in the release notes if you want it.

## What counts

The security model is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and in the Security section of the
[README](README.md#security). Two points decide most reports:

- **A portal administrator is equal to root on the host, by design.** The web terminal, the file manager, managed
  services and updates all run with the portal's privileges. "An administrator can run commands" is not a
  vulnerability. A member, a moderator, a stream key holder or someone with no account doing so is.
- **Chat is encrypted at rest on the server, not end to end.** The server can read messages; that is how search,
  moderation and webhooks work. A report that the server (or its administrator) can read chat describes the design.

In scope, for example: getting past sign-in or two-factor checks, reading or changing another member's data,
reaching a private channel, stream or connection without a grant, a member or moderator gaining administrator
rights, making the server contact internal addresses it should refuse, script injection in any page, and anything
that leaks stored secrets (stream keys, connection passwords, tokens).

Out of scope: the behaviour of software the portal proxies to or starts (report those upstream), problems that need
an already compromised host or administrator account, and missing hardening with no practical attack.
