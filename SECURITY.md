# Security policy

## Reporting a vulnerability

Report a vulnerability privately, never in a public issue, pull request or
discussion:

- through GitHub private vulnerability reporting: **Report a
  vulnerability** on the repository's
  [Security tab](https://github.com/SignalGate/signalgate/security/advisories/new).
  It opens an advisory that only you and the maintainers can read;
- or by e-mail to **vasiliy.dronov@signalgate.ai**.

Report a way past detection the same way: traffic that evades the mined
rules or the envelope checks by a means this page does not already
describe as a known property. Please include the version
(`signalgate version`), the component (the server, the worker, the CLI,
the browser collector or a client), the steps that reproduce it and the
impact you see. A fix for a reported issue is developed in the advisory's
private fork, not in a public pull request.

## What happens next

1. **Triage within 72 hours.** We confirm that we received the report and
   tell you whether we accept it as a vulnerability, need more from you, or
   do not consider it one, and why.
2. **A fix within 7 days of triage for a critical issue, and within 14
   days for any other.** The fix is developed in the private fork of the
   GitHub Security Advisory, released as a patch, and then the advisory is
   published (with a CVE where one applies), crediting you unless you ask us
   not to.
3. **An issue that is already public** (in a public issue, pull request or
   commit) is treated as disclosed: we fix it and release as fast as we
   can, without waiting for the window above. We never ask the author to
   delete it.

The versions that receive security fixes are listed in
[docs/support.md](docs/support.md).

## The open collector is a known property

The browser collector's code is open, its config (`sgc1_...`) is public by
design, and `signalgate seal` makes a valid envelope from any public
config. So anyone can produce a well-formed envelope with values of their
choice: the envelope is friction, not proof that a real browser made it.
Detection comes from the rules mined from your own traffic. A report that
the collector or the envelope can be spoofed in this way describes this
documented property, and we close it with a link to the
[threat model](docs/threat-model.md).

## Our commitments

These hold for every release of SignalGate Open Source:

1. Security fixes are never held back: a fix ships within 7 days (critical)
   or 14 days (other) of triage.
2. No feature is removed from SignalGate Open Source to upsell anything.
3. Released versions stay under the Apache License 2.0.
4. Scope changes are announced in this repository before they ship.
