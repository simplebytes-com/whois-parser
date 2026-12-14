# Changelog

## 1.3.0 — 2026-12-14

- Security: parsing now runs in linear time on hostile input. Long runs of spaces, dots or digits in a WHOIS reply made the line patterns backtrack quadratically, so a single 60 KB line could stall `parseWhoisData`, `isDomainAvailable` and `isRateLimited` for minutes. Line matching uses hand-written scanners, availability patterns no longer stack whitespace quantifiers, and date or registrar values longer than any real one skip the remaining patterns. Every case at the 1 MB response limit now finishes in under a second.
- The scanners return the same matches as the old patterns on all fixtures and 290,000 generated lines.
- JPRS contact parsing treats only whole-value placeholders as masked, so disclosed names and addresses such as "Privacy Services Inc." are kept.
- Add 22 regression checks for hostile input and line shapes (192 checks in total). Upgrade vitest to 5.x, which needs Node.js 22.12 or later to run the tests. The package still runs on Node.js 18. `npm audit` reports no known vulnerabilities.

- Stop wrapped JPRS addresses at Japanese and English masking markers, including indented GDPR labels.

- Parse JPRS public contact fields, wrapped addresses, organizational registrations and contact handles. Keep redacted fields and proxy addresses out of registrant identity.

## 1.2.1 — 2026-12-02
- Fix `fetch-iana-servers.js` for IANA's redesigned root-zone pages (the old `<b>WHOIS Server:</b>` pattern matched nothing; `-` now means IANA lists none).
- Retain known servers when IANA shows none (e.g. `.uk` still answers at `whois.nic.uk`); only TLDs removed from the root zone drop out.
- `whois_dict.json` refreshed: .jo and Bahrain's Arabic IDN added; .bh, .pr and two Chinese IDNs changed; retired .helsinki, .juniper and .xihuan removed.
