# Changelog

## Unreleased — 2026-12-02
- Fix `fetch-iana-servers.js` for IANA's redesigned root-zone pages (the old `<b>WHOIS Server:</b>` pattern matched nothing; `-` now means IANA lists none).
- Retain known servers when IANA shows none (e.g. `.uk` still answers at `whois.nic.uk`); only TLDs removed from the root zone drop out.
- `whois_dict.json` refreshed: .jo and Bahrain's Arabic IDN added; .bh, .pr and two Chinese IDNs changed; retired .helsinki, .juniper and .xihuan removed. Not yet published to npm.
