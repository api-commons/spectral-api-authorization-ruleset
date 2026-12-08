# Changelog

## 0.2.0 — 2026-12-07

### Added
- **Selectable tiers.** Each target now has `-normal` and `-high` entry rulesets. `-normal` is RFC 9700 / OAuth 2.1 only; `-high` `extends` `-normal` and adds the FAPI 2.0 rules, so every rule is defined once. A correct normal-tier API no longer fails high-tier rules such as `authz-meta-par-required` (PAR-1).
- **Protected Resource Metadata target (RS-META-1, RFC 9728).** `api-authorization-resource-metadata{,-normal,-high}.yaml`: `authz-prm-resource-https`, `authz-prm-authorization-servers`, `authz-prm-bearer-methods` (normal) and `authz-prm-sender-constrained-required` (high).
- `authz-meta-pkce-supported` (PKCE-1, normal, warn) and `authz-meta-sender-constraining-supported` (SC-2, normal, warn). Switched off in `-high`, where the existing MUST rules `authz-meta-pkce-s256` and `authz-meta-sender-constraining` replace them.
- `authz-meta-no-polymorphic-eddsa` (ALG-3, normal, warn): RFC 9864 deprecates the polymorphic `EdDSA` identifier; advertise `Ed25519`.
- Tier fixtures copied from `api-authorization/examples`, and package `exports` for every entry (`./oauth-metadata/normal`, `./resource-metadata/high`, …).
- Test harness asserts the exact rule set per fixture × ruleset, including that a normal-tier document fails `-high` only on high-tier rules.

### Changed
- The un-suffixed default files (`api-authorization-openapi.yaml`, `api-authorization-oauth-metadata.yaml`) now just extend the `-high` files. They keep the 0.1.0 high-tier behaviour; the only new findings on them are the `EdDSA` deprecation warning and the new target.
- ALG-2 message names `Ed25519` (RFC 9864) as an accepted asymmetric algorithm alongside PS256/ES256.

## 0.1.0 — 2026-07-15

- Initial release: OpenAPI (8 rules) and OAuth AS metadata (13 rules) targets.
