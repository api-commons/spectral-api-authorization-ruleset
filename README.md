# Spectral API Authorization Ruleset

**A curated, owned, grounded [OpenLint](https://openlint.org) ruleset (also runs in [Spectral](https://github.com/stoplightio/spectral)) for the [API Authorization Profile](https://apicommons.org/api-authorization) — lint your API's authorization posture against OAuth 2.1 and FAPI 2.0 at the tier you choose, in one line.**

`@api-common/spectral-api-authorization-ruleset` turns "we use OAuth" into something you can **check on every commit**. It encodes a two-tier authorization profile — **`normal`** (grounded in [RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700) / OAuth 2.1) and **`high`** ([FAPI 2.0](https://openid.net/specs/fapi-2_0-security-profile.html)) — as Spectral rules that use **built-in functions only** (no custom JavaScript), so it runs anywhere Spectral runs.

Why this exists: the standards for secure API authorization already exist — the problem is that almost nobody checks their API against them. This ruleset is the "profile, don't invent" idea made executable: every rule names the RFC or FAPI clause it enforces. It was generalized from Germany's federal [API authorization *Sicherheitsvorgaben*](https://gitlab.opencode.de/sachsen-anhalt/mid/foederale-api-autorisierungsinfrastruktur) into a standard-neutral form any API program — public or private — can adopt.

One of the [API Commons tools](https://apicommons.org/tools/), alongside [Spectral OWASP Ruleset](https://github.com/api-commons/spectral-owasp-ruleset), [Spectral Reporter](https://reporter.apicommons.org), [API Validator](https://validator.apicommons.org), and [Ruleset Commons](https://rulesets.apicommons.org).

## Three lint targets, because the posture lives in three artifacts

An OpenAPI document can't carry the whole story. The FAPI-specific truth (DPoP, PAR, client-authentication methods, PKCE) lives in the authorization server's own metadata, and the API's side of the contract (which AS issues its tokens, whether it demands sender-constrained tokens) lives in its protected-resource metadata. So this package ships **three targets**, and you run each against the artifact it applies to:

| Target | Lint this artifact | Checks |
|---|---|---|
| `api-authorization-openapi*.yaml` | your **OpenAPI** (3.x) | security scheme contract, global/operation `security`, declared scopes, transport, and the shape of OAuth flows (bans `implicit`/`password`) |
| `api-authorization-oauth-metadata*.yaml` | your **OAuth AS metadata** ([RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414) `/.well-known/oauth-authorization-server` or `/.well-known/openid-configuration`) | client auth (`private_key_jwt`/mTLS), sender-constraining (DPoP/mTLS), PAR, PKCE, response types, the mix-up `iss` parameter, signing algorithms (incl. `Ed25519` per [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)), endpoint discovery |
| `api-authorization-resource-metadata*.yaml` | your API's **Protected Resource Metadata** ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) `/.well-known/oauth-protected-resource`) | `resource`, `authorization_servers`, `bearer_methods_supported` (no `query`); at `high`, `dpop_bound_access_tokens_required` |

## Pick a tier

Every target has three entry rulesets. Pick the one that matches the tier your API is classified at:

| Tier | OpenAPI | AS metadata | Protected resource metadata |
|---|---|---|---|
| **`normal`** (RFC 9700 / OAuth 2.1) | `api-authorization-openapi-normal.yaml` | `api-authorization-oauth-metadata-normal.yaml` | `api-authorization-resource-metadata-normal.yaml` |
| **`high`** (FAPI 2.0, `normal` as floor) | `api-authorization-openapi-high.yaml` | `api-authorization-oauth-metadata-high.yaml` | `api-authorization-resource-metadata-high.yaml` |
| default (= `high`) | `api-authorization-openapi.yaml` | `api-authorization-oauth-metadata.yaml` | `api-authorization-resource-metadata.yaml` |

The un-suffixed default files are the `high` tier, which is what they enforced in 0.1.0, so existing users see no loosening. Each `-high` file `extends` its `-normal` file, so every rule is defined once.

```sh
# a normal-tier API
openlint lint openapi.yaml       -r api-authorization-openapi-normal.yaml
openlint lint as-metadata.json   -r api-authorization-oauth-metadata-normal.yaml
openlint lint resource-meta.json -r api-authorization-resource-metadata-normal.yaml

# a high-tier API (FAPI 2.0)
curl -s https://as.example.gov/.well-known/oauth-authorization-server -o as-metadata.json
curl -s https://api.example.gov/.well-known/oauth-protected-resource -o resource-meta.json
openlint lint as-metadata.json   -r api-authorization-oauth-metadata-high.yaml
openlint lint resource-meta.json -r api-authorization-resource-metadata-high.yaml
```

From npm, extend by package path:

```yaml
extends:
  - "@api-common/spectral-api-authorization-ruleset/api-authorization-oauth-metadata-normal.yaml"
```

The package `exports` also map `./openapi`, `./oauth-metadata`, `./resource-metadata` and each with `/normal` or `/high`.

Adopt by reference from [ruleset-commons](https://rulesets.apicommons.org) or npm and inherit updates instead of forking a frozen copy.

## The floor — what this does NOT prove

Static conformance to this profile is **necessary, not sufficient**. Linting checks the **declared contract**, not the running system. It cannot verify a live DPoP proof, real token binding, a working PAR endpoint, that revocation actually revokes, or that object-/function-level authorization is correct (that is OWASP API1/API5 — use the [OWASP ruleset](https://github.com/api-commons/spectral-owasp-ruleset) alongside this one). A clean report means the contract is not leaving an obvious door open; the rest is owed to your code, your tests, and your gateway. Advertising `require_pushed_authorization_requests: true` in metadata is proof the server *claims* to require PAR — not proof it enforces it.

## Tiers

Every rule is tagged `normal` or `high` in its description, matching the requirement's tier in [`profile.json`](https://github.com/api-commons/api-authorization/blob/master/profile.json). `high` is a strict superset. Two normal-tier SHOULD rules are switched off in the `-high` files because a stricter MUST rule replaces them, so a gap is reported once, as an error: `authz-meta-pkce-supported` (PKCE-1) gives way to `authz-meta-pkce-s256` (PKCE-2), and `authz-meta-sender-constraining-supported` (SC-2) to `authz-meta-sender-constraining` (SC-1).

**Algorithms.** `none` is an error at every tier; `HS*` is an error at `high`. `Ed25519`, the fully-specified identifier from [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864), is accepted alongside PS256/ES256. The polymorphic `EdDSA` identifier, which RFC 9864 deprecates, is a **warning** (`authz-meta-no-polymorphic-eddsa`, ALG-3): deprecated, not prohibited, so existing clients can transition.

## Grounded, owned rules

Every rule carries its provenance, modelling what a governance rule *should* look like:

- a stable **id** (e.g. `authz-meta-sender-constraining`)
- a **description** naming the requirement (e.g. `SC-1 (high)`) and the risk
- a **message** shown on each finding
- a **severity** (`error` for MUST, `warn` for SHOULD)
- a **documentationUrl** deep-linking the profile requirement

### Rules

**OpenAPI target** (all `normal`) — `authz-transport-https-servers`, `authz-security-schemes-defined`, `authz-global-security-defined`, `authz-grant-no-implicit`, `authz-grant-no-password`, `authz-grant-types-allowed`, `authz-oauth2-https-urls`, `authz-oauth2-scopes-defined`.

**OAuth AS Metadata target** — `normal`: `authz-meta-issuer-https`, `authz-meta-endpoints-present`, `authz-meta-no-implicit-response-type`, `authz-meta-grant-no-password`, `authz-meta-no-none-alg`, `authz-meta-pkce-supported`, `authz-meta-sender-constraining-supported`, `authz-meta-no-polymorphic-eddsa`. `high`: `authz-meta-response-types-code-only`, `authz-meta-iss-parameter`, `authz-meta-pkce-s256`, `authz-meta-client-auth-no-secret`, `authz-meta-client-auth-strong`, `authz-meta-sender-constraining`, `authz-meta-par-required`, `authz-meta-asym-signing`.

**Protected Resource Metadata target** — `normal`: `authz-prm-resource-https`, `authz-prm-authorization-servers`, `authz-prm-bearer-methods`. `high`: `authz-prm-sender-constrained-required`.

See [the profile](https://apicommons.org/api-authorization) for each requirement's grounding clause (RFC / FAPI section).

## Provenance

RFC 9700 (OAuth 2.0 Security BCP), OAuth 2.1 (`draft-ietf-oauth-v2-1`), FAPI 2.0 Security Profile, RFC 8414 (AS Metadata), RFC 9449 (DPoP), RFC 8705 (mTLS), RFC 9126 (PAR), RFC 7636 (PKCE), RFC 9207 (`iss`), RFC 8725 (JWT BCP), RFC 9728 (Protected Resource Metadata), RFC 9864 (fully-specified JOSE algorithms). Generalized from the German federal *Föderale API-Autorisierungsinfrastruktur*.

## Test

`npm test` lints fixtures for all three targets at every entry ruleset and asserts the exact set of rules that fire: noncompliant fixtures fire every expected rule and nothing else, clean fixtures are silent, a normal-tier document passes `-normal` and fails `-high` only on high-tier rules, a high-tier document passes both, and no rule throws. The tier fixtures are copies of the examples in [api-authorization/examples](https://github.com/api-commons/api-authorization/tree/master/examples). See [CHANGELOG.md](CHANGELOG.md).

## License

Two licenses, by kind of thing:

- **Artifacts** — the schemas, rulesets, fixtures, examples and API descriptions — are
  **[CC BY-NC-SA 4.0](LICENSE)** (Attribution–NonCommercial–ShareAlike).
- **Code** — the validator, test harness and packaging — is **[Apache-2.0](LICENSE-CODE)**.

API Commons licenses **artifacts** under CC BY-NC-SA 4.0 and **code** under Apache-2.0.

## Part of API Commons

An open, browser-first tool from **[API Commons](https://apicommons.org)** — free, no backend, your data stays in your browser. Browse the full set at **[apicommons.org/tools](https://apicommons.org/tools/)**.

**Related tools**
- [Spectral OWASP Ruleset](https://github.com/api-commons/spectral-owasp-ruleset) — the OWASP API Security Top 10 governance layer
- [Spectral Ruleset Studio](https://studio.apicommons.org) — turn a style guide into an owned, grounded ruleset
- [Ruleset Commons](https://rulesets.apicommons.org) — adopt a provenanced ruleset by reference
- [Spectral Reporter](https://reporter.apicommons.org) — Spectral JSON → self-contained HTML governance report
- [API Validator](https://validator.apicommons.org) — lint OpenAPI/AsyncAPI/Arazzo/JSON Schema in-browser
