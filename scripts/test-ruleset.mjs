#!/usr/bin/env node
// Test harness for @api-common/spectral-api-authorization-ruleset.
//
// For each of the three lint targets (OpenAPI, OAuth AS metadata, Protected
// Resource Metadata) and each tier entry point (-normal, -high, default) it
// lints fixtures and asserts the EXACT set of rules that fire:
//   1. noncompliant fixtures fire every expected rule and nothing else
//   2. clean fixtures are completely silent (no error AND no warn)
//   3. a normal-tier document passes the normal ruleset and fails the high
//      ruleset ONLY on high-tier rules
//   4. a high-tier document passes both
//   5. no rule throws while linting any document
//
// No test framework — spawn OpenLint, parse JSON, assert, exit non-zero on
// failure so `npm test` / CI gate on it.

import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, '..');
let failures = 0;

function lint(fixture, ruleset) {
  const file = resolve(root, 'fixtures', fixture);
  const rules = resolve(root, ruleset);
  const bin = resolve(root, 'node_modules', '.bin', 'openlint');
  const outFile = resolve(tmpdir(), `authz-spectral-${fixture.replace(/\W/g, '_')}-${process.pid}.json`);
  const res = spawnSync(
    bin,
    ['lint', file, '-r', rules, '-f', 'json', '-o', outFile],
    { cwd: root, encoding: 'utf8', maxBuffer: 1024 * 1024 * 32 }
  );
  const stderr = res.stderr || '';
  if (/threw|exception|Error running|Cannot read|is not a function/i.test(stderr)) {
    console.error(`  RULE ERROR while linting ${fixture}:`);
    console.error(stderr.trim());
    failures++;
  }
  let json;
  try {
    json = JSON.parse(readFileSync(outFile, 'utf8').trim() || '[]');
  } catch (e) {
    console.error(`Failed to parse OpenLint JSON output for ${fixture}.`);
    console.error('stdout:', res.stdout);
    console.error('stderr:', res.stderr);
    process.exit(2);
  } finally {
    try { rmSync(outFile, { force: true }); } catch {}
  }
  return json;
}

const HIGH_ONLY = {
  meta: [
    'authz-meta-response-types-code-only',
    'authz-meta-iss-parameter',
    'authz-meta-pkce-s256',
    'authz-meta-client-auth-no-secret',
    'authz-meta-client-auth-strong',
    'authz-meta-sender-constraining',
    'authz-meta-par-required',
    'authz-meta-asym-signing',
  ],
  prm: ['authz-prm-sender-constrained-required'],
};

function expectExactly(label, fixture, ruleset, expected, { highOnly } = {}) {
  const res = lint(fixture, ruleset);
  const fired = [...new Set(res.map((r) => r.code))].sort();
  const want = [...expected].sort();
  const ok = fired.length === want.length && fired.every((c, i) => c === want[i]);
  const shown = fired.length ? fired.join(', ') : '(silent)';
  if (ok) {
    console.log(`  ok   ${label}: ${fixture} x ${ruleset} -> ${shown}`);
  } else {
    console.error(`  FAIL ${label}: ${fixture} x ${ruleset}`);
    console.error(`       expected: ${want.join(', ') || '(silent)'}`);
    console.error(`       fired:    ${shown}`);
    for (const f of res) console.error(`         ${f.code} @ ${(f.path || []).join('.')} — ${f.message}`);
    failures++;
  }
  if (highOnly) {
    const nonHigh = fired.filter((c) => !highOnly.includes(c));
    if (nonHigh.length) {
      console.error(`  FAIL ${label}: non-high-tier rules fired: ${nonHigh.join(', ')}`);
      failures++;
    }
  }
}

const OPENAPI_BAD = [
  'authz-transport-https-servers',
  'authz-global-security-defined',
  'authz-grant-no-implicit',
  'authz-grant-no-password',
  'authz-grant-types-allowed',
  'authz-oauth2-https-urls',
  'authz-oauth2-scopes-defined',
];

const META_BAD_NORMAL = [
  'authz-meta-issuer-https',
  'authz-meta-endpoints-present',
  'authz-meta-no-implicit-response-type',
  'authz-meta-grant-no-password',
  'authz-meta-no-none-alg',
  'authz-meta-no-polymorphic-eddsa',
  'authz-meta-sender-constraining-supported',
];
// At high, the SC-2 SHOULD rule is switched off and replaced by SC-1.
const META_BAD_HIGH = [
  ...META_BAD_NORMAL.filter((r) => r !== 'authz-meta-sender-constraining-supported'),
  ...HIGH_ONLY.meta,
];

const PRM_BAD_NORMAL = ['authz-prm-resource-https', 'authz-prm-authorization-servers', 'authz-prm-bearer-methods'];
const PRM_BAD_HIGH = [...PRM_BAD_NORMAL, ...HIGH_ONLY.prm];

console.log('\n############ OpenAPI target ############');
for (const rs of ['api-authorization-openapi-normal.yaml', 'api-authorization-openapi-high.yaml', 'api-authorization-openapi.yaml']) {
  expectExactly('noncompliant', 'openapi-noncompliant.yaml', rs, OPENAPI_BAD);
  expectExactly('clean', 'openapi-clean.yaml', rs, []);
}

console.log('\n############ OAuth AS Metadata target ############');
const META = {
  normal: 'api-authorization-oauth-metadata-normal.yaml',
  high: 'api-authorization-oauth-metadata-high.yaml',
  dflt: 'api-authorization-oauth-metadata.yaml',
};
expectExactly('noncompliant @normal', 'oauth-metadata-noncompliant.json', META.normal, META_BAD_NORMAL);
expectExactly('noncompliant @high', 'oauth-metadata-noncompliant.json', META.high, META_BAD_HIGH);
expectExactly('noncompliant @default', 'oauth-metadata-noncompliant.json', META.dflt, META_BAD_HIGH);
for (const rs of Object.values(META)) expectExactly('clean', 'oauth-metadata-clean.json', rs, []);
expectExactly('normal-tier doc @normal', 'oauth-metadata-normal-tier.json', META.normal, []);
expectExactly('normal-tier doc @high', 'oauth-metadata-normal-tier.json', META.high, ['authz-meta-par-required'], { highOnly: HIGH_ONLY.meta });
expectExactly('normal-tier doc @default', 'oauth-metadata-normal-tier.json', META.dflt, ['authz-meta-par-required'], { highOnly: HIGH_ONLY.meta });
for (const rs of Object.values(META)) expectExactly('high-tier doc (Ed25519)', 'oauth-metadata-high-tier.json', rs, []);

console.log('\n############ Protected Resource Metadata target ############');
const PRM = {
  normal: 'api-authorization-resource-metadata-normal.yaml',
  high: 'api-authorization-resource-metadata-high.yaml',
  dflt: 'api-authorization-resource-metadata.yaml',
};
expectExactly('noncompliant @normal', 'resource-metadata-noncompliant.json', PRM.normal, PRM_BAD_NORMAL);
expectExactly('noncompliant @high', 'resource-metadata-noncompliant.json', PRM.high, PRM_BAD_HIGH);
expectExactly('noncompliant @default', 'resource-metadata-noncompliant.json', PRM.dflt, PRM_BAD_HIGH);
expectExactly('normal-tier doc @normal', 'resource-metadata-normal-tier.json', PRM.normal, []);
expectExactly('normal-tier doc @high', 'resource-metadata-normal-tier.json', PRM.high, HIGH_ONLY.prm, { highOnly: HIGH_ONLY.prm });
for (const rs of Object.values(PRM)) expectExactly('high-tier doc', 'resource-metadata-high-tier.json', rs, []);

console.log('');
if (failures > 0) {
  console.error(`FAILED with ${failures} problem(s).`);
  process.exit(1);
}
console.log('PASSED: every target and tier fires exactly the expected rules; normal-tier documents fail high only on high-tier rules; high-tier documents pass both; no rule throws.');
