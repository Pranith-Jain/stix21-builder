# stix21-builder

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

STIX 2.1 bundle builder. Given a feed item plus extracted entities, emit a strict, deterministic, importable STIX 2.1 bundle — plus a flat denormalized view for direct UI rendering.

Originally built for the threat-intel platform at [pranithjain.qzz.io](https://pranithjain.qzz.io), extracted here for general reuse.

## Install

```bash
npm install stix21-builder
```

## Quick start

```ts
import { buildStixBundle, type ReportInput } from 'stix21-builder';
import { extract } from 'cti-text-extract';

const report: ReportInput = {
  sourceId: 'unit42',
  sourceName: 'Unit 42',
  itemRef: 'https://unit42.example/post/apt28-eu-gov',
  title: 'APT28 Targets European Government Entities',
  body: 'MSTIC observed APT28 (Fancy Bear) exploiting CVE-2023-36884 ...',
  publishedAt: '2026-01-15T00:00:00Z',
  tlp: 'WHITE',
};

const entities = extract(report.title, report.body);
const { bundle, view } = await buildStixBundle(
  report,
  entities,
  { enrichments: [], partial: false, overflow: [] }
);

// `bundle` is a valid STIX 2.1 bundle, importable into OpenCTI, MISP,
// or any TAXII 2.1 client.
// `view` is the flat, pre-resolved shape suitable for direct rendering.
```

## What you get

### `bundle` — strict STIX 2.1

- `spec_version: '2.1'` on every object
- Valid UUIDv5 IDs derived from a stable namespace (re-runs produce identical IDs)
- Per-indicator patterns (`[ipv4-addr:value = '...']`, `[file:hashes.'SHA-256' = '...']`, etc.)
- Relationships (`indicates`, `uses`, `targets`)
- Identity + marking-definition objects with canonical OASIS TLP UUIDs

### `view` — flat denormalized shape

- `threatActors[]`, `malware[]`, `cves[]`, `iocs[]` — flat arrays
- Per-IoC composite risk score, verdict, listed-in providers, top per-provider scores
- Per-CVE KEV listing + EPSS score when provided
- Total `partial` flag if any enrichment step degraded

## ATT&CK cross-references (optional)

When an actor / malware slug carries a known MITRE ATT&CK external_id, an `external_references` entry pointing at attack.mitre.org is added.

ATT&CK linking is **opt-in** to keep the bundle size small when you don't need it. Pass `ATTACK_ID_INDEX` as the 6th argument:

```ts
import { buildStixBundle } from 'stix21-builder';
import { ATTACK_ID_INDEX } from 'stix21-builder/attack-index';

const { bundle } = await buildStixBundle(
  report,
  entities,
  bulk,
  cveEnrichments,
  llmEntities,
  ATTACK_ID_INDEX  // 5,376 ATT&CK IDs across enterprise/ics/mobile
);
```

The bundled index is ~450KB unminified, derived from the official MITRE ATT&CK STIX bundles (enterprise, ICS, mobile). It's a separate sub-export so tree-shaking / bundlers can drop it when unused.

## Determinism

Two invocations with the same input produce byte-identical bundle IDs, indicator IDs, and relationship IDs. This means:

- The same IoC observed in two different reports collapses into the same `indicator--<uuid>` downstream.
- Bundle diffs between runs are limited to what actually changed in the data.
- Federated consumers can de-duplicate across multiple sources without coordination.

## Design choices

- **Pure transform.** No I/O, no fetch, no KV. Runs in Workers, Node, browser.
- **Caller-supplied entities + enrichment.** This library handles serialization only. Pair with [`cti-text-extract`](https://github.com/Pranith-Jain/cti-text-extract) for entity extraction and your own provider stack for IoC enrichment.
- **Strict TLP markings.** Uses the official OASIS UUIDs, not custom ones. The bundle imports cleanly into any standards-compliant STIX 2.1 consumer.
- **Opt-in ATT&CK linking.** Library default = no ATT&CK enrichment (zero index footprint). Import `stix21-builder/attack-index` to enable.

## What it deliberately does not do

- **No entity extraction.** Caller passes pre-extracted entities. Pair with [`cti-text-extract`](https://github.com/Pranith-Jain/cti-text-extract).
- **No IoC enrichment.** Caller passes pre-enriched IoCs.
- **No persistence.** Pure transform — call site decides how to store the bundle (KV, S3, DB, etc.).
- **No streaming.** Synchronous build (modulo SHA-1 for UUIDv5). Designed for per-item builds, not multi-megabyte dumps.

## Testing

```bash
npm test
```

23 vitest cases cover bundle structure, indicator patterns, TLP markings, deterministic IDs, ATT&CK linking, CVE enrichment, LLM-candidate handling, and edge cases (empty input, overflow handling).

## License

MIT — see [LICENSE](LICENSE).
