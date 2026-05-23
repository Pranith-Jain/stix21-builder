// Types inlined from the upstream cti-text-extract and cti-ioc-enrich
// packages, kept local so stix21-builder has no peer-dependency on either.
// If you're using those packages, the shapes are structurally compatible —
// pass their output directly.

export type IndicatorType = 'ipv4' | 'ipv6' | 'domain' | 'url' | 'hash' | 'email' | 'unknown';

export interface ExtractedIoc {
  type: IndicatorType;
  value: string;
}

export interface ExtractedActor {
  slug: string;
  canonical: string;
  aliases: string[];
  mitreId?: string;
  matchedAs?: string;
}

export interface ExtractedMalware {
  slug: string;
  canonical: string;
  aliases: string[];
  mitreId?: string;
  matchedAs?: string;
}

export interface ExtractedCve {
  id: string;
}

export interface ExtractedEntities {
  iocs: ExtractedIoc[];
  actors: ExtractedActor[];
  malware: ExtractedMalware[];
  cves: ExtractedCve[];
  tags: string[];
  summary: string;
}

/**
 * Per-provider score row contributing to an IoC's composite verdict.
 * Only successful (`ok`) provider runs surface here; errors and
 * unsupported types are filtered upstream and excluded from the bundle.
 */
export interface ProviderScore {
  source: string;
  score: number;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  tags: string[];
}

export interface IocEnrichment {
  type: IndicatorType;
  value: string;
  /** Composite risk score 0-100 (malicious-biased). */
  riskScore: number;
  /** Number of contributing OK providers, 0-100 normalized for STIX `confidence`. */
  confidence: number;
  /** Provider tags after dedupe + normalization. */
  tags: string[];
  /** Provider IDs that returned an `ok` result. */
  listedIn: string[];
  verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  /** Bulk providers attempted (excluded `unsupported`). */
  contributing: number;
  /** Per-provider scores for verdict provenance. */
  providerScores: ProviderScore[];
}

export interface CveEnrichment {
  cveId: string;
  kevListed: boolean;
  kevDateAdded?: string;
  kevDueDate?: string;
  kevRequiredAction?: string;
  epssScore?: number;
  epssPercentile?: number;
}

export interface LlmEntities {
  sectors: { name: string }[];
  affectedProducts: { vendor: string; product: string }[];
  attackPatterns: { id: string; name: string }[];
  actorCandidates: { name: string; rationale: string }[];
  malwareCandidates: { name: string; rationale: string }[];
  /** False when the LLM step was skipped (short body / no findings). */
  ran: boolean;
  /** True when the call ran but parse/schema validation degraded the result. */
  partial: boolean;
  /** Provider:model that produced this result, when known. */
  modelUsed?: string;
}

export const EMPTY_LLM_ENTITIES: LlmEntities = Object.freeze({
  sectors: [] as LlmEntities['sectors'],
  affectedProducts: [] as LlmEntities['affectedProducts'],
  attackPatterns: [] as LlmEntities['attackPatterns'],
  actorCandidates: [] as LlmEntities['actorCandidates'],
  malwareCandidates: [] as LlmEntities['malwareCandidates'],
  ran: false,
  partial: false,
}) as LlmEntities;

/**
 * Index of MITRE ATT&CK external_id (`G####` / `S####` / `T####`) → STIX object id.
 * Used by stix-build to add `external_references` entries when an actor /
 * malware / technique slug carries a known ATT&CK ID.
 *
 * Optional. Pass `{}` (default) to skip ATT&CK enrichment, or import the
 * bundled index:
 *
 *     import { ATTACK_ID_INDEX } from 'stix21-builder/attack-index';
 */
export interface AttackRef {
  id: string;
  col: 'e' | 'i' | 'm';
}
export type AttackIdIndex = Record<string, AttackRef>;
