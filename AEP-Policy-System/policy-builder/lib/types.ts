// Policy Builder types - AEP v2.9 Capability 13
// Data-driven Rego policy generation with invariant detection

/** A domain invariant detected from data or declared in a manifest. */
export interface DomainInvariant {
  id: string;
  description: string;
  fields: string[];
  invariantType: 'equality' | 'inequality' | 'membership' | 'exclusion' | 'conditional' | 'temporal';
  expression?: string;
  /** Membership: the allowed values. Conditional: the allowed values of the second field. */
  values?: (string | number | boolean)[];
  /** Exclusion: the value of the first field and the value of the second field that never co-occur. */
  excludedPair?: [string, string];
  /** Conditional: the value of the first field that restricts the second field. */
  condition?: string;
}

/** Manifest of all domain invariants for a schema. */
export interface InvariantManifest {
  domain: string;
  schemaId: string;
  invariants: DomainInvariant[];
}

/** A proposed Rego deny rule. */
export interface RegoRuleProposal {
  ruleId: string;
  packageName: string;
  ruleSource: string;
  invariantId: string;
  confidence: number;
  derivedFrom: 'mle' | 'spectral_gap' | 'violation_pattern' | 'manual';
}

/** Policy validation result with coverage and spectral impact. */
export interface PolicyValidationResult {
  schemaId: string;
  invariantsCovered: number;
  invariantsTotal: number;
  coverageRate: number;
  missingRules: DomainInvariant[];
  proposedRules: RegoRuleProposal[];
  spectralImpact: {
    fiedlerBefore: number;
    fiedlerAfter: number;
  };
}

/** Configuration for the Policy Builder. */
export interface PolicyBuilderConfig {
  autoPropose: boolean;
  confidenceThreshold: number;
  requireManifest: boolean;
}

/** Default policy builder configuration. */
export const DEFAULT_POLICY_BUILDER_CONFIG: PolicyBuilderConfig = {
  autoPropose: true,
  confidenceThreshold: 0.8,
  requireManifest: true,
};

/** Numeric ceiling or floor bound on a payload field for an AI-authored WASM Admit wall. */
export interface WasmWallNumericBound {
  field: string;
  min?: number;
  max?: number;
}

/**
 * Structured specification produced by AI policy authoring to compile a custom
 * Base Node `wasm_extension` Admit wall without hand-writing WebAssembly or Rust.
 */
export interface AiWasmWallSpec {
  id: string;
  name: string;
  description: string;
  forbiddenTerms?: string[];
  forbiddenActions?: string[];
  requiredFields?: string[];
  allowedValues?: Record<string, (string | number | boolean)[]>;
  numericBounds?: WasmWallNumericBound[];
  excludedPairs?: Array<{
    firstField: string;
    firstValue: string;
    secondField: string;
    secondValue: string;
  }>;
  maxFuel?: number;
  maxMemoryBytes?: number;
}

/** Component registry manifest matching `ExtensionWallManifest` in Base Node. */
export interface WasmExtensionWallManifest {
  manifest_version: "1";
  id: string;
  kind: "wasm_extension";
  version: string;
  description: string;
  authored_by: "policy-builder-ai";
  implementation: {
    language: "javascript";
    source_file: string;
    wasm_artifact: string;
    sha256: string;
    signature_file: string;
  };
  extension_contract: {
    wit_package: "aep:extension-wall@2.9.0";
    wall_id: string;
    max_fuel: number;
    max_memory_bytes: number;
    max_table_elements: number;
    max_wasm_stack_bytes: number;
  };
}

/** Conformance fixture emitted alongside every generated WASM extension wall. */
export interface WasmExtensionWallFixture {
  name: string;
  envelopeJson: string;
  expectClosed: boolean;
}

/** Complete AI-generated custom Admit wall bundle ready for `jco componentize` and Base Node load. */
export interface WasmExtensionWallProposal {
  wallId: string;
  slug: string;
  invariantId: string;
  description: string;
  jsSource: string;
  manifest: WasmExtensionWallManifest;
  fixtures: WasmExtensionWallFixture[];
  confidence: number;
  derivedFrom: "invariant" | "ai_spec";
}
