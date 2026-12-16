/**
 * Canonical reverse-domain 3rd-party namespace validation and collision-free
 * `ext:<reverse-domain>:<verb>` registry for host-side `@aep/nodelet` authoring.
 */

export const RESERVED_CORE_PREFIX = "aep.core";
export const RESERVED_AGENCY_PREFIX = "agency.newlisbon";
export const MAX_NAMESPACE_LEN = 128;
export const MAX_VERB_LEN = 64;

export class NodeletNamespaceError extends Error {
  public readonly code: string;

  public constructor(code: string, message: string) {
    super(message);
    this.name = "NodeletNamespaceError";
    this.code = code;
  }
}

export function reservedPrefixMatch(namespace: string): string | undefined {
  if (
    namespace === RESERVED_CORE_PREFIX ||
    namespace.startsWith(`${RESERVED_CORE_PREFIX}.`) ||
    namespace.startsWith(`${RESERVED_CORE_PREFIX}:`)
  ) {
    return RESERVED_CORE_PREFIX;
  }
  if (
    namespace === RESERVED_AGENCY_PREFIX ||
    namespace.startsWith(`${RESERVED_AGENCY_PREFIX}.`) ||
    namespace.startsWith(`${RESERVED_AGENCY_PREFIX}:`)
  ) {
    return RESERVED_AGENCY_PREFIX;
  }
  return undefined;
}

export function validateThirdPartyNamespace(namespace: string): string {
  if (namespace.length === 0 || namespace.length > MAX_NAMESPACE_LEN) {
    throw new NodeletNamespaceError(
      "aep.namespace.invalid",
      `namespace length ${namespace.length} outside 1..=${MAX_NAMESPACE_LEN}`,
    );
  }
  if (namespace.startsWith(".") || namespace.endsWith(".") || namespace.includes("..")) {
    throw new NodeletNamespaceError(
      "aep.namespace.invalid",
      `namespace '${namespace}' has malformed dot separators`,
    );
  }
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(namespace)) {
    throw new NodeletNamespaceError(
      "aep.namespace.invalid",
      `namespace '${namespace}' must be lowercase reverse-domain with >= 2 segments`,
    );
  }
  const reserved = reservedPrefixMatch(namespace);
  if (reserved !== undefined) {
    throw new NodeletNamespaceError(
      "aep.namespace.reserved_squat",
      `reserved prefix '${reserved}' is prohibited for 3rd-party namespace '${namespace}' (DENY on miss)`,
    );
  }
  return namespace;
}

export function validateVerb(verb: string): string {
  if (verb.length === 0 || verb.length > MAX_VERB_LEN) {
    throw new NodeletNamespaceError(
      "aep.namespace.invalid_verb",
      `verb length ${verb.length} outside 1..=${MAX_VERB_LEN}`,
    );
  }
  if (!/^[a-z][a-z0-9_-]*$/.test(verb)) {
    throw new NodeletNamespaceError(
      "aep.namespace.invalid_verb",
      `verb '${verb}' must start with lowercase ASCII and contain only [a-z0-9_-]`,
    );
  }
  return verb;
}

export function formatExternalVerb(namespace: string, verb: string): string {
  const ns = validateThirdPartyNamespace(namespace);
  const v = validateVerb(verb);
  return `ext:${ns}:${v}`;
}

export function parseExternalVerb(canonical: string): { namespace: string; verb: string } {
  if (!canonical.startsWith("ext:")) {
    throw new NodeletNamespaceError(
      "aep.namespace.invalid_canonical",
      `canonical verb '${canonical}' must start with 'ext:'`,
    );
  }
  const rest = canonical.slice(4);
  const parts = rest.split(":");
  if (parts.length !== 2 || parts[0] === undefined || parts[1] === undefined) {
    throw new NodeletNamespaceError(
      "aep.namespace.invalid_canonical",
      `canonical verb '${canonical}' must follow 'ext:<reverse-domain>:<verb>'`,
    );
  }
  const namespace = validateThirdPartyNamespace(parts[0]);
  const verb = validateVerb(parts[1]);
  return { namespace, verb };
}

export class ExternalVerbCatalog {
  private readonly verbs = new Set<string>();

  public mountVerb(namespace: string, verb: string): string {
    const canonical = formatExternalVerb(namespace, verb);
    if (this.verbs.has(canonical)) {
      throw new NodeletNamespaceError(
        "aep.namespace.verb_collision",
        `duplicate canonical verb '${canonical}' (DENY on miss)`,
      );
    }
    this.verbs.add(canonical);
    return canonical;
  }

  public has(canonical: string): boolean {
    return this.verbs.has(canonical);
  }

  public list(): string[] {
    return [...this.verbs].sort();
  }
}
