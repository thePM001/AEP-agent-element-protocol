#!/usr/bin/env node

import {
  existsSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
  readdirSync,
} from "node:fs";
import { join, dirname, basename } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import YAML from "yaml";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const GAP_ROOT = join(__dirname, "..");
export const GAP_REFERENCE_DIR = join(GAP_ROOT, "policies/reference");
export const GAP_POLICY_SYSTEM_DIR = join(GAP_ROOT, "../../AEP-Policy-System/reference");

const AEP_RUNTIME_KINDS = new Set([
  "aep.caw.profile",
  "aep.caw.mount_policy",
  "aep.caw.egress_policy",
  "aep.caw.toolset",
  "aep.task_manifest.template",
  "aep.implementation_plan.template",
  "aep.workspace.topology",
  "aep.workspace.definition",
  "aep.ux.routine_policy",
  "aep.ux.quarantine_policy",
  "aep.ux.rollback_policy",
  "aep.ux.mount_and_secret_policy",
  "aep.ux.mobile_pair_policy",
]);

const UX_ROUTINE_POLICY_KEYS = new Set([
  "kind",
  "name",
  "enforcement_tier",
  "require_intent_signature",
  "require_caw_isolation",
  "require_ede_draft_output",
  "on_budget_exceeded",
  "on_missing_permission",
  "max_budget_micro_usd",
]);

const UX_QUARANTINE_POLICY_KEYS = new Set([
  "kind",
  "name",
  "default_execution_decision",
  "promote_requires_operator_intent_signature",
  "digest_mismatch_action",
  "reject_action",
]);

const UX_ROLLBACK_POLICY_KEYS = new Set([
  "kind",
  "name",
  "require_ledger_chain_valid",
  "refuse_on_unverified_host_drift",
  "append_rollback_evidence_receipt",
  "rewrite_prior_ledger_entries",
]);

const UX_MOUNT_SECRET_POLICY_KEYS = new Set([
  "kind",
  "name",
  "inject_hidden_dotfiles",
  "block_symlink_escape",
  "block_parent_traversal",
  "secret_handle_prefix",
  "expose_raw_secret_to_agent_prompt",
]);

const UX_MOBILE_PAIR_POLICY_KEYS = new Set([
  "kind",
  "name",
  "challenge_ttl_secs",
  "single_use_challenge",
  "allow_cloud_relay",
  "transport",
  "scoped_mobile_actions",
]);

const UX_ALLOWED_MOBILE_TRANSPORTS = new Set(["potomitan", "tailscale"]);
const UX_ALLOWED_MOBILE_ACTIONS = new Set(["allow", "deny", "keep", "reject", "pause"]);
const UX_ROUTINE_BUDGET_CEILING_MICRO_USD = 1_000_000_000;
const UX_MOBILE_MAX_CHALLENGE_TTL_SECS = 120;

const WORKSPACE_TOPOLOGY_KEYS = new Set([
  "kind",
  "schema_id",
  "base_node_data",
  "dock_socket",
  "ede_operator_conf",
  "caw_config",
  "ledger_dir",
  "workspaces",
]);

const WORKSPACE_DEF_KEYS = new Set([
  "kind",
  "schema_id",
  "workspace_id",
  "role",
  "repositories",
  "lanes",
  "policies",
  "wrap_coverage",
  "quotas",
  "machine_requirements",
  "does_not",
]);

const WORKSPACE_MACHINE_REQ_KEYS = new Set([
  "min_free_disk_gb",
  "min_ram_gb",
  "min_cpu_cores",
]);

const WORKSPACE_LANE_KEYS = new Set([
  "caw_profile",
  "allowed_ede_verbs",
  "require_clean_scan",
  "require_green_verify",
  "verify_commands",
  "toolset_vars",
  "time_limit_secs",
]);

const WORKSPACE_EDE_VERBS = new Set([
  "ede.seed",
  "ede.refresh",
  "ede.scan",
  "ede.promote",
  "ede.expire",
  "ede.stage",
]);

const WORKSPACE_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const WORKSPACE_REPO_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}\/[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/;

/**
 * Parse a .gap file (one or more YAML documents).
 * @param {string} filePath
 */
export function parseGapFile(filePath) {
  const raw = readFileSync(filePath, "utf8");
  const docs = YAML.parseAllDocuments(raw).map((d) => d.toJSON());
  const instruction = docs.find((d) => d?.address?.domain && d?.address?.id) ?? null;
  const runtime = docs.filter((d) => d?.kind && AEP_RUNTIME_KINDS.has(d.kind));
  return { instruction, runtime, path: filePath };
}

/**
 * List all reference GAP policy paths under gap/policies/reference.
 * @param {string} [repoRoot]
 */
export function listGapReferencePolicies(repoRoot) {
  const dir = join(repoRoot ?? join(GAP_ROOT, "../.."), "AEP-Components/gap/policies/reference");
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => f.endsWith(".gap"))
    .map((f) => join(dir, f))
    .sort();
}

/**
 * Resolve profile short name or full GAP address to a .gap file.
 * @param {string} profileRef
 * @param {string} [repoRoot]
 */
export function resolveGapProfileFile(profileRef, repoRoot) {
  const root = repoRoot ?? join(GAP_ROOT, "../..");
  const refDir = join(root, "AEP-Components/gap/policies/reference");
  if (!existsSync(refDir)) return null;

  const normalized = profileRef.trim();
  for (const file of readdirSync(refDir).filter((f) => f.endsWith(".gap"))) {
    const full = join(refDir, file);
    const { instruction, runtime } = parseGapFile(full);
    const profile = runtime.find((r) => r.kind === "aep.caw.profile");
    if (!profile) continue;
    const addr = instruction
      ? `${instruction.address.domain}/${instruction.address.id}`
      : null;
    if (
      profile.profile_id === normalized
      || profile.name === normalized
      || addr === normalized
      || basename(file, ".gap") === normalized
      || basename(file, ".gap").replace(/^caw-/, "") === normalized
    ) {
      return { file: full, instruction, profile, address: addr };
    }
  }
  return null;
}

/**
 * Extract all CAW mount profiles from GAP reference policies.
 * @param {string} [repoRoot]
 */
export function compileMountProfilesFromGap(repoRoot) {
  const profiles = {};
  for (const path of listGapReferencePolicies(repoRoot)) {
    const { instruction, runtime } = parseGapFile(path);
    const profile = runtime.find((r) => r.kind === "aep.caw.profile");
    if (!profile?.profile_id) continue;
    profiles[profile.profile_id] = {
      base_policy: profile.base_policy,
      mounts: (profile.mounts ?? []).map((m) => ({
        path: m.path,
        policy: m.policy,
      })),
      gap_address: instruction
        ? `${instruction.address.domain}/${instruction.address.id}`
        : null,
      enforcement_tier: profile.enforcement_tier ?? "none",
      egress_policy: profile.egress_policy ?? null,
      toolset: profile.toolset ?? null,
      llm_proxy: profile.llm_proxy !== false,
      compiled_runtime: profile.compiled_runtime === true,
    };
  }
  return profiles;
}

/** The only tier the Rust CAW runs. */
export const CAW_TIER_GVISOR = "gvisor";

/** Name and version of the resolved profile record. */
export const CAW_RESOLVED_RECORD = "aep.caw.resolved_profile";
export const CAW_RESOLVED_VERSION = 1;

/** A reference policy that cannot be compiled. `code` names the reason. */
export class GapCompileError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = "GapCompileError";
    this.code = code;
  }
}

const PROFILE_KEYS = new Set([
  "kind",
  "profile_id",
  "name",
  "base_policy",
  "enforcement_tier",
  "llm_proxy",
  "compiled_runtime",
  "mounts",
  "egress_policy",
  "toolset",
]);
const MOUNT_KEYS = new Set(["path", "policy"]);
const POLICY_KEYS = new Set(["version", "name", "description", "file_rules", "command_rules"]);
const FILE_RULE_KEYS = new Set(["name", "description", "paths", "operations", "decision"]);
const COMMAND_RULE_KEYS = new Set(["name", "description", "commands", "decision"]);
const EGRESS_KEYS = new Set(["kind", "name", "description", "unmatched", "routes"]);
const ROUTE_KEYS = new Set(["name", "scheme", "host", "port", "decision"]);
const TOOLSET_KEYS = new Set(["kind", "name", "description", "programs", "trees"]);
const TREE_KEYS = new Set(["name", "source", "path", "bin"]);
const PROGRAM_KEYS = new Set(["name", "source", "path"]);

const NAME_RE = /^[a-z0-9][a-z0-9._-]*$/;
const HOST_RE = /^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
const HOST_VARIABLE_RE = /^\$\{[A-Z][A-Z0-9_]*\}$/;
const PROGRAM_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;
// A tree source is an absolute path. It may start with one variable.
const TREE_SOURCE_RE = /^(\$\{[A-Z][A-Z0-9_]*\}|\/)[^\0]*$/;
// Trees of a toolset land in the program and library part of the root.
const TREE_ROOTS = ["/usr", "/lib", "/lib32", "/lib64", "/libx32"];

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function refuseUnknownKeys(value, known, what) {
  if (!isObject(value)) {
    throw new GapCompileError("not-a-record", `${what} is not a record`);
  }
  for (const key of Object.keys(value)) {
    if (!known.has(key)) {
      throw new GapCompileError("unknown-key", `${what} holds the unknown key ${key}`);
    }
  }
}

function requireString(value, what) {
  if (typeof value !== "string" || value === "") {
    throw new GapCompileError("missing-field", `${what} must be a text that is not empty`);
  }
  return value;
}

function requireStringList(value, what) {
  if (!Array.isArray(value) || value.length === 0 || value.some((v) => typeof v !== "string" || v === "")) {
    throw new GapCompileError("missing-field", `${what} must be a list of texts that is not empty`);
  }
  return [...value];
}

/**
 * JSON text of a value with the keys of every record in sorted order and no
 * white space. Two equal values give the same text, so the text carries a digest.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  if (isObject(value)) {
    const parts = Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`);
    return `{${parts.join(",")}}`;
  }
  return JSON.stringify(value);
}

/**
 * Digest of a resolved profile record: sha256 over its canonical JSON without the
 * field digest.
 * @param {object} record
 * @returns {string}
 */
export function cawRecordDigest(record) {
  const { digest: _digest, ...rest } = record;
  return `sha256:${createHash("sha256").update(canonicalJson(rest), "utf8").digest("hex")}`;
}

function normalizePolicy(doc, what) {
  const policy = doc.policy ?? {};
  refuseUnknownKeys(policy, POLICY_KEYS, what);
  const fileRules = (policy.file_rules ?? []).map((rule, i) => {
    const ruleWhat = `${what} file rule ${rule?.name ?? i + 1}`;
    refuseUnknownKeys(rule, FILE_RULE_KEYS, ruleWhat);
    return {
      name: requireString(rule.name, `the name of ${ruleWhat}`),
      paths: requireStringList(rule.paths, `the paths of ${ruleWhat}`),
      operations: requireStringList(rule.operations, `the operations of ${ruleWhat}`),
      decision: requireString(rule.decision, `the decision of ${ruleWhat}`),
    };
  });
  const commandRules = (policy.command_rules ?? []).map((rule, i) => {
    const ruleWhat = `${what} command rule ${rule?.name ?? i + 1}`;
    refuseUnknownKeys(rule, COMMAND_RULE_KEYS, ruleWhat);
    return {
      name: requireString(rule.name, `the name of ${ruleWhat}`),
      commands: requireStringList(rule.commands, `the commands of ${ruleWhat}`),
      decision: requireString(rule.decision, `the decision of ${ruleWhat}`),
    };
  });
  return { name: doc.name, file_rules: fileRules, command_rules: commandRules };
}

function normalizeEgressPolicy(doc) {
  const what = `egress policy ${doc.name}`;
  refuseUnknownKeys(doc, EGRESS_KEYS, what);
  if (doc.unmatched !== undefined && doc.unmatched !== "deny") {
    throw new GapCompileError(
      "egress-unmatched",
      `${what} sets unmatched to ${doc.unmatched}. A destination with no route is always denied.`,
    );
  }
  if (!Array.isArray(doc.routes) || doc.routes.length === 0) {
    throw new GapCompileError("missing-field", `${what} has no route`);
  }
  const seen = new Set();
  const routes = doc.routes.map((route, i) => {
    const routeWhat = `${what} route ${route?.name ?? i + 1}`;
    refuseUnknownKeys(route, ROUTE_KEYS, routeWhat);
    const name = requireString(route.name, `the name of ${routeWhat}`);
    if (seen.has(name)) {
      throw new GapCompileError("duplicate-name", `${what} holds two routes named ${name}`);
    }
    seen.add(name);
    if (route.scheme !== "http" && route.scheme !== "https") {
      throw new GapCompileError("egress-route", `${routeWhat} needs the scheme http or https`);
    }
    const host = requireString(route.host, `the host of ${routeWhat}`);
    const numericEnd = /^[0-9]+$/.test(host.split(".").pop() ?? "");
    if ((!HOST_RE.test(host) || numericEnd) && !HOST_VARIABLE_RE.test(host)) {
      throw new GapCompileError(
        "egress-route",
        `${routeWhat} needs a lower case host name, a wildcard under one domain or one variable. An address is not a host name.`,
      );
    }
    if (!Number.isInteger(route.port) || route.port < 1 || route.port > 65535) {
      throw new GapCompileError("egress-route", `${routeWhat} needs a port from 1 to 65535`);
    }
    if (route.decision !== "allow" && route.decision !== "deny") {
      throw new GapCompileError("egress-route", `${routeWhat} needs the decision allow or deny`);
    }
    return { name, scheme: route.scheme, host, port: route.port, decision: route.decision };
  });
  return { name: doc.name, unmatched: "deny", routes };
}

function normalizeToolset(doc) {
  const what = `toolset ${doc.name}`;
  refuseUnknownKeys(doc, TOOLSET_KEYS, what);
  if (!Array.isArray(doc.programs) || doc.programs.length === 0) {
    throw new GapCompileError("missing-field", `${what} has no program`);
  }
  const names = new Set();
  const paths = new Set();
  const programs = doc.programs.map((program, i) => {
    const programWhat = `${what} program ${program?.name ?? i + 1}`;
    refuseUnknownKeys(program, PROGRAM_KEYS, programWhat);
    const name = requireString(program.name, `the name of ${programWhat}`);
    if (!PROGRAM_NAME_RE.test(name)) {
      throw new GapCompileError("toolset-program", `${programWhat} has a name that is not a plain program name`);
    }
    const source = requireString(program.source, `the source of ${programWhat}`);
    const path = program.path === undefined ? `/usr/bin/${name}` : requireString(program.path, `the path of ${programWhat}`);
    for (const [label, value] of [["source", source], ["path", path]]) {
      if (!value.startsWith("/") || value.split("/").includes("..")) {
        throw new GapCompileError("toolset-program", `the ${label} of ${programWhat} must be an absolute path with no parent step`);
      }
    }
    if (names.has(name)) {
      throw new GapCompileError("duplicate-name", `${what} holds two programs named ${name}`);
    }
    if (paths.has(path)) {
      throw new GapCompileError("duplicate-name", `${what} places two programs at ${path}`);
    }
    names.add(name);
    paths.add(path);
    return { name, source, path };
  });
  const treeNames = new Set();
  const treePaths = [];
  const trees = (doc.trees ?? []).map((tree, i) => {
    const treeWhat = `${what} tree ${tree?.name ?? i + 1}`;
    refuseUnknownKeys(tree, TREE_KEYS, treeWhat);
    const name = requireString(tree.name, `the name of ${treeWhat}`);
    if (!NAME_RE.test(name)) {
      throw new GapCompileError("toolset-tree", `${treeWhat} has no plain lower case name`);
    }
    const source = requireString(tree.source, `the source of ${treeWhat}`);
    const path = requireString(tree.path, `the path of ${treeWhat}`);
    const steps = (value) => value.split("/").some((part) => part === ".." || part === ".");
    if (!TREE_SOURCE_RE.test(source) || steps(source) || source.endsWith("/")) {
      throw new GapCompileError(
        "toolset-tree",
        `the source of ${treeWhat} must be an absolute folder path or start with one variable, with no parent step`,
      );
    }
    const inRoot = TREE_ROOTS.some((root) => path === root || path.startsWith(`${root}/`));
    if (!path.startsWith("/") || steps(path) || path.endsWith("/") || path.includes("//") || !inRoot || TREE_ROOTS.includes(path)) {
      throw new GapCompileError(
        "toolset-tree",
        `the path of ${treeWhat} must be a folder below /usr or a library folder of the root, in plain form`,
      );
    }
    let bin = null;
    if (tree.bin !== undefined && tree.bin !== null) {
      bin = requireString(tree.bin, `the bin folder of ${treeWhat}`);
      if (bin.startsWith("/") || steps(bin) || bin.endsWith("/") || bin.includes("//")) {
        throw new GapCompileError("toolset-tree", `the bin folder of ${treeWhat} must be a plain path inside the tree`);
      }
    }
    if (treeNames.has(name)) {
      throw new GapCompileError("duplicate-name", `${what} holds two trees named ${name}`);
    }
    for (const other of treePaths) {
      if (other === path || other.startsWith(`${path}/`) || path.startsWith(`${other}/`)) {
        throw new GapCompileError("toolset-tree", `${what} places the trees ${other} and ${path} inside each other`);
      }
    }
    for (const program of programs) {
      if (program.path === path || program.path.startsWith(`${path}/`)) {
        throw new GapCompileError(
          "toolset-tree",
          `${what} places the program ${program.name} inside the tree ${name}. The tree brings its own programs.`,
        );
      }
    }
    treeNames.add(name);
    treePaths.push(path);
    return { name, source, path, bin };
  });
  return { name: doc.name, programs, trees };
}

/**
 * Collect every CAW record of the reference policies, each kind by its name.
 * Two records of one kind with the same name are refused.
 * @param {string} [repoRoot]
 */
export function collectCawRecords(repoRoot) {
  const profiles = new Map();
  const mountPolicies = new Map();
  const egressPolicies = new Map();
  const toolsets = new Map();
  const add = (map, name, value, kind, path) => {
    if (typeof name !== "string" || !NAME_RE.test(name)) {
      throw new GapCompileError("record-name", `a record of the kind ${kind} in ${basename(path)} has no plain lower case name`);
    }
    if (map.has(name)) {
      throw new GapCompileError("duplicate-name", `two records of the kind ${kind} are named ${name}`);
    }
    map.set(name, value);
  };
  for (const path of listGapReferencePolicies(repoRoot)) {
    const { instruction, runtime } = parseGapFile(path);
    for (const doc of runtime) {
      if (doc.kind === "aep.caw.profile") {
        const address = instruction ? `${instruction.address.domain}/${instruction.address.id}` : null;
        add(profiles, doc.profile_id, { doc, address }, doc.kind, path);
      } else if (doc.kind === "aep.caw.mount_policy") {
        add(mountPolicies, doc.name, doc, doc.kind, path);
      } else if (doc.kind === "aep.caw.egress_policy") {
        add(egressPolicies, doc.name, doc, doc.kind, path);
      } else if (doc.kind === "aep.caw.toolset") {
        add(toolsets, doc.name, doc, doc.kind, path);
      }
    }
  }
  return { profiles, mountPolicies, egressPolicies, toolsets };
}

function resolveFromRecords(profileId, records) {
  const hit = records.profiles.get(profileId);
  if (!hit) {
    throw new GapCompileError("unknown-profile", `no CAW profile is named ${profileId}`);
  }
  const { doc, address } = hit;
  const what = `profile ${profileId}`;
  refuseUnknownKeys(doc, PROFILE_KEYS, what);
  if (doc.enforcement_tier !== CAW_TIER_GVISOR) {
    throw new GapCompileError(
      "tier",
      `${what} has the tier ${doc.enforcement_tier ?? "none"}. The CAW runs only profiles of the tier ${CAW_TIER_GVISOR}.`,
    );
  }
  for (const field of ["llm_proxy", "compiled_runtime"]) {
    if (typeof doc[field] !== "boolean") {
      throw new GapCompileError("missing-field", `${what} must set ${field} to true or false`);
    }
  }
  const policyOf = (name, use) => {
    const policyDoc = records.mountPolicies.get(requireString(name, `the ${use} of ${what}`));
    if (!policyDoc) {
      throw new GapCompileError("unknown-policy", `${what} names the mount policy ${name}, which no reference policy defines`);
    }
    return normalizePolicy(policyDoc, `mount policy ${name}`);
  };
  if (!Array.isArray(doc.mounts) || doc.mounts.length === 0) {
    throw new GapCompileError("missing-field", `${what} has no mount`);
  }
  const mounts = doc.mounts.map((mount, i) => {
    refuseUnknownKeys(mount, MOUNT_KEYS, `mount ${i + 1} of ${what}`);
    return {
      path: requireString(mount.path, `the path of mount ${i + 1} of ${what}`),
      policy: policyOf(mount.policy, `policy of mount ${i + 1}`),
    };
  });
  if (doc.toolset === undefined || doc.toolset === null) {
    throw new GapCompileError("no-toolset", `${what} names no toolset. A sandbox with no program runs nothing.`);
  }
  const toolsetDoc = records.toolsets.get(requireString(doc.toolset, `the toolset of ${what}`));
  if (!toolsetDoc) {
    throw new GapCompileError("unknown-toolset", `${what} names the toolset ${doc.toolset}, which no reference policy defines`);
  }
  let egress = null;
  if (doc.egress_policy !== undefined && doc.egress_policy !== null) {
    const egressDoc = records.egressPolicies.get(requireString(doc.egress_policy, `the egress policy of ${what}`));
    if (!egressDoc) {
      throw new GapCompileError("unknown-egress-policy", `${what} names the egress policy ${doc.egress_policy}, which no reference policy defines`);
    }
    egress = normalizeEgressPolicy(egressDoc);
  }
  if (doc.llm_proxy && !egress) {
    throw new GapCompileError(
      "llm-proxy-without-route",
      `${what} sets llm_proxy to true and names no egress policy. The route to the model gateway must be written down.`,
    );
  }
  const record = {
    record: CAW_RESOLVED_RECORD,
    version: CAW_RESOLVED_VERSION,
    profile_id: profileId,
    gap_address: address,
    enforcement_tier: CAW_TIER_GVISOR,
    llm_proxy: doc.llm_proxy,
    compiled_runtime: doc.compiled_runtime,
    base_policy: policyOf(doc.base_policy, "base policy"),
    mounts,
    egress_policy: egress,
    toolset: normalizeToolset(toolsetDoc),
  };
  return { ...record, digest: cawRecordDigest(record) };
}

/**
 * Resolve one CAW profile of the tier gvisor into its record: the profile with its
 * mount policies, egress policy and toolset in one value with a sha256 digest. The
 * record is the only policy input of the CAW. Variables such as PROJECT_ROOT are
 * kept as written. The CAW fills them at session create.
 * @param {string} profileId
 * @param {string} [repoRoot]
 */
export function resolveCawProfile(profileId, repoRoot) {
  return resolveFromRecords(profileId, collectCawRecords(repoRoot));
}

/**
 * Write the resolved record of every profile of the tier gvisor to
 * <dataDir>/caw-framework/profiles/<profile>.json. A profile of another tier is
 * listed as skipped, because the CAW does not run it. One profile that cannot be
 * resolved refuses the whole call and nothing is written.
 * @param {string} dataDir
 * @param {string} [repoRoot]
 */
export function materializeCawProfilesFromGap(dataDir, repoRoot) {
  const records = collectCawRecords(repoRoot);
  const resolved = [];
  const skipped = [];
  for (const [profileId, { doc }] of [...records.profiles].sort(([a], [b]) => a.localeCompare(b))) {
    if (doc.enforcement_tier !== CAW_TIER_GVISOR) {
      skipped.push({ profile_id: profileId, enforcement_tier: doc.enforcement_tier ?? "none" });
      continue;
    }
    resolved.push(resolveFromRecords(profileId, records));
  }
  const profilesDir = join(dataDir, "caw-framework", "profiles");
  mkdirSync(profilesDir, { recursive: true });
  const written = resolved.map((record) => {
    const path = join(profilesDir, `${record.profile_id}.json`);
    writeFileSync(path, `${canonicalJson(record)}\n`, "utf8");
    return { profile_id: record.profile_id, path, digest: record.digest };
  });
  return { profilesDir, profiles: written, skipped };
}

/**
 * Synthesize task-manifest-v1 from GAP template + request fields.
 * @param {object} req
 * @param {string} [repoRoot]
 */
export function synthesizeTaskManifestFromGap(req, repoRoot) {
  const root = repoRoot ?? join(GAP_ROOT, "../..");
  const templatePath = join(root, "AEP-Components/gap/policies/reference/task-manifest-v1.gap");
  if (!existsSync(templatePath)) {
    throw new Error("missing task-manifest-v1.gap");
  }
  const { runtime } = parseGapFile(templatePath);
  const tmpl = runtime.find((r) => r.kind === "aep.task_manifest.template");
  if (!tmpl) throw new Error("task-manifest-v1.gap missing aep.task_manifest.template document");

  const now = Math.floor(Date.now() / 1000);
  const agentId = req.agent_id ?? "agent-default";
  const sessionId = req.session_id ?? "";
  const id = req.id ?? `TM-${agentId}-${now}`;

  return {
    manifest_version: "1",
    id,
    agent_id: agentId,
    session_id: sessionId || undefined,
    intent: {
      summary: req.intent_summary ?? req.intent ?? "",
      allowed_operations: req.allowed_operations ?? req.operations ?? ["lattice:cross"],
      caw_profile: req.caw_profile ?? tmpl.defaults?.caw_profile ?? "agent-sandbox",
      gap_address: req.gap_address ?? tmpl.defaults?.gap_address ?? "dev.aep.caw/agent-sandbox.v1",
      coding_governance: req.coding_governance ?? undefined,
    },
    mcp: req.mcp ?? tmpl.defaults?.mcp,
    provisional: req.provisional ?? false,
    synthesized_by: "gap_constrained",
    created_at_unix: now,
  };
}

/**
 * Validate plan materialization fields against GAP implementation-plan template.
 * @param {object} plan
 * @param {string} [repoRoot]
 */
export function validatePlanAgainstGapTemplate(plan, repoRoot) {
  const root = repoRoot ?? join(GAP_ROOT, "../..");
  const templatePath = join(root, "AEP-Components/gap/policies/reference/implementation-plan-v1.gap");
  if (!existsSync(templatePath)) return { valid: true, warnings: [] };
  const { runtime } = parseGapFile(templatePath);
  const tmpl = runtime.find((r) => r.kind === "aep.implementation_plan.template");
  const warnings = [];
  if (!plan.plan_version) warnings.push("plan_version required");
  if (!plan.policy_overrides?.gap?.enabled && tmpl?.require_gap !== false) {
    warnings.push("GAP-centric plans should set policy_overrides.gap.enabled");
  }
  return { valid: warnings.length === 0, warnings };
}

/**
 * Validate a relative path inside a workspace document (no traversal or absolute root).
 * @param {unknown} p
 * @returns {boolean}
 */
function isSafeWorkspaceRelPath(p) {
  if (typeof p !== "string" || p.length === 0 || p.startsWith("/") || p.includes("\\")) return false;
  const parts = p.split("/");
  return parts.every((seg) => seg.length > 0 && seg !== "." && seg !== "..");
}

/**
 * Validate an aep.workspace.topology runtime GAP document (DENY on miss).
 * @param {Record<string, unknown>} doc
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateWorkspaceTopologyDoc(doc) {
  const errors = [];
  if (!doc || typeof doc !== "object") return { valid: false, errors: ["topology document must be an object"] };
  for (const k of Object.keys(doc)) {
    if (!WORKSPACE_TOPOLOGY_KEYS.has(k)) errors.push(`unknown topology key: ${k}`);
  }
  if (doc.kind !== "aep.workspace.topology") errors.push("kind must be aep.workspace.topology");
  if (doc.schema_id !== "aep.workspace.topology.v1") errors.push("schema_id must be aep.workspace.topology.v1");
  for (const req of ["base_node_data", "dock_socket", "ede_operator_conf", "caw_config", "ledger_dir"]) {
    if (typeof doc[req] !== "string" || doc[req].trim().length === 0) {
      errors.push(`${req} must be a non-empty string`);
    }
  }
  if (!Array.isArray(doc.workspaces) || doc.workspaces.length === 0) {
    errors.push("workspaces must be a non-empty list of relative manifest paths");
  } else {
    for (const w of doc.workspaces) {
      if (!isSafeWorkspaceRelPath(w)) errors.push(`invalid workspace manifest path: ${String(w)}`);
    }
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Validate an aep.workspace.definition runtime GAP document (DENY on miss).
 * @param {Record<string, unknown>} doc
 * @param {Set<string> | string[] | null} [knownProfiles]
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateWorkspaceDefinitionDoc(doc, knownProfiles = null) {
  const errors = [];
  if (!doc || typeof doc !== "object") return { valid: false, errors: ["workspace document must be an object"] };
  const profileSet = knownProfiles ? new Set(knownProfiles) : null;
  for (const k of Object.keys(doc)) {
    if (!WORKSPACE_DEF_KEYS.has(k)) errors.push(`unknown workspace key: ${k}`);
  }
  if (doc.kind !== "aep.workspace.definition") errors.push("kind must be aep.workspace.definition");
  if (doc.schema_id !== "aep.workspace.v1") errors.push("schema_id must be aep.workspace.v1");
  if (typeof doc.workspace_id !== "string" || !WORKSPACE_ID_RE.test(doc.workspace_id)) {
    errors.push(`invalid workspace_id: ${String(doc.workspace_id)}`);
  }
  if (typeof doc.role !== "string" || doc.role.trim().length === 0) {
    errors.push("role must be a non-empty string");
  }
  if (!Array.isArray(doc.repositories) || doc.repositories.length === 0) {
    errors.push("repositories must be a non-empty list");
  } else {
    for (const r of doc.repositories) {
      if (typeof r !== "string" || !WORKSPACE_REPO_RE.test(r) || r.includes("..") || r.endsWith(".git")) {
        errors.push(`invalid repository identifier: ${String(r)}`);
      }
    }
  }
  if (!doc.lanes || typeof doc.lanes !== "object" || Array.isArray(doc.lanes) || Object.keys(doc.lanes).length === 0) {
    errors.push("lanes must be a non-empty map");
  } else {
    for (const [laneName, lane] of Object.entries(doc.lanes)) {
      if (!WORKSPACE_ID_RE.test(laneName)) errors.push(`invalid lane name: ${laneName}`);
      if (!lane || typeof lane !== "object" || Array.isArray(lane)) {
        errors.push(`lane ${laneName} must be an object`);
        continue;
      }
      for (const lk of Object.keys(lane)) {
        if (!WORKSPACE_LANE_KEYS.has(lk)) errors.push(`lane ${laneName} has unknown key: ${lk}`);
      }
      if (typeof lane.caw_profile !== "string" || lane.caw_profile.trim().length === 0) {
        errors.push(`lane ${laneName} requires caw_profile`);
      } else if (profileSet && !profileSet.has(lane.caw_profile)) {
        errors.push(`lane ${laneName} references unknown caw_profile: ${lane.caw_profile}`);
      }
      if (!Array.isArray(lane.allowed_ede_verbs) || lane.allowed_ede_verbs.length === 0) {
        errors.push(`lane ${laneName} requires non-empty allowed_ede_verbs`);
      } else {
        for (const v of lane.allowed_ede_verbs) {
          if (typeof v !== "string" || !WORKSPACE_EDE_VERBS.has(v)) {
            errors.push(`lane ${laneName} has invalid EDE verb: ${String(v)}`);
          }
        }
      }
      if (laneName === "release" && lane.require_clean_scan === false) {
        errors.push("release lane cannot disable require_clean_scan");
      }
      if (lane.verify_commands !== undefined) {
        if (!Array.isArray(lane.verify_commands) || lane.verify_commands.some((c) => typeof c !== "string" || c.trim().length === 0)) {
          errors.push(`lane ${laneName} verify_commands must be a list of non-empty strings`);
        }
      }
      if (lane.time_limit_secs !== undefined && (!Number.isInteger(lane.time_limit_secs) || lane.time_limit_secs <= 0)) {
        errors.push(`lane ${laneName} time_limit_secs must be a positive integer`);
      }
    }
  }
  if (!isSafeWorkspaceRelPath(doc.wrap_coverage)) {
    errors.push(`invalid wrap_coverage path: ${String(doc.wrap_coverage)}`);
  }
  if (Array.isArray(doc.policies)) {
    for (const pol of doc.policies) {
      if (!isSafeWorkspaceRelPath(pol)) errors.push(`invalid policy path: ${String(pol)}`);
    }
  }
  if (doc.machine_requirements !== undefined) {
    if (!isObject(doc.machine_requirements)) {
      errors.push("machine_requirements must be an object");
    } else {
      const reqKeys = Object.keys(doc.machine_requirements);
      if (reqKeys.length === 0) {
        errors.push(
          "machine_requirements must declare at least one threshold (min_free_disk_gb, min_ram_gb or min_cpu_cores)",
        );
      }
      for (const mk of reqKeys) {
        if (!WORKSPACE_MACHINE_REQ_KEYS.has(mk)) {
          errors.push(`machine_requirements has unknown key: ${mk}`);
          continue;
        }
        const val = doc.machine_requirements[mk];
        if (
          typeof val !== "number"
          || !Number.isInteger(val)
          || !Number.isSafeInteger(val)
          || val <= 0
        ) {
          errors.push(`machine_requirements.${mk} must be a positive integer`);
        }
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Load the pinned GAP meta-schema v1.3 keys so JS validation stays synced with schemas/gap-meta-schema-v1.3.json.
 */
let _v13SchemaCache = null;
function loadV13Schema() {
  if (_v13SchemaCache === null) {
    _v13SchemaCache = JSON.parse(
      readFileSync(join(GAP_ROOT, "schemas/gap-meta-schema-v1.3.json"), "utf8"),
    );
  }
  return _v13SchemaCache;
}

const GAP_V13_COMPOSITION_TYPES = new Set([
  "atomic",
  "sequence",
  "conditional",
  "loop",
  "parallel",
  "abstraction",
]);

const GAP_V13_ACTION_TYPES = new Set([
  "template",
  "structured",
  "code",
  "reference",
  "pipeline",
]);

/**
 * Validate a GAP v1.3 instruction document against the pinned v1.3 meta-schema closed keys,
 * required fields, weight range and composition self-cycle guard.
 * @param {unknown} doc
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateGapInstructionV13(doc) {
  const errors = [];
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return { valid: false, errors: ["GAP instruction must be an object"] };
  }
  const schema = loadV13Schema();
  const allowedTop = new Set(Object.keys(schema.properties ?? {}));
  const requiredTop = Array.isArray(schema.required) ? schema.required : [];
  const allowedMeta = new Set(Object.keys(schema.$defs?.Metadata?.properties ?? {}));
  const requiredMeta = Array.isArray(schema.$defs?.Metadata?.required)
    ? schema.$defs.Metadata.required
    : [];

  for (const key of Object.keys(doc)) {
    if (!allowedTop.has(key)) errors.push(`unknown top-level property '${key}'`);
  }
  for (const req of requiredTop) {
    if (!Object.prototype.hasOwnProperty.call(doc, req)) {
      errors.push(`missing required field '${req}'`);
    }
  }
  let selfAddr = "";
  if (doc.address && typeof doc.address === "object" && !Array.isArray(doc.address)) {
    if (typeof doc.address.domain !== "string" || doc.address.domain.trim() === "") {
      errors.push("address.domain must be a non-empty string");
    }
    if (typeof doc.address.id !== "string" || doc.address.id.trim() === "") {
      errors.push("address.id must be a non-empty string");
    }
    if (typeof doc.address.domain === "string" && typeof doc.address.id === "string") {
      selfAddr = `${doc.address.domain}/${doc.address.id}`;
    }
  }
  if (typeof doc.weight !== "number" || Number.isNaN(doc.weight) || doc.weight < 0 || doc.weight > 1) {
    errors.push("weight must be a number in [0, 1]");
  }
  if (doc.action && typeof doc.action === "object" && !Array.isArray(doc.action)) {
    if (!GAP_V13_ACTION_TYPES.has(doc.action.type)) {
      errors.push(`invalid action.type '${String(doc.action.type)}'`);
    }
  }
  if (doc.composition && typeof doc.composition === "object" && !Array.isArray(doc.composition)) {
    const compType = doc.composition.type;
    if (!GAP_V13_COMPOSITION_TYPES.has(compType)) {
      errors.push(`invalid composition.type '${String(compType)}'`);
    } else if (Array.isArray(doc.composition.steps)) {
      for (const [idx, step] of doc.composition.steps.entries()) {
        if (!step || typeof step !== "object" || typeof step.domain !== "string" || typeof step.id !== "string") {
          errors.push(`composition.steps[${idx}] must be an address object {domain, id}`);
        } else if (`${step.domain}/${step.id}` === selfAddr && compType !== "loop") {
          errors.push(`composition.steps[${idx}] contains forbidden self-reference '${selfAddr}'`);
        }
      }
    }
  }
  if (doc.metadata && typeof doc.metadata === "object" && !Array.isArray(doc.metadata)) {
    for (const req of requiredMeta) {
      if (typeof doc.metadata[req] !== "string" || doc.metadata[req].trim() === "") {
        errors.push(`metadata.${req} is required`);
      }
    }
    for (const key of Object.keys(doc.metadata)) {
      if (!allowedMeta.has(key)) errors.push(`undeclared metadata property '${key}'`);
    }
  }
  if (doc.extensions !== undefined) {
    if (!doc.extensions || typeof doc.extensions !== "object" || Array.isArray(doc.extensions)) {
      errors.push("extensions must be an object");
    } else {
      for (const [host, val] of Object.entries(doc.extensions)) {
        if (!/^[a-z][a-z0-9_]*$/.test(host)) errors.push(`invalid extensions host key '${host}'`);
        if (!val || typeof val !== "object" || Array.isArray(val)) {
          errors.push(`extensions.${host} must be an object`);
        }
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Validate one autonomous operator workflow runtime policy document (`aep.ux.*`).
 * Enforces closed keys, DENY on miss invariants and hard ceilings so tampered or
 * weakened envelopes are rejected at compile time.
 * @param {unknown} doc
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateUxWorkflowPolicy(doc) {
  const errors = [];
  if (!isObject(doc) || typeof doc.kind !== "string") {
    return { valid: false, errors: ["UX workflow policy document must be an object with kind"] };
  }
  const kind = doc.kind;
  const checkClosedKeys = (allowed, label) => {
    for (const k of Object.keys(doc)) {
      if (!allowed.has(k)) errors.push(`${label} has unknown key '${k}'`);
    }
    if (typeof doc.name !== "string" || !NAME_RE.test(doc.name)) {
      errors.push(`${label} requires a lowercase plain name`);
    }
  };
  if (kind === "aep.ux.routine_policy") {
    checkClosedKeys(UX_ROUTINE_POLICY_KEYS, kind);
    if (doc.enforcement_tier !== CAW_TIER_GVISOR) {
      errors.push(`${kind}.enforcement_tier must be 'gvisor'`);
    }
    if (doc.require_intent_signature !== true) {
      errors.push(`${kind}.require_intent_signature must be true`);
    }
    if (doc.require_caw_isolation !== true) {
      errors.push(`${kind}.require_caw_isolation must be true`);
    }
    if (doc.require_ede_draft_output !== true) {
      errors.push(`${kind}.require_ede_draft_output must be true`);
    }
    if (doc.on_budget_exceeded !== "deny") {
      errors.push(`${kind}.on_budget_exceeded must be 'deny'`);
    }
    if (doc.on_missing_permission !== "deny") {
      errors.push(`${kind}.on_missing_permission must be 'deny'`);
    }
    if (doc.max_budget_micro_usd !== undefined) {
      if (
        typeof doc.max_budget_micro_usd !== "number"
        || !Number.isInteger(doc.max_budget_micro_usd)
        || doc.max_budget_micro_usd <= 0
        || doc.max_budget_micro_usd > UX_ROUTINE_BUDGET_CEILING_MICRO_USD
      ) {
        errors.push(
          `${kind}.max_budget_micro_usd must be a positive integer <= ${UX_ROUTINE_BUDGET_CEILING_MICRO_USD}`,
        );
      }
    }
  } else if (kind === "aep.ux.quarantine_policy") {
    checkClosedKeys(UX_QUARANTINE_POLICY_KEYS, kind);
    if (doc.default_execution_decision !== "deny") {
      errors.push(`${kind}.default_execution_decision must be 'deny'`);
    }
    if (doc.promote_requires_operator_intent_signature !== true) {
      errors.push(`${kind}.promote_requires_operator_intent_signature must be true`);
    }
    if (doc.digest_mismatch_action !== "re_quarantine_and_deny") {
      errors.push(`${kind}.digest_mismatch_action must be 're_quarantine_and_deny'`);
    }
    if (doc.reject_action !== "purge_and_record_evidence") {
      errors.push(`${kind}.reject_action must be 'purge_and_record_evidence'`);
    }
  } else if (kind === "aep.ux.rollback_policy") {
    checkClosedKeys(UX_ROLLBACK_POLICY_KEYS, kind);
    if (doc.require_ledger_chain_valid !== true) {
      errors.push(`${kind}.require_ledger_chain_valid must be true`);
    }
    if (doc.refuse_on_unverified_host_drift !== true) {
      errors.push(`${kind}.refuse_on_unverified_host_drift must be true`);
    }
    if (doc.append_rollback_evidence_receipt !== true) {
      errors.push(`${kind}.append_rollback_evidence_receipt must be true`);
    }
    if (doc.rewrite_prior_ledger_entries !== false) {
      errors.push(`${kind}.rewrite_prior_ledger_entries must be false`);
    }
  } else if (kind === "aep.ux.mount_and_secret_policy") {
    checkClosedKeys(UX_MOUNT_SECRET_POLICY_KEYS, kind);
    if (doc.inject_hidden_dotfiles !== false) {
      errors.push(`${kind}.inject_hidden_dotfiles must be false`);
    }
    if (doc.block_symlink_escape !== true) {
      errors.push(`${kind}.block_symlink_escape must be true`);
    }
    if (doc.block_parent_traversal !== true) {
      errors.push(`${kind}.block_parent_traversal must be true`);
    }
    if (doc.secret_handle_prefix !== "cap:secret:") {
      errors.push(`${kind}.secret_handle_prefix must be 'cap:secret:'`);
    }
    if (doc.expose_raw_secret_to_agent_prompt !== false) {
      errors.push(`${kind}.expose_raw_secret_to_agent_prompt must be false`);
    }
  } else if (kind === "aep.ux.mobile_pair_policy") {
    checkClosedKeys(UX_MOBILE_PAIR_POLICY_KEYS, kind);
    if (
      typeof doc.challenge_ttl_secs !== "number"
      || !Number.isInteger(doc.challenge_ttl_secs)
      || doc.challenge_ttl_secs <= 0
      || doc.challenge_ttl_secs > UX_MOBILE_MAX_CHALLENGE_TTL_SECS
    ) {
      errors.push(
        `${kind}.challenge_ttl_secs must be an integer in 1..=${UX_MOBILE_MAX_CHALLENGE_TTL_SECS}`,
      );
    }
    if (doc.single_use_challenge !== true) {
      errors.push(`${kind}.single_use_challenge must be true`);
    }
    if (doc.allow_cloud_relay !== false) {
      errors.push(`${kind}.allow_cloud_relay must be false`);
    }
    if (!Array.isArray(doc.transport) || doc.transport.length === 0) {
      errors.push(`${kind}.transport must be a non-empty list`);
    } else {
      for (const t of doc.transport) {
        if (typeof t !== "string" || !UX_ALLOWED_MOBILE_TRANSPORTS.has(t)) {
          errors.push(`${kind}.transport holds unsupported transport '${String(t)}'`);
        }
      }
    }
    if (!Array.isArray(doc.scoped_mobile_actions) || doc.scoped_mobile_actions.length === 0) {
      errors.push(`${kind}.scoped_mobile_actions must be a non-empty list`);
    } else {
      for (const a of doc.scoped_mobile_actions) {
        if (typeof a !== "string" || !UX_ALLOWED_MOBILE_ACTIONS.has(a)) {
          errors.push(`${kind}.scoped_mobile_actions holds unsupported action '${String(a)}'`);
        }
      }
    }
  } else {
    errors.push(`unsupported UX workflow policy kind '${kind}'`);
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Compile all five canonical AEP 2.9 autonomous operator workflow policies from
 * `AEP-Components/gap/policies/reference/`.
 * @param {string} [repoRoot]
 */
export function compileUxWorkflowPoliciesFromGap(repoRoot) {
  const compiled = {};
  for (const path of listGapReferencePolicies(repoRoot)) {
    const parsed = parseGapFile(path);
    const uxDocs = parsed.runtime.filter((r) => typeof r.kind === "string" && r.kind.startsWith("aep.ux."));
    if (uxDocs.length === 0) continue;
    if (!parsed.instruction) {
      throw new GapCompileError("missing-instruction", `${path} lacks a GAP v1.3 instruction document`);
    }
    const instRes = validateGapInstructionV13(parsed.instruction);
    if (!instRes.valid) {
      throw new GapCompileError("invalid-instruction", `${path}: ${instRes.errors.join("; ")}`);
    }
    const perms = parsed.instruction.metadata?.agent_permission;
    if (!Array.isArray(perms) || perms.length === 0) {
      throw new GapCompileError("missing-permission", `${path}: metadata.agent_permission must be non-empty`);
    }
    for (const policy of uxDocs) {
      const polRes = validateUxWorkflowPolicy(policy);
      if (!polRes.valid) {
        throw new GapCompileError("invalid-ux-policy", `${path}: ${polRes.errors.join("; ")}`);
      }
      const address = `${parsed.instruction.address.domain}/${parsed.instruction.address.id}`;
      const record = {
        address,
        kind: policy.kind,
        name: policy.name,
        wrap: parsed.instruction.metadata.wrap ?? null,
        agent_permission: perms,
        policy,
      };
      compiled[policy.kind] = { ...record, digest: cawRecordDigest(record) };
    }
  }
  return compiled;
}

/**
 * Parse and validate a `.gap` file against GAP meta-schema v1.3.
 * @param {string} filePath
 */
export function validateGapFile(filePath) {
  const parsed = parseGapFile(filePath);
  if (!parsed.instruction) {
    return { valid: false, path: filePath, errors: ["no GAP instruction document found"] };
  }
  const res = validateGapInstructionV13(parsed.instruction);
  const errors = [...res.errors];
  for (const doc of parsed.runtime) {
    if (typeof doc.kind === "string" && doc.kind.startsWith("aep.ux.")) {
      const perms = parsed.instruction.metadata?.agent_permission;
      if (!Array.isArray(perms) || perms.length === 0) {
        errors.push("UX workflow policy requires non-empty metadata.agent_permission");
      }
      const uxRes = validateUxWorkflowPolicy(doc);
      errors.push(...uxRes.errors);
    }
  }
  return {
    valid: errors.length === 0,
    errors,
    path: filePath,
    address: `${parsed.instruction.address.domain}/${parsed.instruction.address.id}`,
  };
}

/**
 * List GAP CAW profiles for registry/API.
 * @param {string} [repoRoot]
 */
export function listGapCawProfiles(repoRoot) {
  return Object.entries(compileMountProfilesFromGap(repoRoot)).map(([name, p]) => ({
    name,
    base_policy: p.base_policy,
    mounts: p.mounts,
    gap_address: p.gap_address,
    enforcement_tier: p.enforcement_tier,
    egress_policy: p.egress_policy,
    toolset: p.toolset,
    llm_proxy: p.llm_proxy,
    compiled_runtime: p.compiled_runtime,
  }));
}

function isMain(importMetaUrl) {
  const entry = process.argv[1] ?? "";
  if (entry === "") return false;
  return importMetaUrl.endsWith(entry) || entry.endsWith("gap-compile.mjs");
}

if (isMain(import.meta.url)) {
  const args = process.argv.slice(2);
  const repoRoot = join(GAP_ROOT, "../..");
  if (args.includes("--list-profiles")) {
    console.log(JSON.stringify(listGapCawProfiles(repoRoot), null, 2));
    process.exit(0);
  }
  try {
    if (args[0] === "--resolve" && args[1]) {
      console.log(JSON.stringify(resolveCawProfile(args[1], repoRoot), null, 2));
      process.exit(0);
    }
    if (args[0] === "--validate" && args[1]) {
      const res = validateGapFile(args[1]);
      console.log(JSON.stringify(res, null, 2));
      process.exit(res.valid ? 0 : 1);
    }
    if (args[0] === "--materialize" && args[1]) {
      console.log(JSON.stringify(materializeCawProfilesFromGap(args[1], repoRoot), null, 2));
      process.exit(0);
    }
    if (args[0] === "--compile-ux-policies") {
      console.log(JSON.stringify(compileUxWorkflowPoliciesFromGap(repoRoot), null, 2));
      process.exit(0);
    }
  } catch (err) {
    if (err instanceof GapCompileError) {
      console.error(`gap-compile: ${err.code}: ${err.message}`);
      process.exit(2);
    }
    throw err;
  }
  console.error("Usage: gap-compile.mjs --list-profiles | --resolve <profile> | --validate <path> | --materialize <AEP_DATA> | --compile-ux-policies");
  process.exit(1);
}