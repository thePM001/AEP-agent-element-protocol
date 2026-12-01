#!/usr/bin/env node
/**
 * Container and host path resolution for AEP 2.9.
 */

import { homedir } from "node:os";
import { join } from "node:path";

export function expandHome(p) {
  if (p === "~") return homedir();
  return p.startsWith("~/") ? join(homedir(), p.slice(2)) : p;
}

export function resolveAepData() {
  return process.env.AEP_DATA || join(homedir(), ".aep");
}

export function resolveSocketBase(dataDir) {
  return process.env.AEP_SOCKET_BASE || join(dataDir, "sockets");
}

export function resolveBinary(name = "aep-base-node") {
  // Generic key (AEP_<NAME>_BIN) keeps precedence when explicitly set;
  // deduplicated AEP_<SHORT>_BIN avoids requiring the AEP_AEP_ double prefix.
  const genericKey = `AEP_${name.toUpperCase().replace(/-/g, "_")}_BIN`;
  if (process.env[genericKey]) return process.env[genericKey];
  const normalized = name.replace(/^aep-/i, "").toUpperCase().replace(/-/g, "_");
  const cleanKey = `AEP_${normalized}_BIN`;
  if (process.env[cleanKey]) return process.env[cleanKey];
  if (name === "aep-lattice-log" && process.env.AEP_LATTICE_LOG_CLI) {
    return process.env.AEP_LATTICE_LOG_CLI;
  }
  return `/usr/local/bin/${name}`;
}

export function defaultPaths() {
  const dataDir = resolveAepData();
  return {
    dataDir,
    configPath: join(dataDir, "base-node.json"),
    envPath: join(dataDir, "lattice-channel.env"),
    activationPath: join(dataDir, "activation.json"),
    latticeDb: join(dataDir, "action-lattice.db"),
    socketBase: resolveSocketBase(dataDir),
    baseNodeBin: resolveBinary("aep-base-node"),
    latticeLogBin: resolveBinary("aep-lattice-log"),
    memoryBin: resolveBinary("aep-lattice-memory"),
  };
}