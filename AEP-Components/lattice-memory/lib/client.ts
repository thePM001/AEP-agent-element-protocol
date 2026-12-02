import { spawnSync } from "node:child_process";

export interface LatticeMemoryClientOptions {
  readonly binaryPath: string;
  readonly storePath: string;
  readonly embeddingDim?: number;
  readonly capacity?: number;
  readonly durable?: boolean;
}

export interface WireRecordInput {
  readonly id: string;
  readonly element_id: string;
  readonly domain: string;
  readonly result: "accepted" | "rejected";
  readonly timestamp?: string | number;
  readonly shape: Record<string, unknown>;
  readonly embedding?: readonly number[];
  readonly labels?: Readonly<Record<string, string>>;
  readonly body?: unknown;
}

export interface WireSearchInput {
  readonly domain: string;
  readonly shape?: Record<string, unknown>;
  readonly embedding?: readonly number[];
  readonly limit?: number;
  readonly min_score?: number;
}

export interface WireConceptsInput {
  readonly domain: string;
  readonly limit?: number;
  readonly min_support?: number;
}

export class LatticeMemoryClient {
  private readonly opts: LatticeMemoryClientOptions;

  constructor(opts: LatticeMemoryClientOptions) {
    if (!opts.binaryPath) throw new Error("LatticeMemoryClient: binaryPath is required");
    if (!opts.storePath) throw new Error("LatticeMemoryClient: storePath is required");
    this.opts = opts;
  }

  private baseArgs(): string[] {
    const args = ["--store", this.opts.storePath];
    if (this.opts.embeddingDim !== undefined && this.opts.embeddingDim > 0) {
      args.push("--embedding-dim", String(this.opts.embeddingDim));
    }
    if (this.opts.capacity !== undefined && this.opts.capacity > 0) {
      args.push("--capacity", String(this.opts.capacity));
    }
    if (this.opts.durable) {
      args.push("--durable");
    }
    return args;
  }

  execJson(subcommand: string, payload?: unknown): unknown {
    const args = [...this.baseArgs(), subcommand];
    const input = payload !== undefined ? JSON.stringify(payload) : "";
    const res = spawnSync(this.opts.binaryPath, args, {
      input,
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
    });
    if (res.status !== 0 || res.error) {
      const detail =
        res.stderr?.trim() ||
        res.stdout?.trim() ||
        res.error?.message ||
        `aep-lattice-memory ${subcommand} failed`;
      throw new Error(detail);
    }
    const trimmed = (res.stdout ?? "").trim();
    return trimmed.length > 0 ? (JSON.parse(trimmed) as unknown) : null;
  }

  execBatchStdio(ops: readonly Record<string, unknown>[]): Record<string, unknown>[] {
    if (ops.length === 0) return [];
    const args = [...this.baseArgs(), "serve-stdio"];
    const input = `${ops.map((op) => JSON.stringify(op)).join("\n")}\n`;
    const res = spawnSync(this.opts.binaryPath, args, {
      input,
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
    });
    if (res.status !== 0 || res.error) {
      throw new Error(
        res.stderr?.trim() || res.error?.message || "aep-lattice-memory serve-stdio failed",
      );
    }
    return (res.stdout ?? "")
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
      .map((line) => JSON.parse(line) as Record<string, unknown>);
  }

  record(record: WireRecordInput): Record<string, unknown> {
    return this.execJson("record", record) as Record<string, unknown>;
  }

  search(query: WireSearchInput): Record<string, unknown>[] {
    return this.execJson("search", query) as Record<string, unknown>[];
  }

  concepts(query: WireConceptsInput): Record<string, unknown> {
    return this.execJson("concepts", query) as Record<string, unknown>;
  }

  helixAnchor(sessionId?: string): Record<string, unknown> {
    const req = sessionId !== undefined ? { session_id: sessionId } : {};
    return this.execJson("helix-anchor", req) as Record<string, unknown>;
  }

  health(): Record<string, unknown> {
    return this.execJson("health") as Record<string, unknown>;
  }

  verify(): Record<string, unknown> {
    return this.execJson("verify") as Record<string, unknown>;
  }
}
