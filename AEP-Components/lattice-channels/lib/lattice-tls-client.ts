/**
 * Pure-TypeScript in-process mTLS client for AEP 2.9 Lattice Channels (`node:tls`).
 * Zero child-process spawning and zero private keys in environment variables.
 * Supports automatic file-backed credential reload and server SPIFFE URI SAN pinning.
 */

import { readFileSync, statSync } from "node:fs";
import * as tls from "node:tls";
import type { PeerCertificate } from "node:tls";
import { expectedSpiffeUri, DEFAULT_TRUST_DOMAIN } from "../../identity/lib/agentmesh.js";

export interface LatticeTlsClientConfig {
  host: string;
  port: number;
  servername?: string;
  trustDomain?: string;
  certPem?: string;
  keyPem?: string;
  caPem?: string;
  certPath?: string;
  keyPath?: string;
  caPath?: string;
  timeoutMs?: number;
}

interface LoadedCredentials {
  cert: string;
  key: string;
  ca: string;
  stamp: string;
}

function fileStamp(path: string): string {
  const s = statSync(path);
  return `${s.ino}:${s.size}:${s.mtimeMs}`;
}

export function verifyServerSpiffeSan(
  cert: PeerCertificate,
  servername: string,
  trustDomain: string,
): Error | undefined {
  const expectedUri = expectedSpiffeUri(trustDomain, servername, true);
  const san = cert.subjectaltname ?? "";
  const entries = san.split(",").map((e) => e.trim());
  if (!entries.includes(`URI:${expectedUri}`)) {
    return new Error(
      `server certificate missing expected SPIFFE URI SAN '${expectedUri}' (got '${san}')`,
    );
  }
  return undefined;
}

export class LatticeTlsClient {
  private readonly cfg: LatticeTlsClientConfig;
  private cached: LoadedCredentials | null = null;

  constructor(cfg: LatticeTlsClientConfig) {
    this.cfg = cfg;
  }

  private loadCredentials(): { cert: string; key: string; ca: string } {
    if (this.cfg.certPem && this.cfg.keyPem && this.cfg.caPem) {
      return { cert: this.cfg.certPem, key: this.cfg.keyPem, ca: this.cfg.caPem };
    }
    if (!this.cfg.certPath || !this.cfg.keyPath || !this.cfg.caPath) {
      throw new Error("LatticeTlsClient requires either inline PEMs or certPath/keyPath/caPath");
    }
    const stamp = [
      fileStamp(this.cfg.certPath),
      fileStamp(this.cfg.keyPath),
      fileStamp(this.cfg.caPath),
    ].join("|");
    if (this.cached && this.cached.stamp === stamp) {
      return { cert: this.cached.cert, key: this.cached.key, ca: this.cached.ca };
    }
    const cert = readFileSync(this.cfg.certPath, "utf8");
    const key = readFileSync(this.cfg.keyPath, "utf8");
    const ca = readFileSync(this.cfg.caPath, "utf8");
    this.cached = { cert, key, ca, stamp };
    return { cert, key, ca };
  }

  /** Send one newline-delimited frame line over in-process mTLS and return the dock answer. */
  async sendLine(line: string, options: { collect?: boolean; timeoutMs?: number } = {}): Promise<string> {
    const creds = this.loadCredentials();
    const servername = this.cfg.servername ?? "aep-dock-server";
    const trustDomain = this.cfg.trustDomain ?? process.env.AEP_TRUST_DOMAIN ?? DEFAULT_TRUST_DOMAIN;
    const timeoutMs = options.timeoutMs ?? this.cfg.timeoutMs ?? 8000;
    const payload = line.endsWith("\n") ? line : `${line}\n`;
    const collect = options.collect === true;

    return new Promise<string>((resolve, reject) => {
      let settled = false;
      let buf = "";
      let collecting = false;

      const finish = (err: Error | null, answer?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        if (err) reject(err);
        else resolve((answer ?? "").trim());
      };

      const socket = tls.connect({
        host: this.cfg.host,
        port: this.cfg.port,
        servername,
        cert: creds.cert,
        key: creds.key,
        ca: creds.ca,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
        checkServerIdentity: (hostname, cert) => {
          const baseErr = tls.checkServerIdentity(hostname, cert);
          if (baseErr) return baseErr;
          return verifyServerSpiffeSan(cert, servername, trustDomain);
        },
      });

      const timer = setTimeout(
        () => finish(new Error(`lattice tls timeout after ${timeoutMs} ms`)),
        timeoutMs,
      );

      socket.on("secureConnect", () => {
        socket.write(payload);
      });

      socket.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        while (buf.includes("\n")) {
          const nl = buf.indexOf("\n");
          const answerLine = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!answerLine) continue;
          let parsed: { pending?: boolean; digest?: string };
          try {
            parsed = JSON.parse(answerLine) as { pending?: boolean; digest?: string };
          } catch {
            finish(null, answerLine);
            return;
          }
          if (collect && !collecting && parsed.pending === true && parsed.digest) {
            collecting = true;
            socket.write(`${JSON.stringify({ collect: { digest: parsed.digest } })}\n`);
            continue;
          }
          finish(null, answerLine);
          return;
        }
      });

      socket.on("error", (err) => finish(err));
      socket.on("end", () => {
        if (!settled) {
          finish(new Error("lattice tls closed before dock answer"));
        }
      });
    });
  }
}
