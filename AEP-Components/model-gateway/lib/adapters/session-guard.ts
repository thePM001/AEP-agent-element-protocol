// Session and KillSwitch guard for AEP 2.9 Model Gateway.
// Refuses model calls and aborts active streams when a Session is paused or
// terminated or when a KillSwitch / SessionManager terminates the session.

import type { Session } from "../../../session/lib/session.js";
import type { SessionManager } from "../../../session/lib/session-manager.js";

export interface SessionGuardOptions {
  session?: Session;
  sessionManager?: SessionManager;
  sessionId?: string;
}

export interface SessionGuardStatus {
  active: boolean;
  reason?: string;
}

export class ModelSessionGuard {
  private readonly session: Session | undefined;
  private readonly sessionManager: SessionManager | undefined;
  private readonly sessionId: string | undefined;

  constructor(options: SessionGuardOptions = {}) {
    this.session = options.session;
    this.sessionManager = options.sessionManager;
    this.sessionId = options.sessionId ?? options.session?.id;
  }

  check(): SessionGuardStatus {
    const resolved =
      this.session ??
      (this.sessionManager && this.sessionId
        ? this.sessionManager.getSession(this.sessionId)
        : undefined);

    if (!resolved) {
      if (this.sessionManager && this.sessionId) {
        return {
          active: false,
          reason: `Session "${this.sessionId}" is not registered in SessionManager (DENY on miss)`,
        };
      }
      return { active: true };
    }

    if (resolved.state === "terminated") {
      return {
        active: false,
        reason: `Session "${resolved.id}" is terminated (KillSwitch or termination active)`,
      };
    }

    if (resolved.state === "paused") {
      return {
        active: false,
        reason: `Session "${resolved.id}" is paused`,
      };
    }

    return { active: true };
  }

  assertActive(): void {
    const status = this.check();
    if (!status.active) {
      throw new Error(`ModelSessionGuard: ${status.reason ?? "session inactive"}`);
    }
  }
}

export function createModelSessionGuard(options?: SessionGuardOptions): ModelSessionGuard {
  return new ModelSessionGuard(options);
}
