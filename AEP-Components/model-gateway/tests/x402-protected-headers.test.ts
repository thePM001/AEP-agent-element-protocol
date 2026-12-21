import { describe, expect, it } from "vitest";
import { buildSafeHeaders } from "../lib/providers/http-utils.js";

const SPOOFED_PAYMENT_AND_SIWX_HEADERS = [
  "sign-in-with-x",
  "x-sign-in-with-x",
  "payment-signature",
  "payment-required",
  "payment-response",
  "x-payment",
  "x-402-payment",
] as const;

describe("Model Gateway PROTECTED_HEADERS x402 and SIWX spoofing defence (T-10)", () => {
  it("strips all 7 payment and SIWX headers across lowercase, uppercase and mixed case", () => {
    const attackerExtra: Record<string, string> = {
      "sign-in-with-x": "spoofed-siwx-lower",
      "X-Sign-In-With-X": "spoofed-x-siwx-mixed",
      "PAYMENT-SIGNATURE": "spoofed-pay-sig-upper",
      "Payment-Required": "spoofed-pay-req-mixed",
      "payment-response": "spoofed-pay-resp-lower",
      "X-PAYMENT": "spoofed-x-payment-upper",
      "X-402-Payment": "spoofed-x-402-mixed",
      "x-trace-id": "legit-trace-001",
    };

    const result = buildSafeHeaders(
      { "Content-Type": "application/json", Authorization: "Bearer adapter-owned" },
      attackerExtra,
    );

    const lowerKeys = new Set(Object.keys(result).map((k) => k.toLowerCase()));
    for (const protectedName of SPOOFED_PAYMENT_AND_SIWX_HEADERS) {
      expect(lowerKeys.has(protectedName)).toBe(false);
    }
    expect(result["x-trace-id"]).toBe("legit-trace-001");
    expect(result.Authorization).toBe("Bearer adapter-owned");
    expect(result["Content-Type"]).toBe("application/json");
  });

  it("still refuses CR/LF injection on non-protected extra headers", () => {
    expect(() =>
      buildSafeHeaders({ "Content-Type": "application/json" }, { "x-custom": "ok\r\nX-Evil: 1" }),
    ).toThrow(/CR\/LF/);
  });
});
