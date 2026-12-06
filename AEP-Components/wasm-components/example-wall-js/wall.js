/**
 * Example JavaScript custom Admit wall implementing `aep:extension-wall@2.9.0`.
 * Compile to a WebAssembly component with `jco componentize` via `./build.sh`.
 */
export const wall = {
  /**
   * @param {string} envelopeJson
   * @returns {{ id: string, closed: boolean, reason: string }}
   */
  evaluate(envelopeJson) {
    const id = "ext.js.no_bulk_export";
    if (typeof envelopeJson !== "string") {
      return { id, closed: true, reason: "envelope must be a JSON string" };
    }
    if (envelopeJson.includes("bulk_export")) {
      return {
        id,
        closed: true,
        reason: "envelope contains forbidden bulk_export action",
      };
    }
    return { id, closed: false, reason: "" };
  },
};
