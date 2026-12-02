/**
 * AEP Economics - Price Catalog
 * Provider/model price lookup with strict non-negative validation and unknown-model DENY on miss.
 * AEP 2.9
 */

import { PriceCatalogEntry, ModelPrice, ProviderId } from "./types.js";

function isValidRate(v: number | undefined): boolean {
  if (v === undefined) return true;
  return Number.isFinite(v) && v >= 0;
}

export class PriceCatalog {
  private entries: Map<string, PriceCatalogEntry>;
  private duplicates: string[];
  private unknownModelFallbackPrice: ModelPrice | undefined;

  constructor(
    entries: PriceCatalogEntry[] = [],
    options?: { unknownModelFallbackPrice?: ModelPrice },
  ) {
    this.entries = new Map();
    this.duplicates = [];
    this.unknownModelFallbackPrice = options?.unknownModelFallbackPrice;
    for (const e of entries) {
      const key = `${e.provider}/${e.model}`;
      if (this.entries.has(key)) this.duplicates.push(key);
      this.entries.set(key, e);
    }
  }

  lookup(provider: ProviderId, model: string): PriceCatalogEntry | null {
    return this.entries.get(`${provider}/${model}`) ?? null;
  }

  /** Strict resolution: throws DENY on miss unless an explicit fallback ceiling price is configured. */
  resolveStrict(provider: ProviderId, model: string): PriceCatalogEntry {
    const found = this.lookup(provider, model);
    if (found) return found;
    if (this.unknownModelFallbackPrice) {
      return {
        provider,
        model,
        price: this.unknownModelFallbackPrice,
      };
    }
    throw new Error(`Unknown model pricing (DENY on miss): ${provider}/${model}`);
  }

  getPrice(provider: ProviderId, model: string): ModelPrice | null {
    const entry = this.lookup(provider, model);
    return entry?.price ?? null;
  }

  listByProvider(provider: ProviderId): PriceCatalogEntry[] {
    const results: PriceCatalogEntry[] = [];
    for (const entry of this.entries.values()) {
      if (entry.provider === provider) results.push(entry);
    }
    return results;
  }

  listAll(): PriceCatalogEntry[] {
    return Array.from(this.entries.values());
  }

  findCheapest(modelIds: string[]): PriceCatalogEntry | null {
    let cheapest: PriceCatalogEntry | null = null;
    for (const mid of modelIds) {
      const slash = mid.indexOf("/");
      const provider = slash >= 0 ? mid.slice(0, slash) : mid;
      const model = slash >= 0 ? mid.slice(slash + 1) : mid;
      const entry = this.lookup(provider, model);
      if (entry && (!cheapest || entry.price.prompt < cheapest.price.prompt)) {
        cheapest = entry;
      }
    }
    return cheapest;
  }

  get size(): number {
    return this.entries.size;
  }

  validate(): string[] {
    const errors: string[] = [];
    for (const key of this.duplicates) errors.push(`Duplicate entry: ${key}`);
    for (const entry of this.entries.values()) {
      const key = `${entry.provider}/${entry.model}`;
      if (!entry.price) {
        errors.push(`Missing price for ${key}`);
        continue;
      }
      if (!Number.isFinite(entry.price.prompt) || entry.price.prompt < 0) {
        errors.push(`Invalid prompt price for ${key}`);
      }
      if (!Number.isFinite(entry.price.completion) || entry.price.completion < 0) {
        errors.push(`Invalid completion price for ${key}`);
      }
      if (!isValidRate(entry.price.cache_read)) {
        errors.push(`Invalid cache_read price for ${key}`);
      }
      if (!isValidRate(entry.price.cache_write)) {
        errors.push(`Invalid cache_write price for ${key}`);
      }
      if (entry.max_output_tokens !== undefined && (!Number.isFinite(entry.max_output_tokens) || entry.max_output_tokens <= 0)) {
        errors.push(`Invalid max_output_tokens for ${key}`);
      }
    }
    if (this.entries.size === 0) errors.push("Price catalog is empty");
    return errors;
  }
}

export function createPriceCatalog(
  entries?: PriceCatalogEntry[],
  options?: { unknownModelFallbackPrice?: ModelPrice },
): PriceCatalog {
  return new PriceCatalog(entries, options);
}
