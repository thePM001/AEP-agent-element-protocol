//! Exact integer micro-USD cost estimation with Scanners DoW normalization,
//! cache-token accounting and optional UCM signed receipt verification.

use crate::scanner_guard::normalize_for_cost_estimation;
use crate::types::{CostEstimate, EconomicsError, MicroUsd, ModelPrice, PriceCatalogEntry};
use aep_evidence_ledger::crypto::{verify_witness_signature, WitnessSignature};
use serde::{Deserialize, Serialize};

/// Conservative token estimator resistant to whitespace stripping, CJK/UTF-8 density
/// and invisible Unicode tag / zero-width / Base64 prompt-inflation attacks.
pub fn estimate_tokens(text: &str) -> u64 {
    if text.is_empty() {
        return 0;
    }
    let norm = normalize_for_cost_estimation(text);
    let raw_words = text.split_whitespace().count() as u64;
    let norm_words = norm.canonical.split_whitespace().count() as u64;
    let words = raw_words.max(norm_words);

    let raw_non_ws_chars = text.chars().filter(|c| !c.is_whitespace()).count() as u64;
    let norm_non_ws_chars = norm
        .canonical
        .chars()
        .filter(|c| !c.is_whitespace())
        .count() as u64;
    let raw_bytes = text.len() as u64;

    // Take ceiling max across word-based, char-based and UTF-8 byte-based estimators
    // (1.3x words = ceil(words * 13 / 10); chars / 4; multi-byte bytes / 3) so
    // spaceless, CJK, minified or invisible-tag payloads cannot undercount cost.
    let by_words = words.saturating_mul(13).saturating_add(9) / 10;
    let by_chars = raw_non_ws_chars.max(norm_non_ws_chars).saturating_add(3) / 4;
    let by_bytes = raw_bytes.saturating_add(3) / 4;

    by_words.max(by_chars).max(by_bytes).max(1)
}

#[derive(Debug, Clone)]
pub struct EstimateInput<'a> {
    pub prompt_text: Option<&'a str>,
    pub prompt_tokens: Option<u64>,
    pub expected_output_tokens: Option<u64>,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub price_entry: &'a PriceCatalogEntry,
}

/// Compute exact integer micro-USD cost estimate before inference dispatch.
/// Enforces `price_entry.max_output_tokens` upper bound when declared.
pub fn estimate_cost(input: &EstimateInput<'_>) -> CostEstimate {
    let prompt_tokens = input
        .prompt_tokens
        .unwrap_or_else(|| estimate_tokens(input.prompt_text.unwrap_or("")));
    let raw_output = input
        .expected_output_tokens
        .unwrap_or_else(|| prompt_tokens.saturating_mul(3).saturating_add(9) / 10);
    let output_tokens = match input.price_entry.max_output_tokens {
        Some(cap) => raw_output.min(cap),
        None => raw_output,
    };

    compute_exact_estimate(
        &input.price_entry.provider,
        &input.price_entry.model,
        &input.price_entry.price,
        prompt_tokens,
        output_tokens,
        input.cache_read_tokens,
        input.cache_write_tokens,
    )
}

/// Compute exact integer micro-USD cost from actual provider-reported token usage.
pub fn estimate_cost_from_usage(
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    price_entry: &PriceCatalogEntry,
) -> CostEstimate {
    compute_exact_estimate(
        &price_entry.provider,
        &price_entry.model,
        &price_entry.price,
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_write_tokens,
    )
}

fn compute_exact_estimate(
    provider: &str,
    model: &str,
    price: &ModelPrice,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
) -> CostEstimate {
    let prompt_micro =
        ModelPrice::cost_for_tokens_ceil(input_tokens, price.prompt_per_million_micro_usd);
    let completion_micro =
        ModelPrice::cost_for_tokens_ceil(output_tokens, price.completion_per_million_micro_usd);
    let cache_read_rate = price
        .cache_read_per_million_micro_usd
        .unwrap_or(price.prompt_per_million_micro_usd);
    let cache_write_rate = price
        .cache_write_per_million_micro_usd
        .unwrap_or(price.prompt_per_million_micro_usd);
    let cache_read_micro = ModelPrice::cost_for_tokens_ceil(cache_read_tokens, cache_read_rate);
    let cache_write_micro = ModelPrice::cost_for_tokens_ceil(cache_write_tokens, cache_write_rate);

    let total = prompt_micro
        .saturating_add(completion_micro)
        .saturating_add(cache_read_micro)
        .saturating_add(cache_write_micro);

    CostEstimate {
        provider: provider.to_string(),
        model: model.to_string(),
        estimated_input_tokens: input_tokens,
        estimated_output_tokens: output_tokens,
        cache_read_tokens,
        cache_write_tokens,
        prompt_micro_usd: prompt_micro,
        completion_micro_usd: completion_micro,
        cache_read_micro_usd: cache_read_micro,
        cache_write_micro_usd: cache_write_micro,
        total_micro_usd: total,
        from_cache: false,
    }
}

/// Signed UCM exact-calculation billing receipt compatible with UCM receipt verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UcmCostReceipt {
    pub receipt_id: String,
    pub provider: String,
    pub model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub total_micro_usd: MicroUsd,
    pub witness: WitnessSignature,
}

impl UcmCostReceipt {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        format!(
            "aep-ucm-economics-v1|{}|{}|{}|{}|{}|{}|{}|{}",
            self.receipt_id,
            self.provider,
            self.model,
            self.input_tokens,
            self.output_tokens,
            self.cache_read_tokens,
            self.cache_write_tokens,
            self.total_micro_usd.raw()
        )
        .into_bytes()
    }
}

/// Verify that a signed UCM cost receipt matches the exact integer computation
/// and carries a valid ML-DSA-65 or Ed25519 signature (DENY on miss).
pub fn verify_ucm_cost_receipt(
    receipt: &UcmCostReceipt,
    price_entry: &PriceCatalogEntry,
) -> Result<(), EconomicsError> {
    if receipt.provider != price_entry.provider || receipt.model != price_entry.model {
        return Err(EconomicsError::InvalidAmount(format!(
            "UCM receipt model {}/{} does not match {}/{}",
            receipt.provider, receipt.model, price_entry.provider, price_entry.model
        )));
    }
    let expected = estimate_cost_from_usage(
        receipt.input_tokens,
        receipt.output_tokens,
        receipt.cache_read_tokens,
        receipt.cache_write_tokens,
        price_entry,
    );
    if receipt.total_micro_usd != expected.total_micro_usd {
        return Err(EconomicsError::InvalidAmount(format!(
            "UCM receipt total {} does not match exact computed {}",
            receipt.total_micro_usd.raw(),
            expected.total_micro_usd.raw()
        )));
    }
    if !verify_witness_signature(&receipt.canonical_signing_bytes(), &receipt.witness) {
        return Err(EconomicsError::InvalidAmount(String::from(
            "UCM cost receipt witness signature invalid",
        )));
    }
    Ok(())
}
