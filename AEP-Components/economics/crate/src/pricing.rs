//! Price catalog and canonical model mapper for AEP 2.9 Economics.

use crate::types::{EconomicsError, ModelPrice, PriceCatalogEntry};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct PriceCatalog {
    entries: BTreeMap<String, PriceCatalogEntry>,
    duplicates: Vec<String>,
    /// Optional explicit operator fallback ceiling price for uncatalogued models.
    /// When `None` (default), uncatalogued models return `EconomicsError::UnknownModelPricing` (DENY on miss).
    unknown_model_fallback_price: Option<ModelPrice>,
}

impl PriceCatalog {
    pub fn new(entries: Vec<PriceCatalogEntry>) -> Self {
        let mut map = BTreeMap::new();
        let mut duplicates = Vec::new();
        for entry in entries {
            let key = catalog_key(&entry.provider, &entry.model);
            if map.contains_key(&key) {
                duplicates.push(key.clone());
            }
            map.insert(key, entry);
        }
        Self {
            entries: map,
            duplicates,
            unknown_model_fallback_price: None,
        }
    }

    pub fn with_unknown_model_fallback_price(mut self, price: ModelPrice) -> Self {
        self.unknown_model_fallback_price = Some(price);
        self
    }

    pub fn lookup(&self, provider: &str, model: &str) -> Option<&PriceCatalogEntry> {
        self.entries.get(&catalog_key(provider, model))
    }

    /// Strict lookup: returns `Err(UnknownModelPricing)` (DENY on miss) when the model
    /// is uncatalogued and no explicit operator fallback ceiling price is configured.
    pub fn resolve_strict(
        &self,
        provider: &str,
        model: &str,
    ) -> Result<PriceCatalogEntry, EconomicsError> {
        if let Some(entry) = self.lookup(provider, model) {
            return Ok(entry.clone());
        }
        if let Some(fallback) = &self.unknown_model_fallback_price {
            return Ok(PriceCatalogEntry {
                provider: provider.to_string(),
                model: model.to_string(),
                price: fallback.clone(),
                context_window: None,
                max_output_tokens: None,
                capabilities: Vec::new(),
            });
        }
        Err(EconomicsError::UnknownModelPricing {
            provider: provider.to_string(),
            model: model.to_string(),
        })
    }

    pub fn list_by_provider(&self, provider: &str) -> Vec<&PriceCatalogEntry> {
        self.entries
            .values()
            .filter(|e| e.provider == provider)
            .collect()
    }

    pub fn list_all(&self) -> Vec<&PriceCatalogEntry> {
        self.entries.values().collect()
    }

    /// Find cheapest catalogued model among `provider/model` candidates (preserving paths after first slash).
    pub fn find_cheapest(&self, model_ids: &[String]) -> Option<&PriceCatalogEntry> {
        let mut cheapest: Option<&PriceCatalogEntry> = None;
        for mid in model_ids {
            let (provider, model) = split_model_id(mid);
            if let Some(entry) = self.lookup(provider, model) {
                let better = match cheapest {
                    None => true,
                    Some(cur) => {
                        (
                            entry.price.prompt_per_million_micro_usd,
                            entry.price.completion_per_million_micro_usd,
                            &entry.provider,
                            &entry.model,
                        ) < (
                            cur.price.prompt_per_million_micro_usd,
                            cur.price.completion_per_million_micro_usd,
                            &cur.provider,
                            &cur.model,
                        )
                    }
                };
                if better {
                    cheapest = Some(entry);
                }
            }
        }
        cheapest
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for dup in &self.duplicates {
            errors.push(format!("Duplicate entry: {dup}"));
        }
        if self.entries.is_empty() {
            errors.push(String::from("Price catalog is empty"));
        }
        for (key, entry) in &self.entries {
            if entry.provider.trim().is_empty() || entry.model.trim().is_empty() {
                errors.push(format!("Empty provider or model in entry: {key}"));
            }
            if let Some(max_out) = entry.max_output_tokens {
                if max_out == 0 {
                    errors.push(format!("max_output_tokens must be > 0 for {key}"));
                }
            }
        }
        errors
    }
}

pub fn catalog_key(provider: &str, model: &str) -> String {
    format!("{provider}/{model}")
}

pub fn split_model_id(model_id: &str) -> (&str, &str) {
    match model_id.find('/') {
        Some(idx) => (&model_id[..idx], &model_id[idx + 1..]),
        None => (model_id, model_id),
    }
}

/// Canonical model name to `provider/model` candidates mapper.
#[derive(Debug, Clone, Default)]
pub struct ModelMapper {
    mapping: BTreeMap<String, Vec<String>>,
}

impl ModelMapper {
    pub fn new(mapping: BTreeMap<String, Vec<String>>) -> Self {
        Self { mapping }
    }

    pub fn resolve(&self, canonical: &str) -> &[String] {
        self.mapping
            .get(canonical)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn resolve_first(&self, canonical: &str) -> Option<&str> {
        self.resolve(canonical).first().map(String::as_str)
    }

    pub fn canonical_for_provider(&self, provider: &str) -> Vec<String> {
        let prefix = format!("{provider}/");
        self.mapping
            .iter()
            .filter(|(_, ids)| ids.iter().any(|id| id.starts_with(&prefix)))
            .map(|(k, _)| k.clone())
            .collect()
    }

    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.mapping.is_empty() {
            errors.push(String::from("Model mapping is empty"));
            return errors;
        }
        for (canonical, ids) in &self.mapping {
            if ids.is_empty() {
                errors.push(format!("{canonical}: must map to at least one provider ID"));
                continue;
            }
            for id in ids {
                if !id.contains('/') {
                    errors.push(format!(
                        "{canonical}: invalid model ID \"{id}\" - must be provider/model format"
                    ));
                }
            }
        }
        errors
    }
}
