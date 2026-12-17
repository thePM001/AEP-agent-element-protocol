//! Ordered bidirectional Admit-backed Middleware pipeline for `aep-nodelet-ext`:
//! `Request -> Auth/Rate/Sanitize Middleware -> Admit Wall -> Handler -> Egress Filter -> RFC 6962 Receipt -> Response`.

use crate::airlock::VerbDispatchOutcome;
use crate::host::NodeletHost;
use crate::json::JsonValue;
use crate::sanitizer::{assert_clean_control_field, sanitize_json_value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Execution decision returned by each middleware stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MiddlewareDecision {
    Continue,
    Deny {
        status_code: u16,
        error_code: i32,
        tag: String,
        reason: String,
    },
}

/// Mutable invocation context threaded through inbound and outbound middleware stages.
#[derive(Clone, Debug)]
pub struct MiddlewareContext {
    pub session_id: String,
    pub caller_did: String,
    pub tenant_id: String,
    pub active_state_id: String,
    pub canonical_verb: String,
    pub element_id: String,
    pub timestamp_ms: u64,
    pub arguments: JsonValue,
    pub trace_stages: Vec<String>,
    pub metadata: BTreeMap<String, String>,
}

impl MiddlewareContext {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: impl Into<String>,
        caller_did: impl Into<String>,
        tenant_id: impl Into<String>,
        active_state_id: impl Into<String>,
        canonical_verb: impl Into<String>,
        element_id: impl Into<String>,
        timestamp_ms: u64,
        arguments: JsonValue,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            caller_did: caller_did.into(),
            tenant_id: tenant_id.into(),
            active_state_id: active_state_id.into(),
            canonical_verb: canonical_verb.into(),
            element_id: element_id.into(),
            timestamp_ms,
            arguments,
            trace_stages: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }
}

/// Ordered bidirectional middleware trait (`on_request` runs FIFO, `on_response` unwinds LIFO).
pub trait Middleware: Send + Sync {
    fn name(&self) -> &str;

    fn on_request(
        &self,
        ctx: &mut MiddlewareContext,
        host: &dyn NodeletHost,
    ) -> MiddlewareDecision {
        let _ = (ctx, host);
        MiddlewareDecision::Continue
    }

    fn on_response(
        &self,
        ctx: &mut MiddlewareContext,
        outcome: &mut VerbDispatchOutcome,
        host: &dyn NodeletHost,
    ) -> MiddlewareDecision {
        let _ = (ctx, outcome, host);
        MiddlewareDecision::Continue
    }
}

/// Ordered bidirectional middleware pipeline.
#[derive(Default)]
pub struct MiddlewarePipeline {
    layers: Vec<Box<dyn Middleware>>,
}

impl MiddlewarePipeline {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, layer: Box<dyn Middleware>) {
        self.layers.push(layer);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.layers.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// Execute inbound middlewares in order, invoke `handler`, then unwind outbound middlewares LIFO.
    pub fn execute<F>(
        &self,
        ctx: &mut MiddlewareContext,
        host: &dyn NodeletHost,
        handler: F,
    ) -> Result<VerbDispatchOutcome, MiddlewareDecision>
    where
        F: FnOnce(&MiddlewareContext) -> Result<VerbDispatchOutcome, String>,
    {
        for layer in &self.layers {
            ctx.trace_stages.push(format!("in:{}", layer.name()));
            match layer.on_request(ctx, host) {
                MiddlewareDecision::Continue => {}
                deny @ MiddlewareDecision::Deny { .. } => return Err(deny),
            }
        }

        ctx.trace_stages.push("handler".to_string());
        let mut outcome = handler(ctx).map_err(|err| MiddlewareDecision::Deny {
            status_code: 500,
            error_code: -32009,
            tag: "aep.nodelet.handler_error".to_string(),
            reason: err,
        })?;

        for layer in self.layers.iter().rev() {
            ctx.trace_stages.push(format!("out:{}", layer.name()));
            match layer.on_response(ctx, &mut outcome, host) {
                MiddlewareDecision::Continue => {}
                deny @ MiddlewareDecision::Deny { .. } => return Err(deny),
            }
        }

        Ok(outcome)
    }
}

/// Built-in Auth middleware enforcing caller DID and tenant allowlists.
#[derive(Clone, Debug, Default)]
pub struct AuthMiddleware {
    allowed_callers: BTreeSet<String>,
    allowed_tenants: BTreeSet<String>,
}

impl AuthMiddleware {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn allow_caller(mut self, did: impl Into<String>) -> Self {
        self.allowed_callers.insert(did.into());
        self
    }

    #[must_use]
    pub fn allow_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.allowed_tenants.insert(tenant.into());
        self
    }
}

impl Middleware for AuthMiddleware {
    fn name(&self) -> &str {
        "auth"
    }

    fn on_request(
        &self,
        ctx: &mut MiddlewareContext,
        _host: &dyn NodeletHost,
    ) -> MiddlewareDecision {
        if self.allowed_callers.is_empty() && self.allowed_tenants.is_empty() {
            return MiddlewareDecision::Deny {
                status_code: 403,
                error_code: -32010,
                tag: "aep.middleware.auth_empty_allowlist".to_string(),
                reason:
                    "AuthMiddleware requires at least one allowed caller or tenant (DENY on miss)"
                        .to_string(),
            };
        }
        if !self.allowed_callers.is_empty() && !self.allowed_callers.contains(&ctx.caller_did) {
            return MiddlewareDecision::Deny {
                status_code: 403,
                error_code: -32010,
                tag: "aep.middleware.auth_denied".to_string(),
                reason: format!(
                    "caller '{}' is not authorized (DENY on miss)",
                    ctx.caller_did
                ),
            };
        }
        if !self.allowed_tenants.is_empty() && !self.allowed_tenants.contains(&ctx.tenant_id) {
            return MiddlewareDecision::Deny {
                status_code: 403,
                error_code: -32010,
                tag: "aep.middleware.tenant_denied".to_string(),
                reason: format!(
                    "tenant '{}' is not authorized (DENY on miss)",
                    ctx.tenant_id
                ),
            };
        }
        MiddlewareDecision::Continue
    }
}

/// Maximum tracked `(caller_did, pulse_slot)` counters retained in `RateLimitMiddleware`.
pub const MAX_RATE_LIMIT_ENTRIES: usize = 4_096;

/// Built-in deterministic per-caller pulse rate-limit middleware.
pub struct RateLimitMiddleware {
    max_calls_per_pulse: u32,
    pulse_window_ms: u64,
    counters: Mutex<BTreeMap<(String, u64), u32>>,
}

impl RateLimitMiddleware {
    #[must_use]
    pub fn new(max_calls_per_pulse: u32, pulse_window_ms: u64) -> Self {
        Self {
            max_calls_per_pulse,
            pulse_window_ms: pulse_window_ms.max(1),
            counters: Mutex::new(BTreeMap::new()),
        }
    }

    #[must_use]
    pub fn tracked_entry_count(&self) -> usize {
        self.counters.lock().map(|m| m.len()).unwrap_or(0)
    }
}

impl Middleware for RateLimitMiddleware {
    fn name(&self) -> &str {
        "rate_limit"
    }

    fn on_request(
        &self,
        ctx: &mut MiddlewareContext,
        _host: &dyn NodeletHost,
    ) -> MiddlewareDecision {
        let slot = ctx.timestamp_ms / self.pulse_window_ms;
        let Ok(mut map) = self.counters.lock() else {
            return MiddlewareDecision::Deny {
                status_code: 500,
                error_code: -32011,
                tag: "aep.middleware.rate_lock".to_string(),
                reason: "rate limiter state unavailable (DENY on miss)".to_string(),
            };
        };
        map.retain(|(_, s), _| *s >= slot);
        let key = (ctx.caller_did.clone(), slot);
        if !map.contains_key(&key) {
            while map.len() >= MAX_RATE_LIMIT_ENTRIES {
                let _ = map.pop_first();
            }
        }
        let entry = map.entry(key).or_insert(0);
        if *entry >= self.max_calls_per_pulse {
            return MiddlewareDecision::Deny {
                status_code: 429,
                error_code: -32011,
                tag: "aep.middleware.rate_limited".to_string(),
                reason: format!(
                    "caller '{}' exceeded {} calls per pulse",
                    ctx.caller_did, self.max_calls_per_pulse
                ),
            };
        }
        *entry += 1;
        MiddlewareDecision::Continue
    }
}

/// Built-in inbound sanitizer middleware stripping hidden Unicode and prompt-injection patterns.
#[derive(Clone, Debug, Default)]
pub struct SanitizeMiddleware {
    pub deny_on_injection: bool,
}

impl SanitizeMiddleware {
    #[must_use]
    pub fn new(deny_on_injection: bool) -> Self {
        Self { deny_on_injection }
    }
}

impl Middleware for SanitizeMiddleware {
    fn name(&self) -> &str {
        "sanitize"
    }

    fn on_request(
        &self,
        ctx: &mut MiddlewareContext,
        host: &dyn NodeletHost,
    ) -> MiddlewareDecision {
        if let Err(err) = assert_clean_control_field("verb", &ctx.canonical_verb) {
            return MiddlewareDecision::Deny {
                status_code: 403,
                error_code: -32012,
                tag: "aep.middleware.sanitize_denied".to_string(),
                reason: err.to_string(),
            };
        }
        let (clean, summary) = sanitize_json_value(&ctx.arguments, false, host);
        if self.deny_on_injection && summary.neutralized_patterns > 0 {
            return MiddlewareDecision::Deny {
                status_code: 403,
                error_code: -32012,
                tag: "aep.middleware.injection_denied".to_string(),
                reason: format!(
                    "blocked {} prompt-injection directive(s) in inbound arguments",
                    summary.neutralized_patterns
                ),
            };
        }
        ctx.arguments = clean;
        MiddlewareDecision::Continue
    }
}

/// Predicate signature for Admit wall policy checks.
pub type AdmitPredicate = Box<dyn Fn(&MiddlewareContext) -> Result<(), String> + Send + Sync>;

/// Built-in Admit wall middleware short-circuiting execution on policy denial.
pub struct AdmitWallMiddleware {
    predicate: AdmitPredicate,
}

impl AdmitWallMiddleware {
    pub fn new<F>(predicate: F) -> Self
    where
        F: Fn(&MiddlewareContext) -> Result<(), String> + Send + Sync + 'static,
    {
        Self {
            predicate: Box::new(predicate),
        }
    }
}

impl Middleware for AdmitWallMiddleware {
    fn name(&self) -> &str {
        "admit_wall"
    }

    fn on_request(
        &self,
        ctx: &mut MiddlewareContext,
        _host: &dyn NodeletHost,
    ) -> MiddlewareDecision {
        match (self.predicate)(ctx) {
            Ok(()) => MiddlewareDecision::Continue,
            Err(reason) => MiddlewareDecision::Deny {
                status_code: 403,
                error_code: -32013,
                tag: "aep.middleware.admit_denied".to_string(),
                reason,
            },
        }
    }
}

/// Built-in outbound egress filter redacting forbidden tokens and forcing inert wrapping.
#[derive(Clone, Debug, Default)]
pub struct EgressFilterMiddleware {
    forbidden_substrings: Vec<String>,
    force_inert_output: bool,
}

impl EgressFilterMiddleware {
    #[must_use]
    pub fn new(force_inert_output: bool) -> Self {
        Self {
            forbidden_substrings: Vec::new(),
            force_inert_output,
        }
    }

    #[must_use]
    pub fn block_substring(mut self, token: impl Into<String>) -> Self {
        self.forbidden_substrings.push(token.into());
        self
    }
}

impl Middleware for EgressFilterMiddleware {
    fn name(&self) -> &str {
        "egress_filter"
    }

    fn on_response(
        &self,
        ctx: &mut MiddlewareContext,
        outcome: &mut VerbDispatchOutcome,
        _host: &dyn NodeletHost,
    ) -> MiddlewareDecision {
        let serialized = outcome.payload.to_canonical_string();
        for forbidden in &self.forbidden_substrings {
            if !forbidden.is_empty() && serialized.contains(forbidden.as_str()) {
                return MiddlewareDecision::Deny {
                    status_code: 403,
                    error_code: -32014,
                    tag: "aep.middleware.egress_blocked".to_string(),
                    reason: format!(
                        "egress filter blocked sensitive substring on verb {}",
                        ctx.canonical_verb
                    ),
                };
            }
        }
        if self.force_inert_output {
            outcome.wrap_output_as_inert = true;
        }
        ctx.metadata
            .insert("egress_filter".to_string(), "passed".to_string());
        MiddlewareDecision::Continue
    }
}
