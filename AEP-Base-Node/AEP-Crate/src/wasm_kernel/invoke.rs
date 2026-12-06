use super::*;

impl BaseNodeWasmKernel {
    /// Any missing component, trap or fuel exhaustion returns a closed-wall DENY `AdmitResult`.
    pub fn judge_envelope_json(
        &self,
        envelope_json: &str,
        now_ms: i64,
        now_rfc3339: &str,
    ) -> AdmitResult {
        let Some(component) = self.components.get(&KernelComponentKind::Admit) else {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.not_loaded",
                "admit component is not loaded",
            )]);
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.linker",
                e.to_string(),
            )]);
        }
        if let Err(e) = admit_world::Admit::add_to_linker::<
            KernelHostState,
            wasmtime::component::HasSelf<KernelHostState>,
        >(&mut linker, |s| s)
        {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.linker",
                e.to_string(),
            )]);
        }
        let mut store = match self.make_store(now_ms, now_rfc3339, now_rfc3339) {
            Ok(s) => s,
            Err(e) => {
                return AdmitResult::from_walls(&[AdmitWall::close(
                    "wasm.kernel.store",
                    e.to_string(),
                )])
            }
        };
        let instance = match admit_world::Admit::instantiate(&mut store, component, &linker) {
            Ok(inst) => inst,
            Err(err) => return AdmitResult::from_walls(&[Self::trap_wall(&store, &err)]),
        };
        match instance
            .aep_admit_gate()
            .call_judge(&mut store, envelope_json)
        {
            Ok(verdict) => Self::wit_verdict_to_admit_result(verdict),
            Err(err) => AdmitResult::from_walls(&[Self::trap_wall(&store, &err)]),
        }
    }

    /// Evaluate pre-evaluated walls through `aep:admit/gate::collect-all`. Trap or fuel counts as DENY.
    pub fn collect_all(&self, walls: &[AdmitWall], strict: bool) -> AdmitResult {
        let Some(component) = self.components.get(&KernelComponentKind::Admit) else {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.not_loaded",
                "admit component is not loaded",
            )]);
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.linker",
                e.to_string(),
            )]);
        }
        if let Err(e) = admit_world::Admit::add_to_linker::<
            KernelHostState,
            wasmtime::component::HasSelf<KernelHostState>,
        >(&mut linker, |s| s)
        {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.linker",
                e.to_string(),
            )]);
        }
        let mut store = match self.make_store(0, "1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z") {
            Ok(s) => s,
            Err(e) => {
                return AdmitResult::from_walls(&[AdmitWall::close(
                    "wasm.kernel.store",
                    e.to_string(),
                )])
            }
        };
        let instance = match admit_world::Admit::instantiate(&mut store, component, &linker) {
            Ok(inst) => inst,
            Err(err) => return AdmitResult::from_walls(&[Self::trap_wall(&store, &err)]),
        };
        let wit_walls: Vec<admit_world::exports::aep::admit::gate::WallInput> = walls
            .iter()
            .map(|w| admit_world::exports::aep::admit::gate::WallInput {
                id: w.id.clone(),
                closed: w.closed,
                reason: w.reason.clone(),
            })
            .collect();
        match instance
            .aep_admit_gate()
            .call_collect_all(&mut store, &wit_walls, strict)
        {
            Ok(verdict) => Self::wit_verdict_to_admit_result(verdict),
            Err(err) => AdmitResult::from_walls(&[Self::trap_wall(&store, &err)]),
        }
    }

    /// Evaluate compiled `writing.gap` walls through `aep:admit/gate::check-writing`. Trap or fuel counts as DENY.
    pub fn check_writing(&self, text: &str) -> AdmitResult {
        let Some(component) = self.components.get(&KernelComponentKind::Admit) else {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.not_loaded",
                "admit component is not loaded",
            )]);
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.linker",
                e.to_string(),
            )]);
        }
        if let Err(e) = admit_world::Admit::add_to_linker::<
            KernelHostState,
            wasmtime::component::HasSelf<KernelHostState>,
        >(&mut linker, |s| s)
        {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.linker",
                e.to_string(),
            )]);
        }
        let mut store = match self.make_store(0, "1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z") {
            Ok(s) => s,
            Err(e) => {
                return AdmitResult::from_walls(&[AdmitWall::close(
                    "wasm.kernel.store",
                    e.to_string(),
                )])
            }
        };
        let instance = match admit_world::Admit::instantiate(&mut store, component, &linker) {
            Ok(inst) => inst,
            Err(err) => return AdmitResult::from_walls(&[Self::trap_wall(&store, &err)]),
        };
        match instance
            .aep_admit_gate()
            .call_check_writing(&mut store, text)
        {
            Ok(verdict) => Self::wit_verdict_to_admit_result(verdict),
            Err(err) => AdmitResult::from_walls(&[Self::trap_wall(&store, &err)]),
        }
    }

    /// Collect and evaluate an envelope through `aep:envelope/collector::collect`. Trap or fuel counts as DENY.
    pub fn collect_envelope(
        &self,
        proposal_json: &str,
        context_json: &str,
        now_ms: i64,
        now_rfc3339: &str,
    ) -> CollectedEnvelopeResult {
        let deny = |wall: AdmitWall| CollectedEnvelopeResult {
            verdict: AdmitResult::from_walls(&[wall]),
            action_path: String::new(),
            bridge_ts_ms: now_ms,
            evaluation_chain_json: "{}".to_string(),
        };
        let Some(component) = self.components.get(&KernelComponentKind::Envelope) else {
            return deny(AdmitWall::close(
                "wasm.kernel.not_loaded",
                "envelope component is not loaded",
            ));
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return deny(AdmitWall::close("wasm.kernel.linker", e.to_string()));
        }
        if let Err(e) = envelope_world::Envelope::add_to_linker::<
            KernelHostState,
            wasmtime::component::HasSelf<KernelHostState>,
        >(&mut linker, |s| s)
        {
            return deny(AdmitWall::close("wasm.kernel.linker", e.to_string()));
        }
        let mut store = match self.make_store(now_ms, now_rfc3339, now_rfc3339) {
            Ok(s) => s,
            Err(e) => return deny(AdmitWall::close("wasm.kernel.store", e.to_string())),
        };
        let instance = match envelope_world::Envelope::instantiate(&mut store, component, &linker) {
            Ok(inst) => inst,
            Err(err) => return deny(Self::trap_wall(&store, &err)),
        };
        match instance.aep_envelope_collector().call_collect(
            &mut store,
            proposal_json,
            context_json,
        ) {
            Ok(out) => {
                let mut closed = Vec::new();
                let mut open = Vec::new();
                for w in out.walls {
                    if w.closed {
                        closed.push(AdmitWall::close(w.id, w.reason));
                    } else {
                        open.push(AdmitWall::open(w.id));
                    }
                }
                let verdict = if !out.allow && closed.is_empty() {
                    AdmitResult::from_walls(&[AdmitWall::close(
                        "wasm.kernel.empty_deny",
                        "envelope component returned allow = false with empty closed walls",
                    )])
                } else {
                    AdmitResult::new(closed, open)
                };
                CollectedEnvelopeResult {
                    verdict,
                    action_path: out.action_path,
                    bridge_ts_ms: out.bridge_ts_ms,
                    evaluation_chain_json: out.evaluation_chain_json,
                }
            }
            Err(err) => deny(Self::trap_wall(&store, &err)),
        }
    }

    /// Parse and validate GAP v1.3 documents through `aep:policy/evaluator::load-gap`.
    pub fn load_gap(&self, text: &str) -> GapProfileResult {
        let Some(component) = self.components.get(&KernelComponentKind::Policy) else {
            return GapProfileResult {
                valid: false,
                error: Some("policy component is not loaded".to_string()),
                document_count: 0,
                permission_count: 0,
                canonical_json: None,
            };
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return GapProfileResult {
                valid: false,
                error: Some(e.to_string()),
                document_count: 0,
                permission_count: 0,
                canonical_json: None,
            };
        }
        let mut store = match self.make_store(0, "1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z") {
            Ok(s) => s,
            Err(e) => {
                return GapProfileResult {
                    valid: false,
                    error: Some(e.to_string()),
                    document_count: 0,
                    permission_count: 0,
                    canonical_json: None,
                }
            }
        };
        let instance = match policy_world::Policy::instantiate(&mut store, component, &linker) {
            Ok(inst) => inst,
            Err(err) => {
                let wall = Self::trap_wall(&store, &err);
                return GapProfileResult {
                    valid: false,
                    error: Some(wall.reason),
                    document_count: 0,
                    permission_count: 0,
                    canonical_json: None,
                };
            }
        };
        match instance
            .aep_policy_evaluator()
            .call_load_gap(&mut store, text)
        {
            Ok(p) => GapProfileResult {
                valid: p.valid,
                error: p.error,
                document_count: p.document_count,
                permission_count: p.permission_count,
                canonical_json: p.canonical_json,
            },
            Err(err) => {
                let wall = Self::trap_wall(&store, &err);
                GapProfileResult {
                    valid: false,
                    error: Some(wall.reason),
                    document_count: 0,
                    permission_count: 0,
                    canonical_json: None,
                }
            }
        }
    }

    /// Evaluate dynAEP events JSON through `aep:policy/evaluator::dynaep-check`. Trap or fuel counts as DENY.
    pub fn dynaep_check(&self, events_json: &str) -> AdmitResult {
        let Some(component) = self.components.get(&KernelComponentKind::Policy) else {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.not_loaded",
                "policy component is not loaded",
            )]);
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return AdmitResult::from_walls(&[AdmitWall::close(
                "wasm.kernel.linker",
                e.to_string(),
            )]);
        }
        let mut store = match self.make_store(0, "1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z") {
            Ok(s) => s,
            Err(e) => {
                return AdmitResult::from_walls(&[AdmitWall::close(
                    "wasm.kernel.store",
                    e.to_string(),
                )])
            }
        };
        let instance = match policy_world::Policy::instantiate(&mut store, component, &linker) {
            Ok(inst) => inst,
            Err(err) => return AdmitResult::from_walls(&[Self::trap_wall(&store, &err)]),
        };
        match instance
            .aep_policy_evaluator()
            .call_dynaep_check(&mut store, events_json)
        {
            Ok(v) if v.allow => AdmitResult::new(Vec::new(), Vec::new()),
            Ok(v) => {
                let closed: Vec<AdmitWall> = v
                    .closed_ids
                    .into_iter()
                    .enumerate()
                    .map(|(i, id)| {
                        let reason = v.closed_reasons.get(i).cloned().unwrap_or_default();
                        AdmitWall::close(id, reason)
                    })
                    .collect();
                if closed.is_empty() {
                    AdmitResult::from_walls(&[AdmitWall::close(
                        "wasm.kernel.empty_deny",
                        "dynaep component denied without closed wall ids",
                    )])
                } else {
                    AdmitResult::new(closed, Vec::new())
                }
            }
            Err(err) => AdmitResult::from_walls(&[Self::trap_wall(&store, &err)]),
        }
    }

    /// Verify a `LatticeChannelFrame` JSON through `aep:lattice/verifier::verify-frame` using public keys only.
    pub fn verify_lattice_frame(&self, frame_json: &str, key_id: &str) -> LatticeVerifyResult {
        let fail = |reason: String| LatticeVerifyResult {
            valid: false,
            reason: Some(reason),
            frame_digest: None,
            kem_fingerprint: None,
        };
        let Some(component) = self.components.get(&KernelComponentKind::Lattice) else {
            return fail("lattice component is not loaded".to_string());
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return fail(e.to_string());
        }
        if let Err(e) = lattice_world::Lattice::add_to_linker::<
            KernelHostState,
            wasmtime::component::HasSelf<KernelHostState>,
        >(&mut linker, |s| s)
        {
            return fail(e.to_string());
        }
        let mut store = match self.make_store(0, "1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z") {
            Ok(s) => s,
            Err(e) => return fail(e.to_string()),
        };
        let instance = match lattice_world::Lattice::instantiate(&mut store, component, &linker) {
            Ok(inst) => inst,
            Err(err) => return fail(Self::trap_wall(&store, &err).reason),
        };
        match instance
            .aep_lattice_verifier()
            .call_verify_frame(&mut store, frame_json, key_id)
        {
            Ok(v) => LatticeVerifyResult {
                valid: v.valid,
                reason: v.reason,
                frame_digest: v.frame_digest,
                kem_fingerprint: v.kem_fingerprint,
            },
            Err(err) => fail(Self::trap_wall(&store, &err).reason),
        }
    }

    /// Verify a detached ML-DSA-65 signature through `aep:lattice/verifier::verify-detached`.
    pub fn verify_lattice_detached(
        &self,
        payload: &[u8],
        signature: &[u8],
        key_id: &str,
    ) -> LatticeVerifyResult {
        let fail = |reason: String| LatticeVerifyResult {
            valid: false,
            reason: Some(reason),
            frame_digest: None,
            kem_fingerprint: None,
        };
        let Some(component) = self.components.get(&KernelComponentKind::Lattice) else {
            return fail("lattice component is not loaded".to_string());
        };
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        if let Err(e) = add_restricted_wasi_sync(&mut linker) {
            return fail(e.to_string());
        }
        if let Err(e) = lattice_world::Lattice::add_to_linker::<
            KernelHostState,
            wasmtime::component::HasSelf<KernelHostState>,
        >(&mut linker, |s| s)
        {
            return fail(e.to_string());
        }
        let mut store = match self.make_store(0, "1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z") {
            Ok(s) => s,
            Err(e) => return fail(e.to_string()),
        };
        let instance = match lattice_world::Lattice::instantiate(&mut store, component, &linker) {
            Ok(inst) => inst,
            Err(err) => return fail(Self::trap_wall(&store, &err).reason),
        };
        match instance
            .aep_lattice_verifier()
            .call_verify_detached(&mut store, payload, signature, key_id)
        {
            Ok(v) => LatticeVerifyResult {
                valid: v.valid,
                reason: v.reason,
                frame_digest: v.frame_digest,
                kem_fingerprint: v.kem_fingerprint,
            },
            Err(err) => fail(Self::trap_wall(&store, &err).reason),
        }
    }

    /// Evaluate a UCM program through `aep:ucm/engine::eval` with receipt signing delegated
    /// strictly to the native host via `aep:host/signer@2.9.0`.
    pub fn eval_ucm(&self, request_json: &str, issued_at: &str) -> Result<String, String> {
        let component = self
            .components
            .get(&KernelComponentKind::Ucm)
            .ok_or_else(|| "ucm component is not loaded".to_string())?;
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        add_restricted_wasi_sync(&mut linker).map_err(|e| e.to_string())?;
        ucm_world::Ucm::add_to_linker::<
            KernelHostState,
            wasmtime::component::HasSelf<KernelHostState>,
        >(&mut linker, |s| s)
        .map_err(|e| e.to_string())?;
        let mut store = self
            .make_store(0, issued_at, issued_at)
            .map_err(|e| e.to_string())?;
        let instance = ucm_world::Ucm::instantiate(&mut store, component, &linker)
            .map_err(|err| Self::trap_wall(&store, &err).reason)?;
        instance
            .aep_ucm_engine()
            .call_eval(&mut store, request_json)
            .map_err(|err| Self::trap_wall(&store, &err).reason)?
    }

    /// Verify a signed UCM receipt through `aep:ucm/engine::verify`.
    pub fn verify_ucm(&self, request_json: &str) -> Result<String, String> {
        let component = self
            .components
            .get(&KernelComponentKind::Ucm)
            .ok_or_else(|| "ucm component is not loaded".to_string())?;
        let mut linker = Linker::<KernelHostState>::new(&self.engine);
        add_restricted_wasi_sync(&mut linker).map_err(|e| e.to_string())?;
        ucm_world::Ucm::add_to_linker::<
            KernelHostState,
            wasmtime::component::HasSelf<KernelHostState>,
        >(&mut linker, |s| s)
        .map_err(|e| e.to_string())?;
        let mut store = self
            .make_store(0, "1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z")
            .map_err(|e| e.to_string())?;
        let instance = ucm_world::Ucm::instantiate(&mut store, component, &linker)
            .map_err(|err| Self::trap_wall(&store, &err).reason)?;
        instance
            .aep_ucm_engine()
            .call_verify(&mut store, request_json)
            .map_err(|err| Self::trap_wall(&store, &err).reason)?
    }
}
