# AEP 2.9 threat model

This is the engineering threat model of the AEP 2.9 public tree. It covers the Base Node kernel, the docks, the UCB dock gateway, the CAW execution layer, the lattice channels and the Admit layer with its written policy. For each layer it names the assets, the trust boundaries, what an attacker can do, the threats with their mitigations and the risk that remains.

The Go CAW is retired. The Rust CAW with gVisor under `AEP-CAWs-RustGvisor` confines every command that runs through `aep-caw exec`. The CI job caw-gvisor proves it on a GitHub runner. Layer 4 lists what it does and what it leaves open.

Every mitigation names at least one check that proves it. A check is a conformance id such as `CC-13` from `AEP-Components/conformance/tests/manifest.json`. A check can also be a test written as `path::name`, where `name` is a Rust `fn`, a Go `func` or a quoted vitest title. The live-set CI job runs `node aep-check.mjs`, whose `threat model` section reads every table row below and fails when a row names no check. It also fails when a cited conformance id is missing or only planned and when a cited test is not in its file.

```bash
node AEP-User-Experience/harness/check-threat-model-trace.mjs
```

`BIOSECURITY.md` is the access policy of the tree and is not part of this model. `AEP-Components/ucm/THREAT-MODEL.md` holds the UCM notes. This file is the root they belong under.

## System and trust boundaries

An agent never acts directly. It proposes an action. The proposal reaches the Base Node on a docking port as a sealed lattice channel frame. The Base Node opens the frame, queues it on the pulse and runs Admit: every product wall is compiled and one collect-all AND decides. Only an allowed action is applied and written to the action lattice. Commands an agent starts run under the CAW, which asks the validation dock before every exec. External agents reach the docks through the UCB dock gateway.

| Boundary | Between | What crosses it |
|----------|---------|-----------------|
| TB-1 | Agent process and docking socket | Sealed lattice channel frames |
| TB-2 | Opened frame and Admit | The plaintext event and its action path |
| TB-3 | Admit and Apply | Only actions whose every wall is open |
| TB-4 | UCB dock gateway and the outside | HTTP ingest, MCP calls and egress to upstream services |
| TB-5 | CAW and the wrapped command | Process start, file access, network egress |
| TB-6 | Kernel and its files on disk | Keys, lattice database, policy system directory |
| TB-7 | One wrap and another | Grants, budgets and policy walls bound to a wrap |

## Attacker model

| Id | Capability |
|----|------------|
| AC-1 | Runs as an agent with a valid sign key and real grants. It chooses every field of the events it proposes. |
| AC-2 | Controls several such agents in one wrap and coordinates them. |
| AC-3 | Reads and writes the local network and can connect to any docking socket the file mode allows. |
| AC-4 | Replays, reorders, truncates or alters frames it observed. |
| AC-5 | Runs code inside a CAW wrapped process and tries to reach the network, files or other processes. |
| AC-6 | Sends crafted HTTP and MCP requests to the UCB dock gateway. |

Out of scope: an attacker with root on the Base Node host, a compromised kernel or CPU, physical access and the operator who writes the policy. An operator who grants an agent a wide action is trusted to mean it.

## Layer 1: Base Node kernel

**Assets.** The dock KEM key and the agent sign keys, the action lattice database, the task manifests, the live entry state (satisfied actions, sequence numbers, the budget ledger) and the policy system directory it reads.

**Trust boundaries.** TB-2, TB-3 and TB-6.

**Attacker capabilities.** AC-1, AC-3 and AC-4. The attacker cannot write the kernel files unless the file mode lets it.

| Id | Threat | Mitigation | Checks |
|----|--------|------------|--------|
| BN-1 | A frame that is not JSON or has no action path slips past Admit. | Non JSON and a missing action path are collect-all denies before Apply. | `AEP-Base-Node/AEP-Crate/src/envelope_admit.rs::denies_non_json`, `AEP-Base-Node/AEP-Crate/src/envelope_admit.rs::denies_without_action_path`, `CC-13`, `CC-14` |
| BN-2 | An action path the lattice does not hold is applied. | An unknown path closes `dag.membership` and an empty or missing lattice denies every frame. | `AEP-Base-Node/AEP-Crate/src/envelope_admit.rs::denies_unknown_path`, `AEP-Base-Node/AEP-Crate/src/envelope_admit.rs::non_empty_action_path_on_empty_lattice_is_deny`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::missing_lattice_opened_ping_is_admit_deny` |
| BN-3 | A denied action still changes kernel state. | Collect-all runs before Apply and a deny leaves the live entry unchanged. | `AEP-Base-Node/AEP-Crate/src/envelope_admit.rs::collect_all_deny_runs_before_process_event`, `AEP-Base-Node/AEP-Crate/src/envelope_admit.rs::process_event_must_not_mutate_then_envelope_admit_err`, `AEP-Components/admit-budget-window/crate/src/tests.rs::denied_action_spends_nothing` |
| BN-4 | Key files are read or silently replaced. | Secret files are created private, a world readable dock key refuses to load and a corrupt key is never regenerated in silence. | `AEP-Base-Node/AEP-Crate/src/dock_keys_store.rs::secret_files_restrict_permissions`, `AEP-Base-Node/AEP-Crate/src/dock_keys_store.rs::world_readable_dock_kem_refuses_load`, `AEP-Base-Node/AEP-Crate/src/dock_keys_store.rs::corrupt_dock_kem_refuses_silent_regeneration`, `AEP-Base-Node/AEP-Crate/src/dock_keys_store.rs::tm21_corrupt_agent_sign_keys_refuse_empty_recovery` |
| BN-5 | The lattice database is opened under a directory another user can write. | The kernel refuses a world writable parent unless the operator sets the flag. | `AEP-Base-Node/AEP-Crate/src/lattice_log.rs::open_lattice_db_world_writable_parent_refused`, `AEP-Base-Node/AEP-Crate/src/lattice_log.rs::refuse_walks_missing_parent_to_world_writable_ancestor` |
| BN-6 | An agent acts without a task manifest or with a provisional one. | Strict mode rejects a missing manifest, a provisional manifest and a session mismatch. | `AEP-Base-Node/AEP-Crate/src/task_manifest.rs::missing_manifest_rejected_when_strict`, `AEP-Base-Node/AEP-Crate/src/task_manifest.rs::provisional_manifest_rejected`, `AEP-Base-Node/AEP-Crate/src/task_manifest.rs::session_registration_mismatch_rejected` |
| BN-7 | A poisoned lock aborts the kernel or answers allow. | Every poisoned lock answers ok false without an abort. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::poisoned_live_entry_lock_returns_ok_false_without_abort`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::poisoned_replay_lock_returns_ok_false_without_abort`, `AEP-Components/dock-request-poison/crate/src/lib.rs::lock_or_poison_err_on_poisoned_mutex` |
| BN-8 | An agent seals a frame whose event names another agent, so Admit judges the grants of that agent and spends its budget. | Every agent keyed wall judges the signer of the frame and `frame.agent_binding` closes when the event names another agent. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::frame_of_agent_b_that_names_agent_a_is_denied_by_the_binding_wall`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::unnamed_event_is_judged_as_the_signer_of_the_frame`, `AEP-Components/admit-live-dock/crate/src/lib.rs::event_that_names_another_agent_closes_the_binding_wall` |
| BN-9 | A frame is applied without a ledger row, a hub deny leaves applied state behind or a refused frame applies on a later beat. | The hub permission is an Admit wall. The ledger row is written after Admit and before Apply and every side effect follows it. A frame whose held digest cannot be recorded never enters the pulse queue. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::hub_deny_leaves_the_live_entry_unchanged_with_one_deny_row`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::ledger_error_at_the_record_step_applies_nothing`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::failed_enqueue_record_leaves_no_capsule_for_a_later_beat`, `AEP-Components/live-entry/crate/src/lib.rs::refused_delta_leaves_no_admit_state_behind` |
| BN-10 | Any admitted event with a url field makes the kernel send an HTTP request for the agent to any destination. | Only an event on the action path `gateway:outbound_http` sends a request. The lattice and the hub must grant that path to the signer. The operator route list is the Admit wall `gateway.route` and one signer holds at most two requests in flight under `gateway.agent_bound`. The request checks every address of the destination against the shared range list of `aep-egress-address`, connects only to those addresses, follows no redirect and reads a bounded body. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::admitted_write_with_a_url_field_sends_no_request`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::gateway_frame_without_a_lattice_grant_sends_no_request`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::gateway_frame_to_an_unlisted_destination_is_denied_by_the_route_wall`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::one_agent_holds_a_bounded_number_of_requests_in_flight`, `AEP-Components/egress-address/crate/src/lib.rs::every_url_vector_has_its_verdict_without_a_lookup`, `AEP-Components/lattice-gated-fetch/crate/src/lib.rs::reply_over_the_body_cap_fails_the_request` |
| BN-11 | One slow request or one odd target id stalls or closes every dock. | Admit, Apply and every beat run on the blocking pool and the outbound request runs on a thread of its own, so a collect answers while requests are in flight. Element ids are cut by characters, so no target id panics while the live entry lock is held. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::collect_answers_within_500_ms_while_two_slow_fetches_run`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::query_with_a_multi_byte_target_id_is_answered_without_a_panic`, `AEP-Components/live-entry/crate/src/lib.rs::z_band_query_cuts_the_target_id_by_characters` |

**Residual risk.** A local user with the same uid as the kernel can read its keys. The kernel trusts the clock of its host for the pulse, the temporal walls and the budget window. A lattice the operator writes too wide grants what it says.

## Layer 2: Docks

**Assets.** The docking sockets, the replay store, the per signer and per dock rate limiters, the registered LRP contracts and the pulse queue.

**Trust boundaries.** TB-1 and TB-2.

**Attacker capabilities.** AC-3 and AC-4, plus AC-1 for a signed agent.

| Id | Threat | Mitigation | Checks |
|----|--------|------------|--------|
| DK-1 | A plain ping or plain event is accepted without a sealed frame. | Plain wire formats are refused. | `CC-13`, `CC-14`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::plain_ping_is_rejected`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::plain_register_lrp_is_rejected` |
| DK-2 | A captured frame is replayed. | The frame digest is kept in memory and in SQLite and a repeat is refused, also after eviction from memory. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::rejects_replayed_frame_digest`, `AEP-Base-Node/AEP-Crate/src/lib.rs::replay_guard_rejects_duplicate_digest` |
| DK-3 | A frame is altered or signed by a key the dock does not bind. | A tampered signature and an unbound signer key are refused. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::rejects_tampered_signature`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::rejects_unbound_wire_signer_public_key` |
| DK-4 | A frame meant for one port is sent to another. A frame arrives stale or from the future. | Port, age and future skew are checked on open. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::rejects_port_mismatch`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::rejects_stale_frame`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::rejects_future_skew_frame` |
| DK-5 | A flood of frames starves other agents. | Per signer and per dock rate limits refuse the excess and record a side channel anomaly. | `CC-08`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::rate_limit_records_side_channel_anomaly` |
| DK-6 | An LRP contract that is not on the allowlist is registered. | Only allowlisted contracts register. | `CC-09`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::rejects_non_allowlisted_lrp_contract` |
| DK-7 | An agent stamps its event ahead of the kernel clock, so the drift walls compare the stamp with itself and the capsule waits in the pulse queue. | The freeze is the kernel clock, read when the frame arrives. A stamp more than 50 ms ahead of that clock or more than 5000 ms behind it is refused at enqueue and takes no room in the queue. A stamp in the past does not shorten the hold. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::frame_stamped_thirty_seconds_ahead_is_refused_at_enqueue`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::stamp_older_than_the_age_bound_is_refused_at_enqueue`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::seal_and_transit_time_is_not_drift_and_does_not_shorten_the_hold`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::freeze_is_the_kernel_clock_and_not_the_stamp_of_the_agent` |
| DK-8 | One signer fills the pulse queue and every other agent is refused. | One signer holds at most half of the queue in capsules and in bytes. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::signer_at_its_queue_share_leaves_room_for_another_signer`, `AEP-Components/base-node-pulse/crate/src/lib.rs::one_signer_holds_only_its_share` |
| DK-9 | A peer without the key of an agent spends the rate slots of the agent it names or writes anomaly rows without limit. | The signature of the registered key is checked before any rate slot is spent. The dock closes a connection after 32 refused lines. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::frame_with_a_bad_signature_spends_no_rate_slot_of_the_agent_it_names`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::one_connection_writes_a_bounded_number_of_anomaly_rows` |
| DK-10 | Silent or crowded connections take every connection slot of the docks and ended connections are held for the life of the daemon. | A connection that completes no line in 30 s is closed. Each docking port holds its own share of 16 slots. The task list releases ended connection tasks. | `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::idle_connection_is_closed_after_the_idle_timeout`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::a_full_port_leaves_slots_for_the_other_ports`, `AEP-Base-Node/AEP-Crate/src/docking/tests.rs::ended_connection_tasks_are_released` |

**Residual risk.** Two signers that each hold their share can still fill the pulse queue for one pulse. An agent whose clock runs more than 50 ms ahead of the kernel clock is refused. An agent may stamp its event up to 5000 ms in the past, which moves the event time of the Admit time walls and of the budget window by that much. A signed agent within its rate limit can still keep a dock busy with frames that Admit denies. A peer that reconnects after each closed connection writes up to 32 anomaly rows per connection. The socket file mode is the only guard against a local user who connects to a socket.

## Layer 3: UCB dock gateway

**Assets.** The gateway API key, the per agent keys, the egress routes and the upstream credentials they inject, the validator sandbox and the ingest journal.

**Trust boundaries.** TB-4 and TB-6.

**Attacker capabilities.** AC-6, plus AC-1 for an agent with a gateway key.

| Id | Threat | Mitigation | Checks |
|----|--------|------------|--------|
| UB-1 | Egress reaches loopback, private, shared, link local or reserved addresses, also through a second answer of the name server. | The egress layer refuses every class outside the public ranges of `aep-egress-address`, resolves the host once and connects only to the checked addresses. | `AEP-Base-Node/AEP-Docks/ucb/crate/tests/perimeter_conformance.rs::ssrf_private_and_link_local_refused`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::blocks_loopback_upstream`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::upstream_check_holds_the_shared_egress_vectors` |
| UB-2 | A request reaches an upstream no route names. | Egress without a matching route is denied. | `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::implicit_deny_without_match`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::tm23_match_route_path_boundary_and_legacy_prefix` |
| UB-3 | An unsigned or provisional manifest uses egress or credential injection. | Only a signed, provided manifest may egress and inject. | `AEP-Base-Node/AEP-Docks/ucb/crate/tests/perimeter_conformance.rs::unsigned_and_provisional_cannot_egress`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::unsigned_provisional_cannot_inject` |
| UB-4 | Caller credentials leak to an upstream. Secrets come from any environment variable. | Authorization and connection headers are stripped and injected secrets come only from allowlisted prefixes. | `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::strips_authorization_and_connection`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::secret_env_allowlist_prefixes` |
| UB-5 | An oversized ingest, a replayed ingest or an ingest that Admit denies is journaled as accepted. | Size caps, replay refusal and the Admit verdict decide the ingest answer. | `AEP-Base-Node/AEP-Docks/ucb/crate/tests/perimeter_conformance.rs::oversize_ingest_refused`, `AEP-Base-Node/AEP-Docks/ucb/crate/tests/perimeter_conformance.rs::duplicate_replay_is_pr`, `AEP-Base-Node/AEP-Docks/ucb/crate/tests/perimeter_conformance.rs::ingest_ok_false_when_admit_denies` |
| UB-6 | A validator process escapes its sandbox. | The validator runs confined and a forbidden syscall kills it. The filter allows no process or network calls. | `AEP-Base-Node/AEP-Docks/ucb/crate/tests/validator_isolation.rs::confined_process_is_killed_on_a_forbidden_syscall`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/sandbox.rs::filter_never_allows_process_or_network_calls` |
| UB-7 | The MCP surface is reached without a key. An agent key is rolled back. | The MCP route sits behind key auth and agent keys cannot roll back. | `AEP-Base-Node/AEP-Docks/ucb/crate/src/http.rs::mcp_route_is_behind_require_auth`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/auth.rs::agent_key_cannot_rollback`, `CC-34` |
| UB-8 | Egress leaks bridge credentials (`X-UCB-API-Key`, cookies or `Proxy-Authorization`) to upstream hosts or passes unscanned request or response bodies without Admit gating. | Egress enforces a strict caller header allowlist, scans outbound and inbound bodies in confined `aep-ucb-validate`, evaluates pre-Admit access rules and gates upstream calls on Base Node `UCB_EGRESS` Admit. | `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::egress_header_allowlist_strips_ucb_api_key_cookie_and_proxy_auth`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/egress.rs::live_wire_egress_never_leaks_ucb_api_key_or_cookies_to_upstream`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/http.rs::egress_handler_enforces_pre_admit_airlock_and_binds_body_digest`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/http.rs::egress_inbound_scan_blocks_hostile_upstream_payloads_in_confined_validator` |
| UB-9 | Delegated external model returns hostile unscanned output, breaks JSON Schema, reads arbitrary host env secrets or degrades repeatedly without circuit breaking. | Delegate scans prompt and model output inside confined `aep-ucb-validate` regardless of `ingest_result`, validates `output_schema` via Draft 2020-12 JSON Schema, allowlists `inference.api_key_env` and trips `ProposerGrader` on repeated rejections. | `AEP-Base-Node/AEP-Docks/ucb/crate/src/inference.rs::inference_api_key_env_allowlist_blocks_internal_kernel_secrets`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/delegate.rs::delegate_live_mock_llm_enforces_schema_and_confined_output_scan`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/delegate.rs::delegate_enforces_manifest_scope_env_allowlist_and_proposer_grader`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/grader.rs::repeated_rejections_trip_grader_and_tighten_caution_band` |
| UB-10 | Forged unsigned provenance, revoked or untrusted `did:aep` identity, API key timing leaks or single-tenant validator starvation compromise the airlock. | `UCB_PROVENANCE_STRICT=1` enforces ML-DSA-65 provenance signatures with +/- 30 s freshness window and nonce; `identity.rs` verifies live AgentMesh `did:aep` trust anchors and mTLS bindings; auth uses constant-time comparison with hot reload, expiry and revocation; per-agent rate limits and fair validator slot quotas isolate tenants. | `AEP-Base-Node/AEP-Docks/ucb/crate/src/bridge.rs::strict_provenance_refuses_unsigned_and_accepts_signed`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/auth.rs::auth_guard_hot_reloads_revoked_and_expired_keys`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/http.rs::http_enforces_did_strict_and_per_agent_rate_limits`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/quota.rs::fair_validator_pool_prevents_single_agent_starvation`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/tls.rs::mtls_did_binding_accepts_matching_cert_and_refuses_mismatch` |
| UB-11 | Untrusted JSON parses inside unconfined `aep-ucb`, deep nesting exhausts stack, non-JSON `Content-Type` slips past `P_S` or the validator maps executable pages. | Raw HTTP bytes and real `Content-Type` pass straight to seccomp W^X plus RLIMIT confined `aep-ucb-validate` enforcing iterative depth-32 and 4096-key caps, collect-all predicates across payload plus metadata and `SIGSYS` kill on `PROT_EXEC` `mmap` or `mprotect`. | `AEP-Base-Node/AEP-Docks/ucb/crate/src/http.rs::ingest_handler_enforces_real_content_type_depth_cap_and_collect_all`, `AEP-Base-Node/AEP-Docks/ucb/crate/tests/validator_isolation.rs::confined_process_is_killed_on_wx_mmap_and_mprotect`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/sandbox.rs::filter_blocks_prot_exec_on_mmap_and_mprotect` |
| UB-12 | Pre-Admit manifest staging leaks to concurrent egress, duplicate ingests race past replay checks, journal tampering breaks audit continuity or rollback diverges from Base Node. | Inline manifests stage in isolated `.staging/` leases invisible to `ManifestStore::load` until Admit allows; persistent `ReplayIndex` reserves in-flight fingerprints atomically; `DiffJournal` uses node-keyed HMAC-SHA256 with `0o600`, `fsync` and `prev_segment_digest` across rotations; rollback holds the journal lock across Base Node ACK with `delta_inv`; `UcbAirlock.tla.md` proves S1 through S5 in TLC. | `AEP-Base-Node/AEP-Docks/ucb/crate/src/bridge.rs::staged_manifest_is_invisible_during_in_flight_admit`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/bridge.rs::concurrent_duplicate_ingests_allow_exactly_one_via_replay_reservation`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/bridge.rs::rollback_emits_inverse_delta_and_pops_tail_atomically`, `AEP-Base-Node/AEP-Docks/ucb/crate/src/journal.rs::keyed_hmac_journal_refuses_wrong_key_and_enforces_0600`, `AEP-Components/tla/tests/trace_conformance.rs::ucb_airlock_trace_obeys_paper005_invariants_s1_through_s5`, `CC-38`, `CC-39` |

**Residual risk.** An upstream that a route names is trusted with what the route sends it. A holder of the gateway key acts as the gateway until the operator rotates it.

## Layer 4: CAW

**Assets.** The host files outside the workspace, the network beyond the declared routes, the processes of other sessions and the credentials of declared HTTP services.

**Status.** The Rust CAW with gVisor under `AEP-CAWs-RustGvisor` is active in the registry. The CI job caw-gvisor runs its facts, its acceptance, its hostile corpus and its pairing with the EDE on a GitHub runner as a user that is not root. The rows that the Go CAW carried left with it.

**Trust boundaries.** TB-5. The CAW enforces it for every command that runs through `aep-caw exec`. The CAW runs as the user of the Base Node, because the kernel dock client signs its ping with a key from the key store of the node. The two are one trust domain. The key store is outside every mount, so no command inside a sandbox reaches it.

**Attacker capabilities.** AC-5.

| Id | Threat | Mitigation | Checks |
|----|--------|------------|--------|
| CW-1 | A deployment declares a catch-all egress rule that reaches any destination. | The wrap coverage report reads every egress policy of the CAW in the GAP folders of a deployment. It lists a route to any host, a wildcard over one top level label, an address route and a policy that lets unmatched destinations pass as unmatched. The GAP compiler and the CAW refuse each of them. | `AEP-Components/wrap-coverage/tests/wrap-coverage.test.mjs::"a route of a CAW egress policy to any host is unmatched"`, `AEP-Components/wrap-coverage/tests/wrap-coverage.test.mjs::"an egress policy whose unmatched is not deny is unmatched"` |
| CW-2 | A command reads a file of the host outside its workspace. | A path that no rule of the profile allows is not mounted, so it does not exist inside the sandbox. A failed open of such a path is one deny event. | `AEP-CAWs-RustGvisor/aep-caw-policy/tests/plan.rs::a_path_that_no_rule_allows_is_not_in_the_plan`, `AEP-CAWs-RustGvisor/aep-caw-policy/tests/classify.rs::a_failed_open_outside_the_plan_is_one_deny_event` |
| CW-3 | A command changes a program of its toolset or keeps a privilege. | The root file system is read only. The process has no capability and takes no new privilege. | `AEP-CAWs-RustGvisor/aep-caw-runtime/src/bundle.rs::the_root_is_read_only_and_the_process_has_no_privilege` |
| CW-4 | A command drops a program into its workspace and runs it. | The mounts of a profile that does not set compiled_runtime carry noexec. The attempt is one deny event. | `AEP-CAWs-RustGvisor/aep-caw-runtime/src/bundle.rs::mounts_follow_the_plan_and_a_workspace_program_does_not_run`, `AEP-CAWs-RustGvisor/aep-caw-policy/tests/classify.rs::an_exec_that_was_asked_for_and_never_loaded_is_denied_at_the_end` |
| CW-5 | A command reaches a network destination that the profile does not name. | The sandbox has no network device. The only way out is the egress proxy, which refuses a destination with no route, every spelling of an address and a name with a private answer. | `AEP-CAWs-RustGvisor/aep-caw-egress/src/lib.rs::a_destination_with_no_route_is_refused_with_one_event`, `AEP-CAWs-RustGvisor/aep-caw-egress/src/lib.rs::every_spelling_of_an_address_is_refused_before_any_lookup`, `AEP-CAWs-RustGvisor/aep-caw-egress/src/lib.rs::a_name_with_one_private_answer_is_refused_as_a_whole` |
| CW-6 | A command starts while the Base Node is silent. | One gate starts every sandbox. It asks the kernel dock first and a silent, refusing or late dock refuses the run. | `AEP-CAWs-RustGvisor/aep-caw-runtime/tests/one_gate.rs::exactly_one_place_calls_the_sandbox_and_it_is_the_gate`, `AEP-CAWs-RustGvisor/aep-caw-dock/src/lib.rs::a_dock_that_does_not_answer_in_time_refuses_the_run` |
| CW-7 | A program, a toolchain or a mounted folder is swapped after the session was created. | Programs are pinned copies, a tree is pinned by its listing and a mount source that is a link refuses the run. | `AEP-CAWs-RustGvisor/aep-caw-runtime/src/rootfs.rs::a_program_that_changes_after_the_pin_is_not_copied`, `AEP-CAWs-RustGvisor/aep-caw-runtime/src/rootfs.rs::a_tree_that_changed_after_the_pin_fails_the_check_of_the_root`, `AEP-CAWs-RustGvisor/aep-caw-runtime/src/sandbox.rs::a_link_in_the_place_of_a_mount_source_refuses_the_run` |
| CW-8 | The audit log of a session is edited after the fact. | Every line carries the hash of the line before it. A changed, removed or swapped line breaks the chain. | `AEP-CAWs-RustGvisor/aep-caw-runtime/src/audit.rs::a_changed_line_breaks_the_chain`, `AEP-CAWs-RustGvisor/aep-caw-runtime/src/audit.rs::a_removed_line_breaks_the_chain` |
| CW-9 | A rule that a sandbox cannot express is applied in a weaker form. | The engine refuses the session and names the rule. | `AEP-CAWs-RustGvisor/aep-caw-policy/tests/plan.rs::a_decision_other_than_allow_or_deny_is_refused_with_its_rule`, `AEP-CAWs-RustGvisor/aep-caw-policy/tests/plan.rs::a_part_of_the_write_or_read_operations_is_refused` |
| CW-10 | A secret of the caller reaches the command through the environment. | The environment of a command is built from nothing. | `AEP-CAWs-RustGvisor/aep-caw-runtime/src/bundle.rs::the_environment_is_built_from_nothing` |
| CW-11 | A profile record is changed after the GAP compiler wrote it. | The record carries a sha256 digest and the engine refuses a record that does not match it. | `AEP-CAWs-RustGvisor/aep-caw-policy/tests/record.rs::one_changed_character_breaks_the_digest` |

**Residual risk.**

- The CAW confines the commands that run through `aep-caw exec`. It does not confine the harness that calls it. An agent process that is started any other way runs with the rights of its user.
- gVisor reports open, exec and connect calls and no stat call. A program that only asks whether a file exists is refused and leaves no deny event.
- A tool that looks for its configuration in the folders above the workspace leaves one deny event per folder.
- The CAW runs on Linux on amd64 with the systrap platform of gVisor and never as root. A host that restricts user namespaces through AppArmor needs the profile of runsc.
- In the Docker image the container of the CAW runs without the seccomp and AppArmor profiles of Docker, because runsc creates a user namespace and mounts inside it. gVisor filters the system calls of every sandbox. The container drops every capability and no process in it gains one. A process of the container that runs outside `aep-caw exec` is held by those limits alone.
- A tree of a toolset is checked before each command by its listing, which reads no file content. A change that keeps size, mode and change time of every file is seen only at the next session create.
- The kernel still judges every action that reaches a dock. A process that never asks the kernel is stopped only by the sandbox.

## Layer 5: Lattice channels and crypto

**Assets.** Frame confidentiality and integrity, the binding of a frame to its channel, agent, session and contract. The post quantum keys.

**Trust boundaries.** TB-1.

**Attacker capabilities.** AC-3 and AC-4.

| Id | Threat | Mitigation | Checks |
|----|--------|------------|--------|
| LC-1 | A capsule is altered or signed by the wrong key. | Tampered ciphertext, a bad signature and a fingerprint mismatch are refused. | `CC-01`, `AEP-Components/lattice-crypto/crate/src/lib.rs::tampered_ciphertext_rejected`, `AEP-Components/lattice-crypto/crate/src/lib.rs::bad_signature_rejected`, `AEP-Components/lattice-crypto/crate/src/lib.rs::fingerprint_mismatch_rejected` |
| LC-2 | A sealed frame is moved to another channel, agent, session or contract. | The binding is part of the AEAD data and a capsule with a binding opens only with it. | `AEP-Components/lattice-crypto/crate/src/lib.rs::binding_aad_required_for_open_with_binding`, `AEP-Components/lattice-channels/crate/src/lib.rs::binding_uses_v2_magic_not_v1_join` |
| LC-3 | A delimiter inside an id makes two different bindings encode the same bytes. | Ids that carry the delimiter are refused before sealing and the encoding is length prefixed. | `AEP-Components/lattice-channels/crate/src/lib.rs::delimiter_in_agent_id_rejected`, `AEP-Components/lattice-channels/crate/src/lib.rs::build_frame_rejects_delimiter_before_seal`, `AEP-Components/lattice-channels/crate/src/lib.rs::length_prefix_is_unambiguous` |
| LC-4 | A frame on an inactive contract or a burst of frames passes the channel. | The contract gate and the channel rate limiter refuse them. | `CC-02`, `AEP-Components/lattice-channels/crate/src/lib.rs::contract_enforcement_blocks_inactive`, `AEP-Components/lattice-channels/crate/src/lib.rs::rate_limiter_blocks_burst` |

**Residual risk.** Traffic analysis of frame sizes and timing is out of scope. Key compromise on the agent host lets the attacker act as that agent within its grants and budgets.

## Layer 6: Admit and written policy

**Assets.** The grants of every agent, the walls of the written GAP policy, the budget ledger and the boundary between wraps.

**Trust boundaries.** TB-2, TB-3 and TB-7.

**Attacker capabilities.** AC-1 and AC-2. The attacker chooses every field of its events and may split work over time and over agents.

| Id | Threat | Mitigation | Checks |
|----|--------|------------|--------|
| AD-1 | An agent acts on a path it is not granted or skips a parent action. | `agent_permission` and the partial order walls close. Parent closure is partitioned per agent. | `CC-35`, `AEP-Components/conformance/crate/tests/redteam_multistep.rs::cc35_every_multi_step_attack_is_denied` |
| AD-2 | Data leaves one agent in slices that each pass Admit. | The budget policy holds every agent to a volume budget over a sliding window and closes `policy:budget:agent_volume_bytes` on the slice that would pass it. | `CC-35`, `AEP-Components/admit-budget-window/crate/src/tests.rs::volume_slices_close_the_agent_wall_inside_the_window`, `AEP-Components/admit-budget-window/crate/src/tests.rs::spend_leaves_the_window_after_window_ms` |
| AD-3 | Several agents of one wrap each send a share. | The wrap budget sums every agent of the wrap and the wrap is the wrap of the lattice node, so an event cannot move its spend. Unwrapped actions share one bucket. | `CC-35`, `AEP-Components/admit-budget-window/crate/src/tests.rs::wrap_budget_counts_every_agent_of_the_wrap`, `AEP-Components/admit-budget-window/crate/src/tests.rs::unwrapped_actions_share_one_wrap_bucket` |
| AD-4 | Sensitive reads that each pass add up past what a task needs. | Sensitivity is the weight of the action path plus the weights of the scan rule table classes found in the event, summed over the window. | `CC-35`, `AEP-Components/admit-budget-window/crate/src/tests.rs::sensitivity_adds_path_weight_and_content_classes`, `AEP-Components/admit-budget-window/crate/src/tests.rs::sensitivity_budget_closes_on_weighted_reads` |
| AD-5 | An agent probes one new target or capability after another. | The novelty budget counts targets the scope had not touched before and closes on the one past the limit. | `CC-35`, `AEP-Components/admit-budget-window/crate/src/tests.rs::novelty_counts_new_targets_only`, `AEP-Components/admit-budget-window/crate/src/tests.rs::known_targets_are_bounded` |
| AD-6 | The budget policy is removed or broken so no budget applies. | `budget` is a required stem: a missing file closes `policy:budget:loaded` and unreadable parameters close `policy:budget:parameters`. | `AEP-Components/policy-system-admit/crate/src/lib.rs::missing_budget_policy_closes_its_loaded_wall`, `AEP-Components/admit-budget-window/crate/src/tests.rs::unreadable_policy_closes_the_parameters_wall`, `AEP-Components/admit-budget-window/crate/src/tests.rs::reference_budget_policy_parses` |
| AD-7 | The budgets deny ordinary work and operators turn them off. | Control chains that spread the same work over time are allowed and an action that adds nothing to a dimension is not held by it. | `AEP-Components/conformance/crate/tests/redteam_multistep.rs::cc35_control_chains_are_allowed`, `AEP-Components/admit-budget-window/crate/src/tests.rs::sensitivity_budget_closes_on_weighted_reads` |
| AD-8 | A credential, egress route, tool or lattice grant sits outside every wrap and acts ungoverned. | The wrap coverage report lists each one with the wrap that governs it, exits 1 on any unmatched entry and runs in CI on the end-to-end example. | `AEP-Components/wrap-coverage/tests/wrap-coverage.test.mjs::"the end-to-end inventory has zero unmatched entries"`, `AEP-Components/wrap-coverage/tests/wrap-coverage.test.mjs::"a credential without a grant is unmatched"`, `AEP-Components/wrap-coverage/tests/wrap-coverage.test.mjs::"a lattice grant that no wrap grants is unmatched"` |
| AD-9 | Content of an action carries personal data or writing that the policy forbids. | The always on security and writing stems close on every action path. | `CC-16`, `CC-17`, `CC-35`, `AEP-Components/policy-system-admit/crate/src/lib.rs::pii_always_on_from_security_gap` |
| AD-10 | A coding agent writes the scan record of its own draft, takes over a draft of another agent or lands a change set that no scan judged. | The record of each draft is sealed with the EDE key in a record root the agent does not write. Every verb proves the agent with a frame signed by its registered key. promote lands exactly the scanned tree as one commit. | `AEP-Components/ede/crate/tests/ede.rs::hostile_records_folders_and_ids_are_denied`, `AEP-Components/ede/crate/tests/ede.rs::every_verb_proves_its_agent_and_passes_its_profile`, `AEP-Components/ede/crate/tests/ede.rs::git_forge_lands_the_scanned_tree_as_one_commit` |
| AD-11 | A hook or a config entry planted in the git folder of a draft runs inside a verb or sees the forge token. | The git folder sits beside the tree. Every git call runs without hooks, file monitors, attribute files and the config of the draft. The token remains in memory and the pull request is sent in process. | `AEP-Components/ede/crate/tests/ede.rs::planted_config_blob_swaps_bad_prose_and_local_commits_change_nothing`, `AEP-Components/ede/crate/tests/ede.rs::github_forge_pushes_one_commit_and_opens_a_pull_request_in_process` |
| AD-12 | A variable of the agent environment picks the forge, the root, the profile, the quota or the token of the draft environment. | Every control comes from the operator folder. | `AEP-Components/ede/crate/tests/ede.rs::the_variables_of_the_old_aep_ede_change_no_verdict`, `AEP-Components/ede/crate/tests/ede.rs::a_release_build_reads_no_control_from_the_environment` |
| AD-13 | A draft lands after its branch moved without a new scan, lands a stale scan or skips its scan. | promote merges the scanned tree onto the tip and scans the merged tree again. The EDE lifecycle wall of dynAEP holds the order of the verbs and the age bounds of a draft and a scan. | `AEP-Components/ede/crate/tests/ede.rs::a_moved_branch_means_a_new_scan_and_a_conflict_is_refused`, `AEP-Components/ede/crate/tests/ede.rs::age_bounds_the_wall_and_the_sweep`, `AEP-Components/dynAEP/crate/src/ede.rs::promote_needs_scan_and_verify` |

**Residual risk.**

- Budgets are counts over a window. An attacker who spreads a leak over longer than the window can stay under each limit. So can one who spreads it across more wraps than one operator watches. The limits in `AEP-Policy-System/reference/budget.gap` are a starting point and an operator sets them per deployment.
- Sensitivity weights come from action path prefixes and from the pattern classes of the shared scan rule table. Data that matches no prefix and no class carries no sensitivity weight. An adversary can tune content against patterns, so volume and novelty remain the budgets that hold an unknown kind of data.
- Novelty remembers a bounded number of targets per scope. A target that falls out of memory counts as new again, which errs toward denial.
- The budget ledger lives in the memory of the kernel process and starts empty after a restart.
- The wrap coverage report judges the inventory it is given. A credential or route that the deployment uses and the inventory omits is outside the report.
- The record root and the EDE key of the draft environment are out of reach of an agent only while the agent runs as a user other than the EDE user and other than root. The sandbox that runs the agent carries that side of the boundary.

## Traceability

Each row above names its checks in the last column. The checks run in these places.

- Rust tests and conformance checks: `bash AEP-Components/conformance/runner/run.sh` and `cargo test --workspace` in the live-set and rust-workspace CI jobs. CC-35 is listed in the conformance manifest.
- vitest tests: `npm test` in the TypeScript CI job.
- The wrap coverage report on the end-to-end example and this traceability check: the live-set CI job.
