use aep_ucb_perimeter_v1::{parse_profile, PredicateProfile, WireLimits};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct UcbConfig {
    pub listen_host: String,
    pub listen_port: u16,
    pub data_dir: PathBuf,
    pub manifest_dir: PathBuf,
    pub api_key: Option<String>,
    pub strict_egress: bool,
    pub socket_base: PathBuf,
    pub predicate_profile: PredicateProfile,
    pub wire_limits: WireLimits,
    pub manifest_strict: bool,
    /// Require cryptographic ML-DSA-65 / Ed25519 provenance signatures with freshness
    /// window and nonce on ingest (`UCB_PROVENANCE_STRICT`, default `true`; set `0` for
    /// legacy unsigned fixtures).
    pub provenance_strict: bool,
    /// Require verified, non-revoked AgentMesh `did:aep` identity on protected routes
    /// (`UCB_DID_STRICT=1`, or auto-enabled when trust anchors exist).
    pub did_strict: bool,
    /// Per-agent HTTP requests-per-minute limit (`UCB_RATE_LIMIT_PER_MIN`, default 120; 0 disables).
    pub rate_limit_per_min: u32,
    /// Total concurrent confined validator processes (`UCB_VALIDATE_SLOTS`, default 4).
    pub validate_slots: usize,
    /// Maximum concurrent validator processes per single agent (`UCB_MAX_SLOTS_PER_AGENT`, default 1).
    pub max_slots_per_agent: usize,
    /// Refuse startup when seccomp confinement or `aep-ucb-validate` is unavailable
    /// (`UCB_REQUIRE_CONFINEMENT=1`).
    pub require_confinement: bool,
}

impl UcbConfig {
    pub fn from_env() -> Self {
        let data_dir = std::env::var("AEP_DATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/data/aep"));
        let manifest_dir = std::env::var("AEP_TASK_MANIFEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| data_dir.join("ucb/manifests"));
        let profile_raw = std::env::var("UCB_PREDICATE_PROFILE").ok();
        let predicate_profile =
            parse_profile(profile_raw.as_deref()).unwrap_or(PredicateProfile::PerimeterV1);
        let manifest_strict = std::env::var("UCB_MANIFEST_STRICT")
            .map(|v| v != "0")
            .unwrap_or(true);
        let provenance_strict = std::env::var("UCB_PROVENANCE_STRICT")
            .map(|v| v != "0")
            .unwrap_or(true);
        let did_strict = match std::env::var("UCB_DID_STRICT") {
            Ok(v) => v != "0",
            Err(_) => crate::identity::has_configured_did_anchors(&data_dir),
        };
        let rate_limit_per_min = std::env::var("UCB_RATE_LIMIT_PER_MIN")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(crate::quota::DEFAULT_RATE_LIMIT_PER_MIN);
        let validate_slots = std::env::var("UCB_VALIDATE_SLOTS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|n| n.clamp(2, 16))
            .unwrap_or(crate::quota::DEFAULT_TOTAL_VALIDATE_SLOTS);
        let max_slots_per_agent = std::env::var("UCB_MAX_SLOTS_PER_AGENT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|n| n.clamp(1, validate_slots))
            .unwrap_or(crate::quota::DEFAULT_MAX_SLOTS_PER_AGENT);
        let require_confinement = std::env::var("UCB_REQUIRE_CONFINEMENT")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Self {
            listen_host: std::env::var("UCB_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            listen_port: std::env::var("UCB_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(8412),
            data_dir: data_dir.clone(),
            manifest_dir,
            api_key: std::env::var("UCB_API_KEY").ok(),
            strict_egress: std::env::var("UCB_EGRESS_STRICT")
                .map(|v| v != "0")
                .unwrap_or(true),
            socket_base: std::env::var("AEP_SOCKET_BASE")
                .map(PathBuf::from)
                .unwrap_or_else(|_| data_dir.join("sockets")),
            predicate_profile,
            wire_limits: WireLimits::default(),
            manifest_strict,
            provenance_strict,
            did_strict,
            rate_limit_per_min,
            validate_slots,
            max_slots_per_agent,
            require_confinement,
        }
    }

    /// Build a baseline local configuration rooted at `dir` (convenient for tests and harnesses).
    pub fn for_dir(dir: &std::path::Path) -> Self {
        Self {
            listen_host: String::from("127.0.0.1"),
            listen_port: 8412,
            data_dir: dir.to_path_buf(),
            manifest_dir: dir.join("manifests"),
            api_key: Some(String::from("k")),
            strict_egress: true,
            socket_base: dir.join("sockets"),
            predicate_profile: PredicateProfile::PerimeterV1,
            wire_limits: WireLimits::default(),
            manifest_strict: true,
            provenance_strict: true,
            did_strict: false,
            rate_limit_per_min: 0,
            validate_slots: crate::bridge::VALIDATE_SLOT_LIMIT,
            max_slots_per_agent: crate::bridge::VALIDATE_SLOT_LIMIT,
            require_confinement: false,
        }
    }
}
