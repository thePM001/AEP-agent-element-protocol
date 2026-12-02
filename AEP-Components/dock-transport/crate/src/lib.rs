//! Shared native Rust dock transport foundation for AEP 2.9 Base Node and UCB
//! (AEP29-UCB-006).

pub mod client;
pub mod seal;
pub mod verdict;

pub use aep_dock_line_reader::{read_line_limited, MAX_LINE_BYTES};
pub use aep_dock_post_beat_collect::{
    collect_line, is_applied_allow, is_applied_deny, is_enqueue_ack, PULSE_MS,
};
pub use aep_dock_request_poison::{lock_or_poison, poisoned_lock_message};

pub use client::{send_dock_frame, DockClientError};
pub use seal::{
    parse_docking_port, seal_event_in_process, validate_lattice_log_bin_path, SealedDockFrame,
    SealedEventInput,
};
pub use verdict::{classify_verdict, DockVerdict, DockWireResponse};
