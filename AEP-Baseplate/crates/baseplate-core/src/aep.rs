//! AEP 2.9 Scenegraph registration and live AI dynamic UI mutation engine for NLA Baseplate.
//!
//! `WIDGETS` is the single authoritative catalog of every UI surface and control in Baseplate.
//! Every rendered DOM node stamps `data-aep-id="BP-..."`, `data-aep-registry="aep-baseplate"`,
//! and `data-aep-registered="1"`. AI agents and operators can inspect the live scenegraph and
//! dynamically mutate visibility, labels, highlights, ordering, or inject custom cards via
//! `/api/aep/scenegraph/mutate`, with changes streamed to connected browsers over SSE.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{CoreError, Home};

pub const APP_ID: &str = "aep-baseplate";
pub const SURFACE: &str = "/baseplate";

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Widget {
    pub id: &'static str,
    pub kind: &'static str,
    pub role: &'static str,
    pub parent: &'static str,
    pub z: u8,
    pub visible: bool,
    pub skin: &'static str,
    pub states: &'static str,
    pub function: &'static str,
}

#[allow(clippy::too_many_arguments)]
const fn w(
    id: &'static str,
    kind: &'static str,
    role: &'static str,
    parent: &'static str,
    z: u8,
    visible: bool,
    skin: &'static str,
    states: &'static str,
    function: &'static str,
) -> Widget {
    Widget {
        id,
        kind,
        role,
        parent,
        z,
        visible,
        skin,
        states,
        function,
    }
}

/// Complete AEP 2.9 Scenegraph catalog for NLA Baseplate (parents before children).
pub const WIDGETS: &[Widget] = &[
    // ---- Root shell
    w("BP-PG-00001", "page", "shell", "none", 0, true, "page", "system workspace routines policies evidence intent agentmesh apps nodelets models runspaces settings connector output wall component health", "Root page of NLA Baseplate holding 56 px top bar, home-hub static left menu, main viewport, floating layer and overlay host."),
    w("BP-TB-00001", "topbar", "header-bar", "BP-PG-00001", 20, true, "topbar", "nominal warning critical verified", "56 px top bar carrying large Back bezel, Canvas jump, smaller Forward button, Undo/Redo controls, brand hexagon, active breadcrumb, posture pill, health dot and Command Palette trigger."),
    w("BP-RL-00001", "sidebar", "app-rail", "BP-PG-00001", 18, true, "rail", "home-visible page-hidden", "Fixed 224 px left navigation menu shown only on the System Canvas hub and hidden on opened full-viewport pages."),
    w("BP-MN-00001", "main", "main-stage", "BP-PG-00001", 10, true, "page", "system workspace routines policies evidence intent agentmesh apps nodelets models runspaces settings connector output wall component health", "Primary full-viewport stage rendering the active Baseplate page module."),
    w("BP-FL-00001", "layer", "floating-layer", "BP-PG-00001", 40, true, "panel", "idle open", "Floating layer hosting detached chats, Validation System chat, creation drawers, Help modal and AI widgets."),
    w("BP-OV-00001", "overlay", "overlay-host", "BP-PG-00001", 80, false, "dialog", "empty open", "Modal overlay host for Ctrl K command palette, QR pairing and destructive confirmations."),
    w("BP-NT-00001", "toast", "notice-bar", "BP-PG-00001", 90, false, "message", "empty shown", "Transient notice strip showing API feedback or policy refusals."),

    // ---- 56 px top bar navigation bezel, forward and undo/redo controls
    w("BP-BR-00001", "brand", "brand-lockup", "BP-TB-00001", 20, true, "brand", "nominal warning critical verified", "Ambient-synced flat-top NLA hexagon and Baseplate title returning to System Canvas."),
    w("BP-TB-00002", "button", "nav-back-bezel", "BP-TB-00001", 20, true, "bezel-back", "enabled disabled", "Large reachable Back bezel returning to the previous step or System Canvas."),
    w("BP-TB-00003", "output", "active-breadcrumb", "BP-TB-00001", 20, true, "breadcrumb", "shown", "Concise active location breadcrumb in the 56 px top bar."),
    w("BP-TB-00004", "button", "command-palette-trigger", "BP-TB-00001", 20, true, "key-line", "closed open", "Opens the keyboard-first Ctrl K Command Palette overlay."),
    w("BP-TB-00005", "button", "nav-canvas-jump", "BP-TB-00001", 20, false, "key-line", "hidden shown", "Direct one-click return to System Canvas when nested deeper than one step."),
    w("BP-TB-00006", "button", "nav-forward-btn", "BP-TB-00001", 20, true, "key-icon", "enabled disabled", "Smaller Forward button stepping forward in page history."),
    w("BP-TB-00007", "button", "nav-undo-btn", "BP-TB-00001", 20, true, "key-line", "enabled disabled", "Undo button flanking the centered Go Back bezel that reverses the latest reversible action."),
    w("BP-TB-00008", "button", "nav-redo-btn", "BP-TB-00001", 20, true, "key-line", "enabled disabled", "Redo button flanking the centered Go Back bezel that reapplies the latest undone action."),
    w("BP-MD-00001", "button", "ambient-mood-readout", "BP-TB-00001", 20, true, "key-line", "nominal warning critical verified", "Displays live system health dot and opens the full-viewport System Health page."),

    // ---- Collapsible left application rail (Work, Governance, Host, footer Settings)
    w("BP-RL-00002", "group", "rail-group-work", "BP-RL-00001", 18, true, "rail-group", "shown", "WORKSPACES navigation group holding dynamic Workspaces."),
    w("BP-RL-00003", "group", "rail-group-governance", "BP-RL-00001", 18, true, "rail-group", "shown", "GOVERNANCE navigation group holding Validation Walls, Evidence Ledger and Intent Ledger."),
    w("BP-RL-00004", "group", "rail-group-host", "BP-RL-00001", 18, true, "rail-group", "shown", "PLATFORM navigation group holding Agent Platform, Model Gateway, Apps, Base Nodelets and Routines."),
    w("BP-RL-00005", "tab", "rail-nav-settings", "BP-RL-00001", 18, true, "rail-item", "on off", "Pinned footer Settings navigation item."),
    w("BP-RL-00006", "tab", "rail-nav-routines", "BP-RL-00004", 18, true, "rail-item", "on off pending", "Routines and Skill Quarantine navigation item with quiet pending dot indicator."),
    w("BP-RL-00007", "group", "rail-group-paid-addons", "BP-RL-00001", 18, true, "rail-group", "shown", "PAID ADD-ONS navigation group holding Runspaces, PAM Module, Upcoming Module and Detonate."),
    w("BP-RL-00008", "group", "rail-group-security", "BP-RL-00001", 18, true, "rail-group", "shown", "SECURITY navigation group holding Security posture and System Health."),
    w("BP-NV-00001", "nav", "primary-nav", "BP-RL-00001", 18, true, "rail-nav", "system workspace agent-platform routines policies evidence intent agentmesh apps nodelets models security runspaces settings", "Primary vertical rail navigation switching Baseplate surfaces."),
    w("BP-NT-00002", "tab", "nav-canvas", "BP-RL-00002", 18, true, "rail-item", "on off", "System 6-column Control Canvas navigation item."),
    w("BP-NT-00003", "tab", "nav-gateway", "BP-RL-00004", 18, true, "rail-item", "on off", "Model Gateway navigation item."),
    w("BP-NT-00004", "tab", "nav-apps", "BP-RL-00004", 18, true, "rail-item", "on off", "Installed WASM Apps navigation item."),
    w("BP-NT-00005", "tab", "nav-policies", "BP-RL-00003", 18, true, "rail-item", "on off", "Validation Walls management navigation item."),
    w("BP-NT-00006", "tab", "nav-evidence-ledger", "BP-RL-00003", 18, true, "rail-item", "on off", "Evidence Ledger directory navigation item."),
    w("BP-NT-00007", "tab", "nav-intent-ledger", "BP-RL-00003", 18, true, "rail-item", "on off", "Intent Ledger directory navigation item."),
    w("BP-NT-00008", "tab", "nav-network", "BP-RL-00004", 18, true, "rail-item", "on off", "AgentMesh identity directory linked from System Canvas and Agent Platform."),
    w("BP-NT-00009", "tab", "nav-runspaces", "BP-RL-00007", 18, true, "rail-item", "on off", "Runspaces Add-on entitlement navigation item inside Paid Add-ons."),
    w("BP-NT-00013", "tab", "nav-pam-module", "BP-RL-00007", 18, true, "rail-item", "on off", "PAM Module paid add-on navigation item inside Paid Add-ons."),
    w("BP-NT-00014", "tab", "nav-upcoming-addon", "BP-RL-00007", 18, true, "rail-item-occluded", "disabled", "Occluded upcoming paid add-on slot inside Paid Add-ons."),
    w("BP-NT-00018", "tab", "nav-detonate", "BP-RL-00007", 18, true, "rail-item", "on off", "Detonate paid add-on navigation item inside Paid Add-ons."),
    w("BP-NT-00015", "tab", "nav-agent-platform", "BP-RL-00004", 18, true, "rail-item", "on off", "Agent Platform navigation item covering registered agent profiles, active sessions and session logs."),
    w("BP-NT-00016", "tab", "nav-security", "BP-RL-00008", 18, true, "rail-item", "on off", "Security posture navigation item inside SECURITY."),
    w("BP-NT-00017", "tab", "nav-system-canvas", "BP-RL-00001", 18, true, "rail-item", "on off", "Standalone top System Canvas overview link."),
    w("BP-NT-00010", "tab", "nav-settings", "BP-RL-00001", 18, true, "rail-item", "on off", "In-frame Settings menu navigation item."),
    w("BP-NT-00011", "tab", "nav-account-billing", "BP-SG-00001", 18, true, "set-tab-btn", "on off", "Account & Billing tab unified inside Settings."),
    w("BP-NT-00012", "tab", "nav-nodelets", "BP-RL-00004", 18, true, "rail-item", "on off active pending", "Mounted Base Nodelets runtime navigation item with quiet active or pending indicator dot."),
    w("BP-WM-00001", "button", "workspace-create-trigger", "BP-RL-00002", 18, true, "key-icon", "idle open", "Creates a new Workspace from the WORK rail group."),
    w("BP-ST-00001", "button", "settings-trigger", "BP-RL-00001", 18, true, "rail-item", "on off", "Opens the minimal 3-section in-frame Settings screen."),

    // ---- 6-Column System Canvas & Lattice Channels
    w("BP-CV-00001", "canvas", "control-canvas", "BP-MN-00001", 10, true, "page", "system", "6-column System Canvas visualizing Inputs & Storage, Governance Core, Workspaces, Execution, EDEs and Repos & Outputs."),
    w("BP-CV-00002", "button", "reset-canvas-button", "BP-CV-00001", 14, true, "key-icon", "ready", "Resets pan, zoom and all dragged canvas node positions back to default 6-column alignment."),
    w("BP-LC-00001", "svg", "lattice-channels-wires", "BP-CV-00001", 12, true, "wires", "flowing paused", "Animated Lattice Channels orthogonal SVG bus lines carrying sealed capsule pulses across all 6 columns."),
    w("BP-SN-00001", "card", "system-node-ucb", "BP-CV-00001", 15, true, "panel", "connected offline", "Universal Context Bridge left-column input node."),
    w("BP-SN-00002", "card", "system-node-agentmesh", "BP-CV-00001", 15, true, "panel", "connected offline", "AgentMesh decentralized identity left-column input node."),
    w("BP-SN-00003", "card", "system-node-gateway", "BP-CV-00001", 15, true, "panel", "connected disconnected", "AI Model Gateway left-column input node."),
    w("BP-SN-00004", "card", "system-node-agentstream", "BP-CV-00001", 15, true, "panel", "paid connected offline", "Paid Agentstream Polygres memory and graph input node left of Base Node."),
    w("BP-SN-00005", "card", "system-node-dbs-drives", "BP-CV-00001", 15, true, "panel", "connected offline", "Connected external databases and local or cloud drives input node left of Base Node."),
    w("BP-SN-00006", "card", "system-node-nodelets", "BP-CV-00001", 15, true, "panel", "empty running idle attention", "Mounted Base Nodelets summary module paired beside Runspaces inside the Governance Core vault."),
    w("BP-BN-00001", "card", "base-node-anchor", "BP-CV-00001", 18, true, "panel", "view edit", "Center Base Node anchor showing 15 Validation Walls grid, admitted and denied counters."),
    w("BP-BN-00002", "output", "base-node-id", "BP-BN-00001", 19, true, "field", "shown", "Deterministic copyable Base Node ID readout."),
    w("BP-PS-00001", "button", "policy-system-callup", "BP-BN-00001", 19, false, "key-main", "hidden shown", "Policy System call-up launching the Policy System chat while editing Validation Walls."),
    w("BP-PW-00002", "grid", "base-node-walls-grid", "BP-BN-00001", 19, true, "grid", "view edit", "Interactive Base Node Validation Walls tile matrix."),
    w("BP-OT-00001", "column", "repos-outputs-column", "BP-CV-00001", 15, true, "list", "shown", "Column 6 Repos & Outputs promotion targets strictly right of EDEs."),
    w("BP-OT-00002", "card", "output-git-repo", "BP-OT-00001", 15, true, "panel", "connected offline", "Git repository EDE promotion destination node."),
    w("BP-OT-00003", "card", "output-agentstream-ingest", "BP-OT-00001", 15, true, "panel", "paid connected offline", "Paid Agentstream ingest EDE promotion destination node."),
    w("BP-OT-00004", "card", "output-github-repo", "BP-OT-00001", 15, true, "panel", "connected offline", "GitHub repository EDE promotion destination node."),
    w("BP-OT-00005", "card", "output-drive", "BP-OT-00001", 15, true, "panel", "connected offline", "Local or external drive EDE output destination node."),

    // ---- Split-Pane Workspace Viewport
    w("BP-WS-00001", "list", "workspaces-wing", "BP-CV-00001", 15, true, "list", "overview split", "Workspaces column on System Canvas."),
    w("BP-WS-00002", "sidebar", "workspaces-sidebar", "BP-RL-00002", 16, true, "panel", "shown", "Workspaces entries listed directly inside the left WORK rail group."),
    w("BP-WS-00003", "panel", "workspace-pipelines", "BP-WS-00004", 16, false, "panel", "hidden shown", "Active Workspace execution and EDE pipeline state."),
    w("BP-WS-00004", "view", "workspace-split-view", "BP-MN-00001", 20, false, "page", "open", "Split-pane Workspace viewport pairing center CAW stream with collapsible right inspector."),
    w("BP-WS-00005", "panel", "workspace-caw-stream", "BP-WS-00004", 20, false, "stream", "idle active", "Center unboxed CAW execution stream, quarantine approval banner and bottom prompt composer."),
    w("BP-WS-00006", "panel", "workspace-inspector", "BP-WS-00004", 21, false, "inspector", "edes undo access collapsed", "Collapsible 380 px right inspector with EDEs, Undo checkpoints and RO/RW Access mount tabs."),

    // ---- Routines and Skill Quarantine
    w("BP-RT-00001", "view", "routines-view", "BP-MN-00001", 20, false, "page", "shown", "Routines and Skill Quarantine screen with plain-English workflows and Keep / Reject approvals."),
    w("BP-RT-00002", "panel", "skill-quarantine-banner", "BP-RT-00001", 21, false, "banner", "empty pending", "Highlighted Skill Quarantine proposal card with 1-click Reject and Keep controls."),
    w("BP-RT-00003", "list", "scheduled-workflows-list", "BP-RT-00001", 21, false, "list", "shown", "Single-column Scheduled Workflows list with rectangular glowing active toggles."),

    // ---- Unified Governance and Host Surfaces
    w("BP-GW-00001", "view", "model-gateway-view", "BP-MN-00001", 20, false, "page", "providers routing", "Models and AI Model Gateway provider configuration and routing rules."),
    w("BP-AP-00001", "view", "apps-view", "BP-MN-00001", 20, false, "page", "empty list detail", "Signed WASM application host, access grants and live metrics."),
    w("BP-NL-00001", "view", "nodelets-view", "BP-MN-00001", 20, false, "page", "empty list detail", "Base Nodelets menu, mounted list, detail workbench, egress gate and trusted publisher keys."),
    w("BP-NL-00002", "list", "nodelets-mounted-list", "BP-NL-00001", 21, false, "list", "empty populated", "Single-column directory of installed ML-DSA-65 signed Base Nodelets."),
    w("BP-NL-00003", "panel", "nodelet-detail-workbench", "BP-NL-00001", 21, false, "panel", "running stopped failed", "Selected Base Nodelet overview, lifecycle controls and live health metrics."),
    w("BP-NL-00004", "panel", "nodelet-verbs-invoke", "BP-NL-00003", 22, false, "panel", "ready admitted denied", "Projected canonical verbs list and live invocation panel routed through the control API."),
    w("BP-NL-00005", "panel", "nodelet-egress-grants", "BP-NL-00003", 22, false, "panel", "ready admitted denied", "Capability grant switches and SSRF-safe outbound HTTPS egress gate probe."),
    w("BP-NL-00006", "panel", "nodelet-audit-log", "BP-NL-00003", 22, false, "list", "empty populated", "Chronological Base Nodelet activity and policy denial audit log."),
    w("BP-NL-00007", "panel", "nodelets-trusted-keys", "BP-NL-00001", 21, false, "list", "empty populated", "Trusted ML-DSA-65 publisher keys accepted when installing signed .nlab bundles."),
    w("BP-PW-00001", "view", "policy-walls-view", "BP-MN-00001", 20, false, "page", "all builtin wasm", "Single-column Validation Walls directory with Policy System chat, pencil rename and toggles."),
    w("BP-LG-00001", "view", "ledgers-view", "BP-MN-00001", 20, false, "page", "evidence intent", "Unified Evidence Ledger and Intent Ledger directory with single-column entry stream."),
    w("BP-LG-00002", "sidebar", "ledgers-sidebar", "BP-LG-00001", 22, false, "panel", "shown", "Ledger switcher listing Evidence or Intent ledgers."),
    w("BP-LG-00003", "panel", "ledger-stream", "BP-LG-00001", 22, false, "list", "shown", "Single-column chronological ledger entry stream with composer."),
    w("BP-NW-00001", "view", "agentmesh-view", "BP-MN-00001", 20, false, "page", "shown", "Single-column AgentMesh Identity Mint for issuing, rotating and revoking identities."),
    w("BP-RS-00001", "view", "runspaces-view", "BP-MN-00001", 20, false, "page", "licensed unlicensed", "Runspaces Add-on license activation and seat management."),
    w("BP-PM-00001", "view", "pam-module-focus-view", "BP-MN-00001", 20, false, "page", "licensed unlicensed", "PAM Module console covering aep-pam-addon-v1.aep-cart seats, Blast-Radius Graph, Human-Principal co-signs, ESCALATE inbox and Shadow-Agent Discovery."),
    w("BP-PM-00002", "panel", "pam-entitlement-seats", "BP-PM-00001", 21, false, "panel", "licensed unlicensed", "PAM Module activation code unlock, 4-node active seat management and 30-day offline Biscuit lease controls."),
    w("BP-PM-00003", "panel", "pam-blast-radius-graph", "BP-PM-00001", 21, false, "panel", "allow deny", "Interactive SVG Blast-Radius Capability Graph showing transitive paths and blocked violation edges."),
    w("BP-PM-00004", "panel", "pam-principal-cosign", "BP-PM-00001", 21, false, "panel", "shown", "Human-Principal ML-DSA-65 and Ed25519 co-sign manager with TLS IdP binding and revocation controls."),
    w("BP-PM-00005", "panel", "pam-escalate-inbox", "BP-PM-00001", 21, false, "panel", "shown", "Live ESCALATE approval inbox with diff-hash-pinned Approve and deterministic Rollback controls."),
    w("BP-PM-00006", "panel", "pam-discovery-inventory", "BP-PM-00001", 21, false, "panel", "shown", "Read-only O_NOFOLLOW Shadow-Agent Discovery inventory pane with zero-plaintext secret fingerprints and starter GAP policy preview."),
    w("BP-SB-00001", "view", "upcoming-addon-slot", "BP-MN-00001", 20, false, "page", "occluded", "Reserved occluded slot for upcoming NLA Fa paid add-ons."),
    w("BP-DT-00001", "view", "detonate-focus-view", "BP-MN-00001", 20, false, "page", "available", "Dedicated Detonate paid add-on screen covering ephemeral decentralized MicroVM execution, runtimes, backends, tiers and offline receipt pre-checks."),
    w("BP-AP-00001", "view", "agent-platform-view", "BP-MN-00001", 20, false, "page", "profiles sessions logs", "Unified Agent Platform page exposing registered profiles, active sessions and session logs."),
    w("BP-SC-00001", "view", "security-view", "BP-MN-00001", 20, false, "page", "shown", "Dedicated Security posture page showing WASM kernel status, trusted keys and Validation Walls enforcement."),
    w("BP-CN-00001", "view", "connector-view", "BP-MN-00001", 20, false, "page", "connected offline", "Full-viewport Connector configuration page opened from System Canvas input nodes."),
    w("BP-OT-00006", "view", "output-target-view", "BP-MN-00001", 20, false, "page", "connected offline", "Full-viewport Output Target configuration page opened from System Canvas repository and drive nodes."),
    w("BP-PW-00003", "view", "policy-wall-detail-view", "BP-MN-00001", 20, false, "page", "active paused", "Full-viewport Validation Wall editor page opened from Base Node wall tiles or Validation Walls list."),
    w("BP-WS-00007", "view", "workspace-component-view", "BP-MN-00001", 20, false, "page", "active paused", "Full-viewport Workspace component editor and action page opened from interior canvas cards."),
    w("BP-HL-00001", "view", "system-health-view", "BP-MN-00001", 20, false, "page", "nominal warning critical verified", "Full-viewport System Health diagnostics and ambient mood control page."),
    w("BP-NT-00018", "button", "rail-visual-gap-topology", "BP-RL-00008", 14, true, "key-main", "inactive active", "Left rail navigation item opening the live Visual GAP circular MIMO-FSM capability topology view."),
    w("BP-VG-00001", "view", "visual-gap-topology-view", "BP-MN-00001", 20, false, "page", "verified deny", "Full-viewport Visual GAP capability topology page rendering signed bundles, boundary plugs and DENY on miss verdicts."),
    w("BP-BN-00003", "view", "base-node-focus-view", "BP-MN-00001", 20, false, "page", "shown", "Single-element focused window for the Base Node card."),
    w("BP-BN-00004", "panel", "aep-bridge-panel", "BP-BN-00003", 21, false, "panel", "connected standalone", "Connect AEP System panel configuring local loopback or verified TLS remote AEP Base Node bridge."),
    w("BP-WS-00008", "view", "workspace-focus-view", "BP-MN-00001", 20, false, "page", "shown", "Single-element focused window for a clicked Workspace card."),
    w("BP-EX-00001", "view", "execution-focus-view", "BP-MN-00001", 20, false, "page", "running idle", "Single-element focused window for a clicked CAW or COSHELL execution cell."),
    w("BP-ED-00001", "view", "ede-focus-view", "BP-MN-00001", 20, false, "page", "verified ready", "Single-element focused window for a clicked EDE pipeline."),

    // ---- In-Frame Settings & NLA Fa Account / Billing
    w("BP-SG-00001", "view", "settings-view", "BP-MN-00001", 20, false, "page", "account capabilities node security devices appearance", "In-frame Settings menu covering Account & Billing (NLA Fa), Paid Capabilities, Base Node, Security, Devices and Appearance."),
    w("BP-SG-00002", "panel", "settings-appearance", "BP-SG-00001", 21, false, "panel", "shown", "Appearance settings: ambient alert modulation, quick test modes, reduce motion, sound cues and canvas reset."),
    w("BP-SG-00003", "panel", "settings-node", "BP-SG-00001", 21, false, "panel", "shown", "Base Node settings: node DID, runtime version, default AI model, network policy, WASM kernel and developer bundles."),
    w("BP-SG-00004", "panel", "settings-devices", "BP-SG-00001", 21, false, "panel", "shown", "Devices settings: Base Node DID copy, 120 s Mobile Companion QR pairing and one-click revoke."),
    w("BP-SG-00005", "panel", "settings-account-billing", "BP-SG-00001", 21, false, "panel", "shown", "Account & Billing section connected to NLA Fa storefront, Vending Mint, Stripe/x402 settlement, 4-node seats and spend caps."),
    w("BP-SG-00006", "panel", "settings-fa-capabilities", "BP-SG-00001", 21, false, "panel", "shown", "NLA Fa Paid Capabilities catalog managing encrypted .aep-cart WASM cartridges and 30-day offline Biscuit leases."),
    w("BP-SG-00007", "panel", "settings-security-governance", "BP-SG-00001", 21, false, "panel", "shown", "Security & Governance controls covering Validation Walls, prompt auditing, secret leak blocking and rollback anchoring."),

    // ---- Command Palette, Context Menu, Floating & Dynamic Controls
    w("BP-CP-00001", "dialog", "command-palette", "BP-OV-00001", 85, false, "dialog", "closed open", "Keyboard-first Ctrl K Command Palette jumping to every screen, workspace, routine and action."),
    w("BP-CM-00001", "menu", "canvas-context-menu", "BP-OV-00001", 90, false, "menu", "closed open", "Right-click context menu for System Canvas background, canvas nodes, Validation Walls and left rail workspaces."),
    w("BP-CH-00001", "dialog", "floating-chat-window", "BP-FL-00001", 45, false, "dialog", "open minimized maximized", "Opt-in detached floating chat window or Validation System chat."),
    w("BP-PN-00001", "dialog", "action-panel", "BP-FL-00001", 46, false, "dialog", "closed open", "Contextual drawer for editing Validation Walls, Workspaces, EDEs, Routines and Connectors."),
    w("BP-CF-00001", "dialog", "confirm-action-modal", "BP-OV-00001", 88, false, "dialog", "closed open", "Confirmation modal guarding destructive actions such as removing a workspace or Validation Wall."),
    w("BP-RL-WS-DIR", "button", "rail-all-workspaces", "BP-RL-00002", 14, false, "key-main", "inactive active", "Constant-height left rail button with live count badge opening the paginated Workspaces directory."),
    w("BP-WS-DIR", "view", "workspaces-directory-view", "BP-MN-00001", 20, false, "page", "table grid", "Paginated Workspaces directory supporting search, lane/state filters, sorting, pinning and removal at scale."),
    w("BP-TB-00009", "button", "bar-agent-chat-toggle", "BP-TB-00001", 10, false, "key-main", "inactive active", "Top-bar button toggling the movable, resizable multi-tab Agent Chat configuration window."),
    w("BP-TB-00010", "button", "bar-help-toggle", "BP-TB-00001", 10, false, "key-main", "inactive active", "Top-bar button opening contextual per-menu Help for the active view."),
    w("BP-SC-00002", "panel", "security-runtime-controls", "BP-SC-00001", 21, false, "panel", "shown", "Interactive Security runtime controls for WASM kernel sandbox, unsigned dev bundles and network policy."),
    w("BP-HL-00002", "panel", "health-local-resources", "BP-HL-00001", 21, false, "panel", "shown", "Live local host resource telemetry panel with vector SVG meters for CPU, RAM, disk, swap and process stats."),
    w("BP-HL-00003", "panel", "health-subsystem-diagnostics", "BP-HL-00001", 21, false, "panel", "shown", "Subsystem diagnostics panel for Model Gateway probing and per-workspace or batch verification."),
    w("BP-HM-00001", "dialog", "contextual-help-modal", "BP-FL-00001", 92, false, "dialog", "closed open", "Contextual Help dialog listing actions, shortcuts and an Agent Chat prompt button for the active page."),
    w("BP-AC-00001", "dialog", "agent-chat-window", "BP-FL-00001", 65, false, "dialog", "open minimized maximized", "Movable, resizable, maximizable multi-tab Agent Chat floating window for fast UI and system configuration."),
    w("BP-AC-00002", "toolbar", "chat-pin-dock", "BP-FL-00001", 64, false, "panel", "hidden shown", "Persistent bottom-of-canvas pin dock hosting pills for pinned and minimized Agent Chat tabs."),
    w("BP-AC-00003", "tablist", "agent-chat-tabs", "BP-AC-00001", 66, false, "panel", "single multi", "Multi-tab strip inside Agent Chat supporting creating, switching, renaming and closing conversation tabs."),
    w("BP-AC-00004", "handle", "agent-chat-resize-grip", "BP-AC-00001", 67, false, "key-main", "idle dragging", "Bottom-right diagonal corner resize grip persisting Agent Chat window dimensions across re-renders."),
    w("BP-AI-00001", "container", "ai-dynamic-widgets", "BP-MN-00001", 30, true, "panel", "empty populated", "Live slot rendering AI-created dynamic Scenegraph widgets for the user."),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct WidgetOverride {
    pub visible: Option<bool>,
    pub label: Option<String>,
    pub order: Option<i32>,
    pub highlight: Option<bool>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CustomWidget {
    pub id: String,
    pub parent: String,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub action_route: String,
    pub created_by: String,
    pub created_unix: u64,
}

impl Default for CustomWidget {
    fn default() -> Self {
        Self {
            id: String::new(),
            parent: "BP-AI-00001".to_string(),
            kind: "card".to_string(),
            title: String::new(),
            body: String::new(),
            action_route: String::new(),
            created_by: "ai".to_string(),
            created_unix: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ScenegraphState {
    pub revision: u64,
    pub overrides: BTreeMap<String, WidgetOverride>,
    pub custom_widgets: Vec<CustomWidget>,
    pub registered_live: Vec<String>,
}

fn aep_dir(home: &Home) -> PathBuf {
    home.root().join("aep")
}

fn scenegraph_state_path(home: &Home) -> PathBuf {
    home.root().join("canvas").join("scenegraph-mutations.json")
}

pub fn find_widget(id: &str) -> Option<&'static Widget> {
    WIDGETS.iter().find(|w| w.id == id)
}

pub fn components_gaplune() -> String {
    let mut out = String::from(
        "@PAD: aep-baseplate-aep-widgets-v1\n\
         @GCDE: gaplune.policy.v1\n\
         schema_id: gaplune.fx.aep-widgets.v1\n\
         format: gaplune\n\
         json: prohibited\n\
         app_id: aep-baseplate\n\
         registry: aep-baseplate\n\
         surface: /baseplate\n\n",
    );
    for (i, w) in WIDGETS.iter().enumerate() {
        out.push_str(&format!(
            "widget.{i}.id: {}\nwidget.{i}.type: {}\nwidget.{i}.role: {}\n",
            w.id, w.kind, w.role
        ));
    }
    out
}

pub fn scene_gap() -> String {
    let mut out = String::from(
        "@PAD: aep-baseplate-aep-scene-v1\n\
         @GCDE: gaplune.policy.v1\n\
         schema_id: gaplune.aep.aep.scene-graph.v1\n\
         aep_version: 3.0\n\
         schema_revision: 1\n\
         format: gaplune\n\
         json: prohibited\n\
         surface: aep-baseplate\n\
         layout: responsive\n",
    );
    for w in WIDGETS {
        out.push_str(&format!(
            "element: {} type={} parent={} z={} visible={} label={}\n",
            w.id, w.kind, w.parent, w.z, w.visible, w.role
        ));
    }
    out
}

pub fn registry_gap() -> String {
    let mut out = String::from(
        "@PAD: aep-baseplate-aep-registry-v1\n\
         @GCDE: gaplune.policy.v1\n\
         schema_id: gaplune.aep.aep.registry.v1\n\
         aep_version: 3.0\n\
         schema_revision: 1\n\
         format: gaplune\n\
         json: prohibited\n",
    );
    for w in WIDGETS {
        out.push_str(&format!(
            "{}:\n  label: {}\n  category: {}\n  function: {}\n  parent: {}\n  skin_binding: {}\n  states: {}\n",
            w.id, w.role, w.kind, w.function, w.parent, w.skin, w.states
        ));
    }
    out
}

pub fn theme_gap() -> String {
    String::from(
        "@PAD: aep-baseplate-aep-theme-v1\n\
         @GCDE: gaplune.policy.v1\n\
         schema_id: gaplune.aep.aep.theme.v1\n\
         aep_version: 3.0\n\
         schema_revision: 1\n\
         format: gaplune\n\
         json: prohibited\n\
         theme_name: aep-baseplate-modular-shell\n\
         colour.bg: #020208\n\
         colour.panel: #06070B\n\
         colour.text: #F0F0F0\n\
         colour.accent: #F8E56D\n\
         colour.gold: #D4C84A\n\
         colour.warning: #F59E42\n\
         colour.critical: #F2545B\n\
         colour.verified: #5EF29A\n\
         colour.gray_prohibited: true\n\
         font.sans: Space Grotesk\n\
         font.mono: JetBrains Mono\n\
         font.icons: Material Symbols Outlined\n",
    )
}

pub fn sync_aep_files(home: &Home) -> Result<(), CoreError> {
    let dir = aep_dir(home);
    write_aep_files(&dir)
}

pub fn write_aep_files(dir: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join("components.gaplune"), components_gaplune())?;
    fs::write(dir.join("aep-scene.gap"), scene_gap())?;
    fs::write(dir.join("aep-registry.gap"), registry_gap())?;
    fs::write(dir.join("aep-theme.gap"), theme_gap())?;
    Ok(())
}

pub fn load_scenegraph_state(home: &Home) -> Result<ScenegraphState, CoreError> {
    let path = scenegraph_state_path(home);
    if !path.is_file() {
        return Ok(ScenegraphState::default());
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

fn save_scenegraph_state(home: &Home, st: &ScenegraphState) -> Result<(), CoreError> {
    fs::create_dir_all(home.root().join("canvas"))?;
    let body = serde_json::to_string_pretty(st).map_err(|e| CoreError::Io(e.to_string()))?;
    fs::write(scenegraph_state_path(home), body)?;
    let _ = sync_aep_files(home);
    Ok(())
}

pub fn register_live_ids(home: &Home, ids: &[String]) -> Result<Value, CoreError> {
    let mut st = load_scenegraph_state(home)?;
    let mut added = 0usize;
    for raw_id in ids {
        let id = raw_id.trim();
        if id.is_empty() {
            continue;
        }
        let known = find_widget(id).is_some() || st.custom_widgets.iter().any(|c| c.id == id);
        if known && !st.registered_live.iter().any(|x| x == id) {
            st.registered_live.push(id.to_string());
            added += 1;
        }
    }
    if added > 0 || !aep_dir(home).join("aep-scene.gap").is_file() {
        save_scenegraph_state(home, &st)?;
    }
    Ok(json!({
        "ok": true,
        "registry": APP_ID,
        "added": added,
        "registered_count": st.registered_live.len(),
        "catalog_count": WIDGETS.len(),
    }))
}

pub fn mutate_scenegraph(home: &Home, body: &Value) -> Result<Value, CoreError> {
    let op = body["op"].as_str().unwrap_or("").trim().to_lowercase();
    let actor = body["actor"].as_str().unwrap_or("ai-agent").trim();
    let mut st = load_scenegraph_state(home)?;

    match op.as_str() {
        "set_visible" => {
            let id = body["id"].as_str().unwrap_or("").trim();
            if find_widget(id).is_none() {
                return Err(CoreError::NotAdded(format!("scenegraph widget {id}")));
            }
            let vis = body["visible"].as_bool().unwrap_or(true);
            st.overrides.entry(id.to_string()).or_default().visible = Some(vis);
        }
        "set_label" => {
            let id = body["id"].as_str().unwrap_or("").trim();
            if find_widget(id).is_none() {
                return Err(CoreError::NotAdded(format!("scenegraph widget {id}")));
            }
            let label = body["label"].as_str().unwrap_or("").trim();
            if label.is_empty() {
                return Err(CoreError::Io("label is required".to_string()));
            }
            st.overrides.entry(id.to_string()).or_default().label =
                Some(label.chars().take(64).collect());
        }
        "highlight" => {
            let id = body["id"].as_str().unwrap_or("").trim();
            if find_widget(id).is_none() {
                return Err(CoreError::NotAdded(format!("scenegraph widget {id}")));
            }
            let on = body["highlight"].as_bool().unwrap_or(true);
            st.overrides.entry(id.to_string()).or_default().highlight = Some(on);
        }
        "add_widget" => {
            let title = body["title"].as_str().unwrap_or("").trim();
            if title.is_empty() {
                return Err(CoreError::Io("widget title is required".to_string()));
            }
            let parent = body["parent"].as_str().unwrap_or("BP-AI-00001").trim();
            let seq = st.custom_widgets.len() + 1;
            let raw_id = body["id"].as_str().unwrap_or("").trim();
            let id = if raw_id.is_empty() {
                format!("BP-AI-{:05}", 100 + seq)
            } else {
                raw_id.chars().take(32).collect()
            };
            let widget = CustomWidget {
                id: id.clone(),
                parent: if parent.is_empty() {
                    "BP-AI-00001".to_string()
                } else {
                    parent.to_string()
                },
                kind: body["kind"].as_str().unwrap_or("card").to_string(),
                title: title.chars().take(64).collect(),
                body: body["body"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(280)
                    .collect(),
                action_route: body["action_route"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(48)
                    .collect(),
                created_by: actor.chars().take(32).collect(),
                created_unix: crate::canvas::now_unix(),
            };
            st.custom_widgets.retain(|c| c.id != id);
            st.custom_widgets.push(widget);
        }
        "remove_widget" => {
            let id = body["id"].as_str().unwrap_or("").trim();
            let before = st.custom_widgets.len();
            st.custom_widgets.retain(|c| c.id != id);
            if st.custom_widgets.len() == before {
                return Err(CoreError::NotAdded(format!("custom widget {id}")));
            }
        }
        "reset" => {
            st.overrides.clear();
            st.custom_widgets.clear();
        }
        _ => {
            return Err(CoreError::Io(format!(
                "unsupported scenegraph op '{op}' (use set_visible, set_label, highlight, add_widget, remove_widget, reset)"
            )));
        }
    }

    st.revision = st.revision.saturating_add(1);
    save_scenegraph_state(home, &st)?;
    scenegraph_snapshot(home)
}

pub fn reset_scenegraph(home: &Home) -> Result<Value, CoreError> {
    let mut st = load_scenegraph_state(home)?;
    st.overrides.clear();
    st.custom_widgets.clear();
    st.revision = st.revision.saturating_add(1);
    save_scenegraph_state(home, &st)?;
    scenegraph_snapshot(home)
}

pub fn scenegraph_snapshot(home: &Home) -> Result<Value, CoreError> {
    let _ = sync_aep_files(home);
    let st = load_scenegraph_state(home)?;
    Ok(json!({
        "app_id": APP_ID,
        "registry": APP_ID,
        "surface": SURFACE,
        "schema_id": "gaplune.aep.aep.scene-graph.v1",
        "aep_version": "3.0",
        "revision": st.revision,
        "catalog_count": WIDGETS.len(),
        "registered_count": st.registered_live.len(),
        "registered_live": st.registered_live,
        "widgets": WIDGETS,
        "overrides": st.overrides,
        "custom_widgets": st.custom_widgets,
    }))
}

#[cfg(test)]
mod scenegraph_export_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn ui_tags_are_registered_and_export_excludes_internal_data() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let catalog: BTreeSet<&str> = WIDGETS.iter().map(|entry| entry.id).collect();
        for rel in ["ui/index.html", "ui/app.js", "ui/ops-views.js"] {
            let text = fs::read_to_string(root.join(rel)).unwrap();
            let raw = text.as_bytes();
            let mut pos = 0;
            while pos + 3 < raw.len() {
                if &raw[pos..pos + 3] == b"BP-" {
                    let mut end = pos + 3;
                    while end < raw.len()
                        && (raw[end].is_ascii_uppercase()
                            || raw[end].is_ascii_digit()
                            || raw[end] == b'-')
                    {
                        end += 1;
                    }
                    let id = std::str::from_utf8(&raw[pos..end])
                        .unwrap()
                        .trim_end_matches('-');
                    if id.len() > 5 {
                        assert!(
                            catalog.contains(id),
                            "UI file {rel} uses unregistered AEP Scenegraph id {id}"
                        );
                    }
                    pos = end;
                } else {
                    pos += 1;
                }
            }
        }
        let needles: Vec<String> = vec![
            String::from_utf8(vec![
                110, 108, 97, 45, 115, 101, 114, 118, 101, 114, 45, 48, 48, 49,
            ])
            .unwrap(),
            "thepm001".to_string(),
            String::from_utf8(vec![
                102, 111, 114, 103, 101, 46, 110, 101, 119, 108, 105, 115, 98, 111, 110,
            ])
            .unwrap(),
            String::from_utf8(vec![
                110, 108, 97, 45, 104, 97, 110, 103, 97, 114, 115, 121, 115, 116, 101, 109,
            ])
            .unwrap(),
            "hubspot".to_string(),
            "api.hubapi.com".to_string(),
            String::from_utf8(vec![
                47, 118, 97, 114, 47, 108, 105, 98, 47, 110, 108, 97, 47, 101, 100, 101,
            ])
            .unwrap(),
            "ebe26a58".to_string(),
            concat!("sk-", "proj-").to_string(),
            concat!("gh", "p_").to_string(),
        ];
        for rel in [
            "ui/index.html",
            "ui/app.js",
            "ui/ops-views.js",
            "ui/text.json",
            "crates/baseplate-core/src/aep.rs",
            "crates/baseplate-core/src/canvas.rs",
            "crates/baseplate-core/src/nodelet.rs",
        ] {
            let text = fs::read_to_string(root.join(rel)).unwrap().to_lowercase();
            let hit = needles.iter().find(|n| {
                // Skip this test's own needle list inside aep.rs.
                if rel.ends_with("aep.rs") {
                    let cutoff = text
                        .find("mod scenegraph_export_tests")
                        .unwrap_or(text.len());
                    text[..cutoff].contains(n.as_str())
                } else {
                    text.contains(n.as_str())
                }
            });
            assert!(
                hit.is_none(),
                "exported source {rel} leaked internal token: {hit:?}"
            );
        }
    }
}
