// Single-source scan rule bridge for the Admit policy layer.
// Delegates directly to `aep-scanners` so one compiled rule table serves
// the scanners crate, envelope, UCB perimeter and Admit policy walls.
use std::collections::BTreeSet;

/// Path of the shared scan rule table.
pub const RULE_TABLE_PATH: &str = aep_scanners::RULE_TABLE_PATH;

/// Embedded JSON source of the shared scan rule table.
pub const RULE_TABLE_JSON: &str = aep_scanners::RULE_TABLE_JSON;

/// Count the rules that carry an Admit matcher.
pub fn admit_rule_count() -> usize {
    aep_scanners::admit_rule_count()
}

/// True when the shared table parsed and carries rules.
pub fn rule_table_loaded() -> bool {
    aep_scanners::rule_table_loaded()
}

/// Every class name of the shared table.
pub fn classes() -> BTreeSet<&'static str> {
    aep_scanners::classes()
}

/// True when one rule id matches raw or normalized text.
pub fn rule(id: &str, text: &str) -> bool {
    aep_scanners::rule(id, text)
}

/// True when any rule of one class matches raw or normalized text.
pub fn class(name: &str, text: &str) -> bool {
    aep_scanners::class(name, text)
}
