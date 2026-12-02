//! Bridge-authoritative workflow temporal primitives:
//! - `TemporalDeadline`
//! - `TemporalTimeout`
//! - `TemporalSleepResume`
//! - `TemporalSchedule` (deterministic 5-field UTC cron evaluator)
//!
//! Every primitive accepts an injected `TimeSource` instead of calling OS wall
//! clocks directly, enabling deterministic testing and replay.

use crate::clock::TimeSource;
use serde::{Deserialize, Serialize};

/// Bridge-time deadline tracker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemporalDeadline {
    pub id: String,
    pub deadline_ms: i64,
}

impl TemporalDeadline {
    pub fn new(id: impl Into<String>, deadline_ms: i64) -> Self {
        Self {
            id: id.into(),
            deadline_ms,
        }
    }

    pub fn is_expired(&self, clock: &dyn TimeSource) -> bool {
        clock.now_ms() >= self.deadline_ms
    }

    pub fn remaining_ms(&self, clock: &dyn TimeSource) -> i64 {
        self.deadline_ms.saturating_sub(clock.now_ms()).max(0)
    }
}

/// Bridge-time timeout wrapper tracking start + duration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemporalTimeout {
    pub id: String,
    pub started_at_ms: i64,
    pub timeout_ms: i64,
}

impl TemporalTimeout {
    pub fn start(
        id: impl Into<String>,
        timeout_ms: i64,
        clock: &dyn TimeSource,
    ) -> Result<Self, String> {
        if timeout_ms <= 0 {
            return Err(String::from("timeout_ms must be positive"));
        }
        Ok(Self {
            id: id.into(),
            started_at_ms: clock.now_ms(),
            timeout_ms,
        })
    }

    pub fn has_fired(&self, clock: &dyn TimeSource) -> bool {
        clock.now_ms().saturating_sub(self.started_at_ms) >= self.timeout_ms
    }
}

/// Bridge-time sleep/resume handle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TemporalSleepResume {
    pub id: String,
    pub started_at_ms: i64,
    pub resume_at_ms: i64,
}

impl TemporalSleepResume {
    pub fn sleep(
        id: impl Into<String>,
        duration_ms: i64,
        clock: &dyn TimeSource,
    ) -> Result<Self, String> {
        if duration_ms < 0 {
            return Err(String::from("duration_ms must be non-negative"));
        }
        let now = clock.now_ms();
        Ok(Self {
            id: id.into(),
            started_at_ms: now,
            resume_at_ms: now.saturating_add(duration_ms),
        })
    }

    pub fn is_ready(&self, clock: &dyn TimeSource) -> bool {
        clock.now_ms() >= self.resume_at_ms
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CronField {
    Any,
    Eq(u32),
    Step { step: u32, min: u32 },
}

impl CronField {
    fn parse(raw: &str, min: u32, max: u32) -> Result<Self, String> {
        if raw == "*" {
            return Ok(Self::Any);
        }
        if let Some(rest) = raw.strip_prefix("*/") {
            let step = rest
                .parse::<u32>()
                .map_err(|_| format!("invalid cron step '{raw}'"))?;
            if step == 0 || step > max.saturating_sub(min).saturating_add(1) {
                return Err(format!("cron step out of range '{raw}'"));
            }
            return Ok(Self::Step { step, min });
        }
        let val = raw
            .parse::<u32>()
            .map_err(|_| format!("invalid cron value '{raw}'"))?;
        if val < min || val > max {
            return Err(format!("cron value {val} out of {min}..={max}"));
        }
        Ok(Self::Eq(val))
    }

    fn matches(&self, x: u32) -> bool {
        match *self {
            Self::Any => true,
            Self::Eq(v) => v == x,
            Self::Step { step, min } => x >= min && (x - min).is_multiple_of(step),
        }
    }
}

/// Deterministic 5-field UTC cron schedule (`min hour dom month dow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporalSchedule {
    pub id: String,
    pub expression: String,
    minute: CronField,
    hour: CronField,
    day: CronField,
    month: CronField,
    weekday: CronField,
}

impl TemporalSchedule {
    pub fn parse(id: impl Into<String>, expr: &str) -> Result<Self, String> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(format!(
                "cron expression must have 5 fields, got {}",
                parts.len()
            ));
        }
        Ok(Self {
            id: id.into(),
            expression: expr.trim().to_string(),
            minute: CronField::parse(parts[0], 0, 59)?,
            hour: CronField::parse(parts[1], 0, 23)?,
            day: CronField::parse(parts[2], 1, 31)?,
            month: CronField::parse(parts[3], 1, 12)?,
            weekday: CronField::parse(parts[4], 0, 6)?,
        })
    }

    /// Compute the next UTC fire time strictly after `now_ms`, searching up to 366 days.
    pub fn next_fire_ms(&self, now_ms: i64) -> Result<i64, String> {
        if now_ms < 0 {
            return Err(String::from("now_ms must be non-negative"));
        }
        let mut unix_sec = (now_ms / 1_000) + 60;
        unix_sec -= unix_sec % 60;
        // Search up to 366 days of minutes (527,040 steps).
        for _ in 0..=527_040_u32 {
            let (month, day, hour, minute, dow) = unix_secs_to_utc_fields(unix_sec);
            if self.minute.matches(minute)
                && self.hour.matches(hour)
                && self.day.matches(day)
                && self.month.matches(month)
                && self.weekday.matches(dow)
            {
                return Ok(unix_sec.saturating_mul(1_000));
            }
            unix_sec = unix_sec.saturating_add(60);
        }
        Err(String::from("no matching cron fire time within 366 days"))
    }
}

/// Howard Hinnant's civil-from-days algorithm: pure integer UTC decomposition
/// returning `(month 1..=12, day 1..=31, hour 0..=23, minute 0..=59, dow 0=Sun..=6=Sat)`.
fn unix_secs_to_utc_fields(unix_sec: i64) -> (u32, u32, u32, u32, u32) {
    let days = unix_sec.div_euclid(86_400);
    let secs_of_day = unix_sec.rem_euclid(86_400);
    let hour = (secs_of_day / 3_600) as u32;
    let minute = ((secs_of_day % 3_600) / 60) as u32;
    // 1970-01-01 was Thursday (dow = 4 where Sunday = 0).
    let dow = (days + 4).rem_euclid(7) as u32;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (month, day, hour, minute, dow)
}
