//! Calendar dates and instants. Time zones come from the IANA tzdb via jiff;
//! its version is part of every receipt through `tzdb_version`.

use crate::error::{domain_err, Result, UcmError};
use crate::num::Rat;
use jiff::civil::{Date, DateTime};
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::{Span, Timestamp};
use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};
use std::sync::OnceLock;

#[cfg(target_arch = "wasm32")]
struct HostTzdb {
    version: String,
    loader: fn(&str) -> Option<Vec<u8>>,
}

#[cfg(target_arch = "wasm32")]
static HOST_TZDB: OnceLock<HostTzdb> = OnceLock::new();

/// Register a host-supplied read-only TZDB provider on `wasm32` targets so UCM
/// components require zero filesystem access while matching host IANA rules byte for byte.
#[cfg(target_arch = "wasm32")]
pub fn set_host_tzdb(version: String, loader: fn(&str) -> Option<Vec<u8>>) {
    let _ = HOST_TZDB.set(HostTzdb { version, loader });
}

#[cfg(not(target_arch = "wasm32"))]
fn read_tzdb_version() -> String {
    let mut candidates = Vec::new();
    if let Ok(dir) = std::env::var("TZDIR") {
        candidates.push(format!("{dir}/tzdata.zi"));
        candidates.push(format!("{dir}/+VERSION"));
    }
    candidates.push(String::from("/usr/share/zoneinfo/tzdata.zi"));
    candidates.push(String::from("/usr/share/zoneinfo/+VERSION"));
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Some(first) = text.lines().next().map(str::trim) {
                if let Some(ver) = first.strip_prefix("# version ") {
                    let v = ver.trim();
                    if !v.is_empty() {
                        return v.to_string();
                    }
                } else if !first.is_empty() && !first.starts_with('#') {
                    return first.to_string();
                }
            }
        }
    }
    String::from("jiff-tzdb")
}

#[cfg(target_arch = "wasm32")]
fn read_tzdb_version() -> String {
    HOST_TZDB
        .get()
        .map(|h| h.version.clone())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| String::from("jiff-tzdb"))
}

pub fn tzdb_version() -> &'static str {
    static VER: OnceLock<String> = OnceLock::new();
    VER.get_or_init(read_tzdb_version).as_str()
}

pub fn parse_date(s: &str) -> Result<Date> {
    Date::strptime("%Y-%m-%d", s.trim())
        .map_err(|_| UcmError::Input(format!("bad date {s}, expected YYYY-MM-DD")))
}

pub fn date_from_ymd(y: i64, m: i64, d: i64) -> Result<Date> {
    let (y, m, d) = (i16::try_from(y), i8::try_from(m), i8::try_from(d));
    match (y, m, d) {
        (Ok(y), Ok(m), Ok(d)) => {
            Date::new(y, m, d).map_err(|_| UcmError::Domain("no such date".into()))
        }
        _ => domain_err("date part out of range"),
    }
}

pub fn days_from_epoch(d: &Date) -> i64 {
    let epoch = Date::constant(1970, 1, 1);
    epoch
        .until(*d)
        .map(|span| i64::from(span.get_days()))
        .unwrap_or(0)
}

pub fn add_days(d: &Date, n: i64) -> Result<Date> {
    let span = Span::new()
        .try_days(n)
        .map_err(|_| UcmError::Domain("day count out of range".into()))?;
    d.checked_add(span)
        .map_err(|_| UcmError::Domain("date out of range".into()))
}

/// Add calendar months. A day past the end of the target month clamps to its last day.
pub fn add_months(d: &Date, n: i64) -> Result<Date> {
    let total = i64::from(d.year()) * 12 + i64::from(d.month() - 1) + n;
    let y = total.div_euclid(12);
    let m = total.rem_euclid(12) + 1;
    let mut day = i64::from(d.day());
    loop {
        if let Ok(x) = date_from_ymd(y, m, day) {
            return Ok(x);
        }
        day -= 1;
        if day < 28 {
            return domain_err("date out of range");
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn tz(name: &str) -> Result<TimeZone> {
    TimeZone::get(name).map_err(|_| UcmError::Domain(format!("unknown time zone {name}")))
}

#[cfg(target_arch = "wasm32")]
fn tz(name: &str) -> Result<TimeZone> {
    if name == "UTC" || name == "Etc/UTC" {
        return Ok(TimeZone::UTC);
    }
    let Some(host) = HOST_TZDB.get() else {
        return Err(UcmError::Domain(format!("unknown time zone {name}")));
    };
    let Some(bytes) = (host.loader)(name) else {
        return Err(UcmError::Domain(format!("unknown time zone {name}")));
    };
    TimeZone::tzif(name, &bytes).map_err(|_| UcmError::Domain(format!("unknown time zone {name}")))
}

fn secs_rat(ts: Timestamp) -> Rat {
    let s = BigInt::from(ts.as_second());
    let ns = BigInt::from(ts.subsec_nanosecond());
    Rat::from_integer(s) + Rat::new(ns, BigInt::from(1_000_000_000i64))
}

/// Parse an RFC 3339 instant with an explicit offset, for example 2026-11-07T10:00:00Z.
pub fn parse_instant_utc(s: &str) -> Result<Rat> {
    let ts: Timestamp = s
        .trim()
        .parse()
        .map_err(|_| UcmError::Input(format!("bad instant {s}, expected RFC 3339 with offset")))?;
    Ok(secs_rat(ts))
}

/// Interpret a local wall clock time in a named zone. Ambiguous or skipped local times refuse.
pub fn instant_in_zone(local: &str, zone: &str) -> Result<Rat> {
    let z = tz(zone)?;
    let t = local.trim();
    let naive = DateTime::strptime("%Y-%m-%dT%H:%M:%S", t)
        .or_else(|_| DateTime::strptime("%Y-%m-%dT%H:%M", t))
        .map_err(|_| {
            UcmError::Input(format!(
                "bad local time {local}, expected YYYY-MM-DDTHH:MM[:SS]"
            ))
        })?;
    let amb = z.to_ambiguous_timestamp(naive);
    match amb.offset() {
        AmbiguousOffset::Unambiguous { offset } => {
            let ts = offset
                .to_timestamp(naive)
                .map_err(|_| UcmError::Domain("instant out of range".into()))?;
            Ok(secs_rat(ts))
        }
        AmbiguousOffset::Fold { .. } => domain_err(format!("{local} is ambiguous in {zone}")),
        AmbiguousOffset::Gap { .. } => domain_err(format!("{local} does not exist in {zone}")),
    }
}

fn utc_parts(secs: &Rat) -> Result<(Timestamp, u32)> {
    let whole = secs.floor().to_integer();
    let frac = secs - Rat::from_integer(whole.clone());
    let ns = (frac * Rat::from_integer(BigInt::from(1_000_000_000u64)))
        .floor()
        .to_integer();
    let (w, n) = (whole.to_i64(), ns.to_u32());
    match (w, n) {
        (Some(w), Some(n)) => {
            let ts = Timestamp::new(w, n as i32)
                .map_err(|_| UcmError::Domain("instant out of range".into()))?;
            Ok((ts, n))
        }
        _ => domain_err("instant out of range"),
    }
}

pub fn local_date(secs: &Rat, zone: &str) -> Result<Date> {
    let (ts, _) = utc_parts(secs)?;
    Ok(ts.to_zoned(tz(zone)?).date())
}

pub fn local_text(secs: &Rat, zone: &str) -> Result<String> {
    let (ts, _) = utc_parts(secs)?;
    Ok(ts
        .to_zoned(tz(zone)?)
        .strftime("%Y-%m-%dT%H:%M:%S%:z")
        .to_string())
}

pub fn render_instant(secs: &Rat) -> String {
    match utc_parts(secs) {
        Ok((ts, ns)) => {
            let frac = secs - secs.floor();
            if frac.is_zero() {
                ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
            } else {
                format!("{}.{:09}Z", ts.strftime("%Y-%m-%dT%H:%M:%S"), ns)
            }
        }
        Err(_) => "out_of_range".into(),
    }
}

pub fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zones_and_months() {
        let a = instant_in_zone("2026-03-29T01:30", "Europe/Zurich").expect("before change");
        let b = instant_in_zone("2026-03-29T03:30", "Europe/Zurich").expect("after change");
        assert_eq!(b - a, Rat::from_integer(BigInt::from(3600)));
        assert!(instant_in_zone("2026-03-29T02:30", "Europe/Zurich").is_err());
        let d = parse_date("2026-01-31").expect("date");
        assert_eq!(add_months(&d, 1).expect("add").to_string(), "2026-02-28");
        assert!(!tzdb_version().is_empty());
    }

    #[test]
    fn dst_transitions_in_two_zones_and_conversions() {
        // Europe/Zurich spring-forward gap (2026-03-29 02:00 -> 03:00) and fall-back fold (2026-10-25 02:00..03:00)
        let zh_pre_spring =
            instant_in_zone("2026-03-29T01:30:00", "Europe/Zurich").expect("zh pre spring");
        let zh_post_spring =
            instant_in_zone("2026-03-29T03:30:00", "Europe/Zurich").expect("zh post spring");
        assert_eq!(
            zh_post_spring.clone() - zh_pre_spring.clone(),
            Rat::from_integer(BigInt::from(3600))
        );
        assert!(instant_in_zone("2026-03-29T02:15", "Europe/Zurich").is_err());
        assert_eq!(
            local_text(&zh_pre_spring, "Europe/Zurich").expect("text"),
            "2026-03-29T01:30:00+01:00"
        );
        assert_eq!(
            local_text(&zh_post_spring, "Europe/Zurich").expect("text"),
            "2026-03-29T03:30:00+02:00"
        );
        assert_eq!(
            local_date(&zh_post_spring, "Europe/Zurich")
                .expect("date")
                .to_string(),
            "2026-03-29"
        );

        let zh_pre_fall =
            instant_in_zone("2026-10-25T01:30", "Europe/Zurich").expect("zh pre fall");
        let zh_post_fall =
            instant_in_zone("2026-10-25T03:30", "Europe/Zurich").expect("zh post fall");
        assert_eq!(
            zh_post_fall.clone() - zh_pre_fall,
            Rat::from_integer(BigInt::from(10_800))
        );
        assert!(instant_in_zone("2026-10-25T02:30", "Europe/Zurich").is_err());
        assert_eq!(
            local_text(&zh_post_fall, "Europe/Zurich").expect("text"),
            "2026-10-25T03:30:00+01:00"
        );

        // America/New_York spring-forward gap (2026-03-08 02:00 -> 03:00) and fall-back fold (2026-11-01 01:00..02:00)
        let ny_pre_spring =
            instant_in_zone("2026-03-08T01:30", "America/New_York").expect("ny pre spring");
        let ny_post_spring =
            instant_in_zone("2026-03-08T03:30", "America/New_York").expect("ny post spring");
        assert_eq!(
            ny_post_spring.clone() - ny_pre_spring.clone(),
            Rat::from_integer(BigInt::from(3600))
        );
        assert!(instant_in_zone("2026-03-08T02:30", "America/New_York").is_err());
        assert_eq!(
            local_text(&ny_pre_spring, "America/New_York").expect("text"),
            "2026-03-08T01:30:00-05:00"
        );
        assert_eq!(
            local_text(&ny_post_spring, "America/New_York").expect("text"),
            "2026-03-08T03:30:00-04:00"
        );
        assert_eq!(
            local_date(&ny_post_spring, "America/New_York")
                .expect("date")
                .to_string(),
            "2026-03-08"
        );

        let ny_pre_fall =
            instant_in_zone("2026-11-01T00:30", "America/New_York").expect("ny pre fall");
        let ny_post_fall =
            instant_in_zone("2026-11-01T02:30", "America/New_York").expect("ny post fall");
        assert_eq!(
            ny_post_fall.clone() - ny_pre_fall,
            Rat::from_integer(BigInt::from(10_800))
        );
        assert!(instant_in_zone("2026-11-01T01:30", "America/New_York").is_err());
        assert_eq!(
            local_text(&ny_post_fall, "America/New_York").expect("text"),
            "2026-11-01T02:30:00-05:00"
        );

        // RFC 3339 instant parsing and rendering (whole and fractional seconds)
        let utc = parse_instant_utc("2026-11-07T08:30:00Z").expect("utc");
        let plus2 = parse_instant_utc("2026-11-07T10:30:00+02:00").expect("plus2");
        assert_eq!(utc, plus2);
        assert_eq!(render_instant(&utc), "2026-11-07T08:30:00Z");
        let frac = parse_instant_utc("2026-11-07T08:30:00.5Z").expect("frac");
        assert_eq!(render_instant(&frac), "2026-11-07T08:30:00.500000000Z");
        assert!(parse_instant_utc("2026-11-07T08:30:00").is_err());
        assert!(instant_in_zone("2026-11-07T08:30", "Mars/Olympus").is_err());

        // Calendar date arithmetic and edge cases
        let epoch = date_from_ymd(1970, 1, 1).expect("epoch");
        assert_eq!(days_from_epoch(&epoch), 0);
        let d = parse_date("2026-11-07").expect("d");
        assert_eq!(add_days(&d, 30).expect("add").to_string(), "2026-12-07");
        assert_eq!(add_days(&d, -7).expect("sub").to_string(), "2026-10-31");
        assert_eq!(
            add_months(&parse_date("2028-01-31").expect("leap"), 1)
                .expect("m")
                .to_string(),
            "2028-02-29"
        );
        assert_eq!(
            add_months(&parse_date("2026-03-31").expect("mar"), -1)
                .expect("m")
                .to_string(),
            "2026-02-28"
        );
        assert!(date_from_ymd(2026, 2, 29).is_err());
        assert!(is_leap(2028) && !is_leap(2026) && is_leap(2000) && !is_leap(1900));
    }
}
