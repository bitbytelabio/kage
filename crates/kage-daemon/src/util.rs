//! Small shared helpers.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kage_script::CallError;

/// Unix seconds.
pub(crate) fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Parses `90s`, `15m`, `2h`, `1d` or plain seconds.
pub(crate) fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (num, unit) = s
        .find(|c: char| !c.is_ascii_digit())
        .map_or((s, ""), |i| s.split_at(i));
    let n: u64 = num.parse().map_err(|_| format!("invalid duration {s:?}"))?;
    let mult: u64 = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("invalid duration unit in {s:?} (use s, m, h or d)")),
    };
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| format!("duration {s:?} is too large"))?;
    Ok(Duration::from_secs(secs))
}

/// A `since` filter: unix seconds, or an age like `10m` (that long ago).
pub(crate) fn parse_since(s: &str) -> Result<i64, CallError> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    if let Ok(n) = s.parse::<i64>() {
        return Ok(n);
    }
    let d = parse_duration(s).map_err(CallError::usage)?;
    let secs = i64::try_from(d.as_secs())
        .map_err(|_| CallError::usage(format!("duration {s:?} is too large")))?;
    Ok(now().saturating_sub(secs))
}

/// Random lowercase hex of `n` bytes.
pub(crate) fn rand_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    if getrandom::fill(&mut b).is_err() {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        for (i, x) in b.iter_mut().enumerate() {
            *x = (t >> ((i % 16) * 8)) as u8;
        }
    }
    hex::encode(b)
}

/// Maps a `kage-proxy` error to a call error (missing rows are `not_found`).
pub(crate) fn proxy_err(e: kage_proxy::Error) -> CallError {
    match &e {
        kage_proxy::Error::Db(kage_proxy::DbError::NoRows) => {
            CallError::not_found("not found (hint: kage ls)")
        }
        kage_proxy::Error::NoBodyRecord { id } => {
            CallError::not_found(format!("no exchange {id} (hint: kage ls)"))
        }
        kage_proxy::Error::InvalidCursor { .. } => CallError::usage(e.to_string()),
        _ => CallError::runtime(e.to_string()),
    }
}

/// Maps a `kage-proxy` error from looking up exchange `id` to a call error.
pub(crate) fn exchange_err(id: &str, e: kage_proxy::Error) -> CallError {
    match &e {
        kage_proxy::Error::Db(kage_proxy::DbError::NoRows)
        | kage_proxy::Error::NoBodyRecord { .. } => {
            CallError::not_found(format!("no exchange {id} (hint: kage ls)"))
        }
        _ => proxy_err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("90").unwrap(), Duration::from_secs(90));
        assert!(parse_duration("5y").is_err());
        assert!(parse_since("10m").unwrap() > 0);
        assert_eq!(parse_since("1700000000").unwrap(), 1_700_000_000);
    }

    #[test]
    fn overflow_durations_return_errors_without_panic() {
        assert!(parse_duration("400000000000000000m").is_err());
        assert!(parse_duration("9000000000000000h").is_err());
        assert!(parse_duration("300000000000000d").is_err());
        assert!(parse_since("400000000000000000m").is_err());
        assert!(parse_since("18446744073709551615s").is_err());
        assert!(parse_since("9223372036854775808s").is_err());
        let ancient = parse_since("9223372036854775807s").unwrap();
        assert!(ancient < 0, "huge valid age must not wrap to future");
    }

    #[test]
    fn missing_exchange_errors_name_the_fix() {
        let e = exchange_err("zzz", kage_proxy::Error::Db(kage_proxy::DbError::NoRows));
        assert_eq!(e.code, "not_found");
        assert_eq!(e.message, "no exchange zzz (hint: kage ls)");
        let g = proxy_err(kage_proxy::Error::Db(kage_proxy::DbError::NoRows));
        assert_eq!(g.code, "not_found");
        assert!(!g.message.contains("sql:"), "{}", g.message);
        assert!(g.message.contains("kage ls"), "{}", g.message);
        let b = proxy_err(kage_proxy::Error::NoBodyRecord { id: "ex1".into() });
        assert_eq!(b.message, "no exchange ex1 (hint: kage ls)");
    }
}
