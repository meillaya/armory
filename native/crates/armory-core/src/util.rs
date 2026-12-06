//! Small helpers shared by the ported modules: an ISO-8601 timestamp without a
//! date-time dependency, and JSON number formatting that matches
//! `JSON.stringify` where the difference is observable (integers print without
//! a `.0`).

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `new Date().toISOString()`: `YYYY-MM-DDTHH:MM:SS.mmmZ` in UTC.
pub(crate) fn iso8601_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    iso8601_from_unix_ms(now.as_millis() as i64)
}

/// Format milliseconds since the Unix epoch the way `Date#toISOString` does.
pub(crate) fn iso8601_from_unix_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = day_secs / 3600;
    let minute = (day_secs % 3600) / 60;
    let second = day_secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 to a civil date.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month, day)
}

/// A JSON number that serializes like `JSON.stringify(Number)`.
///
/// `serde_json` writes an `f64` of `1234.0` as `1234.0`; JavaScript writes
/// `1234`. The snapshot header is re-encoded byte-for-byte in the tests, so the
/// distinction matters. Non-finite values become `null`, as in JavaScript; `-0`
/// becomes `0`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct JsNumber(pub f64);

impl JsNumber {
    #[allow(dead_code)]
    pub(crate) fn get(self) -> f64 {
        self.0
    }
}

impl Serialize for JsNumber {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = self.0;
        if value.is_nan() || value.is_infinite() {
            return serializer.serialize_none();
        }
        if value == 0.0 {
            return serializer.serialize_i64(0);
        }
        if value.fract() == 0.0 {
            if value >= i64::MIN as f64 && value <= i64::MAX as f64 {
                return serializer.serialize_i64(value as i64);
            }
            if value > 0.0 && value <= u64::MAX as f64 {
                return serializer.serialize_u64(value as u64);
            }
        }
        serializer.serialize_f64(value)
    }
}

impl<'de> Deserialize<'de> for JsNumber {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = JsNumber;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON number")
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<JsNumber, E> {
                Ok(JsNumber(value as f64))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<JsNumber, E> {
                Ok(JsNumber(value as f64))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<JsNumber, E> {
                Ok(JsNumber(value))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// JavaScript's `ToUint32`: truncate toward zero, then wrap modulo 2^32.
pub(crate) fn js_to_uint32(value: f64) -> u32 {
    if !value.is_finite() || value == 0.0 {
        return 0;
    }
    let truncated = value.trunc();
    let mut modulo = truncated % 4_294_967_296.0;
    if modulo < 0.0 {
        modulo += 4_294_967_296.0;
    }
    // `modulo` is now in [0, 2^32); the cast truncates the (zero) fraction.
    modulo as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_time_matches_javascript() {
        assert_eq!(iso8601_from_unix_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            iso8601_from_unix_ms(1_767_691_745_976),
            "2026-01-06T09:29:05.976Z"
        );
        // A leap day, and a time before the epoch.
        assert_eq!(
            iso8601_from_unix_ms(1_709_164_800_000),
            "2024-02-29T00:00:00.000Z"
        );
        assert_eq!(iso8601_from_unix_ms(-1), "1969-12-31T23:59:59.999Z");
    }

    #[test]
    fn js_numbers_print_like_javascript() {
        assert_eq!(serde_json::to_string(&JsNumber(1234.0)).unwrap(), "1234");
        assert_eq!(serde_json::to_string(&JsNumber(1.5)).unwrap(), "1.5");
        assert_eq!(serde_json::to_string(&JsNumber(-0.0)).unwrap(), "0");
        assert_eq!(serde_json::to_string(&JsNumber(f64::NAN)).unwrap(), "null");
    }

    #[test]
    fn to_uint32_wraps() {
        assert_eq!(js_to_uint32(1.0), 1);
        assert_eq!(js_to_uint32(-1.0), u32::MAX);
        assert_eq!(js_to_uint32(4_294_967_297.0), 1);
        assert_eq!(js_to_uint32(1.7), 1);
        assert_eq!(js_to_uint32(f64::NAN), 0);
    }
}
