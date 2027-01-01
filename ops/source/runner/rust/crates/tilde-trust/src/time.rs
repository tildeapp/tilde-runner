//! The one timestamp the list carries, `issued_at`, read in the one shape every earlier reader
//! accepted: what Go's `time.Parse(time.RFC3339, …)` and the `time` crate's `Rfc3339`, the
//! runner's earlier reader, both take. Each refused a few forms the other took; this reads neither.

/// `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)` to Unix seconds, the fraction dropped.
///
/// The `T` and `Z` are upper case (the `time` crate also took lower case and any separator), the
/// fraction is optional and may have any number of digits after a `.` (Go also took a `,`), a day
/// must exist in its month, hours run to 23 and minutes and seconds to 59 (the `time` crate also
/// took a leap second), and the offset's hours run to 23 and its minutes to 59 (Go also took 24 and
/// 60, and a one-digit hour).
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let number = |from: usize, len: usize| -> Option<i64> {
        let digits = bytes.get(from..from.checked_add(len)?)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(digits).ok()?.parse().ok()
    };
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if !separators
        .iter()
        .all(|(at, byte)| bytes.get(*at) == Some(byte))
    {
        return None;
    }
    let year = number(0, 4)?;
    let month = number(5, 2)?;
    let day = number(8, 2)?;
    let hour = number(11, 2)?;
    let minute = number(14, 2)?;
    let second = number(17, 2)?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut at = 19;
    if bytes.get(at) == Some(&b'.')
        && bytes
            .get(at.checked_add(1)?)
            .is_some_and(u8::is_ascii_digit)
    {
        at = at.checked_add(1)?;
        while bytes.get(at).is_some_and(u8::is_ascii_digit) {
            at = at.checked_add(1)?;
        }
    }
    let offset = match bytes.get(at..)? {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let hours = number(at.checked_add(1)?, 2)?;
            let minutes = number(at.checked_add(4)?, 2)?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let seconds = hours
                .checked_mul(3600)?
                .checked_add(minutes.checked_mul(60)?)?;
            if *sign == b'-' {
                seconds.checked_neg()?
            } else {
                seconds
            }
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?
        .checked_sub(offset)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the given proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = year.div_euclid(400);
    let year_of_era = year.checked_sub(era.checked_mul(400)?)?;
    let shifted_month = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let day_of_year = shifted_month
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.checked_div(4)?)?
        .checked_sub(year_of_era.checked_div(100)?)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_go_writes() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2026-10-07T12:00:00Z"), Some(1_791_374_400));
        assert_eq!(parse_rfc3339("2026-12-20T03:14:50Z"), Some(1_797_736_490));
        assert_eq!(parse_rfc3339("2000-02-29T23:59:59Z"), Some(951_868_799));
        assert_eq!(parse_rfc3339("0000-01-01T00:00:00Z"), Some(-62_167_219_200));
        assert_eq!(parse_rfc3339("9999-12-31T23:59:59Z"), Some(253_402_300_799));
    }

    #[test]
    fn reads_offsets_and_fractions() {
        assert_eq!(
            parse_rfc3339("2026-10-07T14:00:00+02:00"),
            Some(1_791_374_400)
        );
        assert_eq!(
            parse_rfc3339("2026-10-07T04:30:00-07:30"),
            Some(1_791_374_400)
        );
        assert_eq!(
            parse_rfc3339("2026-10-07T12:00:00.999999999999Z"),
            Some(1_791_374_400)
        );
        assert_eq!(parse_rfc3339("2026-10-07T12:00:00.5Z"), Some(1_791_374_400));
    }

    #[test]
    fn refuses_what_go_refuses() {
        for text in [
            "",
            "2026-10-07",
            "2026-10-07 12:00:00Z",
            "2026-10-07t12:00:00Z",
            "2026-10-07T12:00:00z",
            "2026-10-07T12:00:00",
            "2026-10-07T12:00Z",
            "2026-13-07T12:00:00Z",
            "2026-00-07T12:00:00Z",
            "2026-02-29T12:00:00Z",
            "2026-04-31T12:00:00Z",
            "2026-10-00T12:00:00Z",
            "2026-10-07T24:00:00Z",
            "2026-10-07T12:60:00Z",
            "2026-10-07T12:00:60Z",
            "2026-10-07T12:00:00.Z",
            "2026-10-07T12:00:00+0200",
            "2026-10-07T12:00:00Z ",
            "26-10-07T12:00:00Z",
            "+2026-10-07T12:00:00Z",
            "2026-1-07T12:00:00Z",
            "2026-10-07T12:00:00+02:00:00",
        ] {
            assert_eq!(parse_rfc3339(text), None, "{text}");
        }
    }

    #[test]
    fn refuses_forms_only_go_accepts() {
        // Go's `time.Parse` falls back to a general reader that takes an offset of 24 hours or of 60
        // minutes and a one-digit hour, and it takes a comma before the fraction. No signer writes
        // these, and the `time` crate refuses each.
        for text in [
            "2026-10-07T12:00:00+24:00",
            "2026-10-07T12:00:00-24:00",
            "2026-10-07T12:00:00+02:60",
            "2026-10-07T9:00:00+01:00",
            "2026-10-07T0:00:00Z",
            "2026-10-07T12:00:00,5Z",
        ] {
            assert_eq!(parse_rfc3339(text), None, "{text}");
        }
    }

    #[test]
    fn refuses_forms_only_the_time_crate_accepts() {
        // The runner's earlier reader took any separator, a lower-case `z` and a leap second at the
        // end of a month. No signer writes these, and Go refuses each.
        for text in [
            "2026-10-07 12:00:00Z",
            "2026-10-07x12:00:00Z",
            "2026-10-07t12:00:00Z",
            "2026-10-07T12:00:00z",
            "2026-12-31T23:59:60Z",
            "2026-06-30T23:59:60Z",
        ] {
            assert_eq!(parse_rfc3339(text), None, "{text}");
        }
    }
}
