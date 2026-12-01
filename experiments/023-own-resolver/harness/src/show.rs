//! A length of time for a person to read.
//!
//! Times are taken with the clock that only goes forward (`Instant`)
//! and kept in whole nanoseconds. Shown, they are three figures and a
//! unit that goes up by thousands: `812 ns`, `4.21 us`, `385 us`,
//! `10.4 ms`, `1.77 s` (owner, 2026-11-30: "whole nanoseconds are not
//! exactly human friendly"). Never wider than seven characters, so a
//! column of them lines up when set to the right. `us` for
//! microseconds: the proper letter is not on a keyboard, nor in every
//! console's character set.
//!
//! By whole-number arithmetic only: printing a fraction the ordinary
//! way brings in fourteen kilobytes of code for it (measured here).

const UNITS: [(u64, &str); 4] = [(1, "ns"), (1_000, "us"), (1_000_000, "ms"), (1_000_000_000, "s")];

pub(crate) fn time(ns: u64) -> String {
    let mut unit = UNITS.iter().rposition(|(size, _)| ns >= *size).unwrap_or(0);
    loop {
        let (size, name) = UNITS[unit];
        // Three figures: two after the point under ten, one under a
        // hundred, none above; rounded to the nearest.
        for (below, places, scale) in [(10, 2, 100u64), (100, 1, 10), (1000, 0, 1)] {
            let scaled = ((ns as u128 * scale as u128 + size as u128 / 2) / size as u128) as u64;
            if scaled < below * scale || (places == 0 && unit == UNITS.len() - 1) {
                return match places {
                    0 => format!("{scaled} {name}"),
                    _ if size == 1 => format!("{ns} {name}"),
                    _ => format!("{}.{:0places$} {name}", scaled / scale, scaled % scale),
                };
            }
        }
        // Rounded up to a thousand: one of the next unit.
        unit += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::time;

    #[test]
    fn three_figures_and_a_unit() {
        for (ns, shown) in [
            (0, "0 ns"),
            (7, "7 ns"),
            (812, "812 ns"),
            (999, "999 ns"),
            (1_000, "1.00 us"),
            (4_210, "4.21 us"),
            (4_215, "4.22 us"),
            (38_549, "38.5 us"),
            (385_000, "385 us"),
            (999_499, "999 us"),
            // Rounding carries into the next unit, not into four figures.
            (999_500, "1.00 ms"),
            (9_996_000, "10.0 ms"),
            (10_381_000, "10.4 ms"),
            (99_960_000, "100 ms"),
            (270_602_000, "271 ms"),
            (1_772_159_000, "1.77 s"),
            (59_950_000_000, "60.0 s"),
            (3_600_000_000_000, "3600 s"),
        ] {
            assert_eq!(time(ns), shown, "{ns}");
        }
        // Never wider than seven, below a thousand seconds.
        for ns in [1u64, 12, 123, 1_234, 12_345, 123_456, 1_234_567, 12_345_678, 123_456_789, 1_234_567_890, 999_999_999_999] {
            assert!(time(ns).len() <= 7, "{ns}: {}", time(ns));
        }
    }
}
