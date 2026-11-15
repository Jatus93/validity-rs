//! fprintd finger names ↔ sensor subtypes (1 = right thumb … 10 = left little finger,
//! python-validity's `finger_ids`).

const NAMES: [&str; 10] = [
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
];

/// The pseudo-finger `VerifyStart` accepts for "any enrolled finger".
pub const ANY: &str = "any";

/// Subtype of an fprintd finger name.
pub fn subtype(name: &str) -> Option<u16> {
    let i = NAMES.iter().position(|n| *n == name)?;
    u16::try_from(i + 1).ok()
}

/// fprintd name of a subtype; `None` for subtypes fprintd has no name for.
pub fn name(subtype: u16) -> Option<&'static str> {
    NAMES.get(usize::from(subtype).checked_sub(1)?).copied()
}

#[cfg(test)]
mod tests {
    use super::{name, subtype};

    #[test]
    fn round_trip_and_unknowns() {
        assert_eq!(subtype("right-index-finger"), Some(2));
        assert_eq!(name(2), Some("right-index-finger"));
        assert_eq!(name(10), Some("left-little-finger"));
        assert_eq!(
            (name(0), name(11), subtype("any"), subtype("")),
            (None, None, None, None)
        );
    }
}
