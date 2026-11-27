//! Hex string literals copied from python-validity (command blobs, capture-program chunks).

/// Decodes a hex literal from the source.
///
/// # Panics
/// On an odd length or a non-hex digit: the literal is a typo in our source, so it must fail
/// loudly rather than send the sensor a command with bytes silently missing.
pub(crate) fn decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex literal");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex literal"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn decodes_pairs() {
        assert_eq!(decode("00ff3A"), [0x00, 0xff, 0x3a]);
        assert_eq!(decode(""), [] as [u8; 0]);
    }

    #[test]
    #[should_panic(expected = "hex literal")]
    fn a_bad_digit_panics_instead_of_being_dropped() {
        decode("39zz01");
    }

    #[test]
    #[should_panic(expected = "odd-length")]
    fn an_odd_length_panics() {
        decode("391");
    }
}
