//! Windows-style security identifiers, which the on-chip database uses to name users
//! (python-validity `sid.py`). Unix users map to `S-1-5-21-111111111-1111111111-1111111111-<uid>`,
//! as python-validity's D-Bus service does, so its enrollments stay usable.

use std::fmt;

/// A SID: revision, 48-bit authority, sub-authorities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid {
    /// Revision (1).
    pub revision: u8,
    /// Identifier authority (48 bits).
    pub authority: u64,
    /// Sub-authorities.
    pub sub: Vec<u32>,
}

/// Bytes or text that are not a SID.
#[derive(Debug, PartialEq, Eq)]
pub struct BadSid;

impl Sid {
    /// The SID python-validity gives Unix user `uid`.
    #[must_use]
    pub fn for_uid(uid: u32) -> Self {
        Self {
            revision: 1,
            authority: 5,
            sub: vec![21, 111_111_111, 1_111_111_111, 1_111_111_111, uid],
        }
    }

    /// Binary form: revision, count, authority (48-bit big-endian), sub-authorities (LE).
    ///
    /// # Panics
    /// With more than 255 sub-authorities.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![
            self.revision,
            u8::try_from(self.sub.len()).expect("at most 255 sub-authorities"),
        ];
        b.extend_from_slice(&self.authority.to_be_bytes()[2..]);
        for s in &self.sub {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    /// Parses the binary form, which must be exactly as long as its count says.
    ///
    /// # Errors
    /// [`BadSid`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, BadSid> {
        let (&[revision, count], rest) = b.split_first_chunk::<2>().ok_or(BadSid)?;
        let (auth, subs) = rest.split_first_chunk::<6>().ok_or(BadSid)?;
        if subs.len() != usize::from(count) * 4 {
            return Err(BadSid);
        }
        let mut a = [0; 8];
        a[2..].copy_from_slice(auth);
        let sub = subs
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_le_bytes(c))
            .collect();
        Ok(Self {
            revision,
            authority: u64::from_be_bytes(a),
            sub,
        })
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S-{}-{}", self.revision, self.authority)?;
        self.sub.iter().try_for_each(|s| write!(f, "-{s}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{BadSid, Sid};

    #[test]
    fn uid_sid_round_trips_and_prints_like_python_validity() {
        let sid = Sid::for_uid(1000);
        assert_eq!(
            sid.to_string(),
            "S-1-5-21-111111111-1111111111-1111111111-1000"
        );
        let b = sid.to_bytes();
        assert_eq!(&b[..8], &[1, 5, 0, 0, 0, 0, 0, 5]);
        assert_eq!(&b[8..12], &21_u32.to_le_bytes());
        assert_eq!(b.len(), 8 + 5 * 4);
        assert_eq!(Sid::from_bytes(&b), Ok(sid));
    }

    #[test]
    fn length_must_match_count() {
        let b = Sid::for_uid(1).to_bytes();
        assert_eq!(Sid::from_bytes(&b[..b.len() - 1]), Err(BadSid));
        assert_eq!(Sid::from_bytes(&[1]), Err(BadSid));
    }
}
