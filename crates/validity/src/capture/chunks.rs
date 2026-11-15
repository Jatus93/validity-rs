//! A capture program is a list of `<HH type,len>`-prefixed chunks (`timeslot.split_chunks`).

/// One chunk: type and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// Chunk type (`0x2f` = 2D line count, `0x34` = 2D timeslot table, ...).
    pub kind: u16,
    /// Payload.
    pub data: Vec<u8>,
}

/// The program ends inside a chunk header or payload.
#[derive(Debug, PartialEq, Eq)]
pub struct Truncated;

/// Splits a program into chunks.
///
/// # Errors
/// [`Truncated`]; python-validity silently yields a short last chunk instead.
pub fn split(mut prog: &[u8]) -> Result<Vec<Chunk>, Truncated> {
    let mut out = Vec::new();
    while !prog.is_empty() {
        let (head, rest) = prog.split_at_checked(4).ok_or(Truncated)?;
        let kind = u16::from_le_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_le_bytes([head[2], head[3]]));
        let (data, rest) = rest.split_at_checked(len).ok_or(Truncated)?;
        out.push(Chunk {
            kind,
            data: data.to_vec(),
        });
        prog = rest;
    }
    Ok(out)
}

/// Joins chunks back into a program (`timeslot.merge_chunks`).
///
/// # Panics
/// If a payload is longer than `u16::MAX`.
#[must_use]
pub fn merge(chunks: &[Chunk]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in chunks {
        let len = u16::try_from(c.data.len()).expect("chunk payload fits in u16");
        out.extend_from_slice(&c.kind.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&c.data);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Chunk, Truncated, merge, split};

    #[test]
    fn split_and_merge_round_trip() {
        let prog = [0x2f, 0, 4, 0, 0x70, 0, 0, 0, 0x17, 0, 0, 0];
        let chunks = split(&prog).unwrap();
        assert_eq!(
            chunks,
            [
                Chunk {
                    kind: 0x2f,
                    data: vec![0x70, 0, 0, 0]
                },
                Chunk {
                    kind: 0x17,
                    data: vec![]
                }
            ]
        );
        assert_eq!(merge(&chunks), prog);
    }

    #[test]
    fn truncated_programs_are_rejected() {
        assert_eq!(split(&[0x2f, 0, 4]), Err(Truncated));
        assert_eq!(split(&[0x2f, 0, 4, 0, 1]), Err(Truncated));
    }
}
