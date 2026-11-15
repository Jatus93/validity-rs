//! Timeslot table instructions (`timeslot.decode_insn`) and the patches the Windows driver
//! applies to the 2D timeslot table (`Sensor.patch_timeslot_table`, `patch_timeslot_again`).

/// Instruction opcodes we look for.
pub mod op {
    /// End of Table.
    pub const END_OF_TABLE: u8 = 1;
    /// Return.
    pub const RETURN: u8 = 2;
    /// End of Data.
    pub const END_OF_DATA: u8 = 4;
    /// Enable Rx.
    pub const ENABLE_RX: u8 = 6;
    /// Call (operands: rx increment, address, repeat).
    pub const CALL: u8 = 11;
    /// Register Write (operands: address, value).
    pub const REG_WRITE: u8 = 13;
}

/// A decoded instruction: opcode, length in bytes, and its operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    /// Opcode (0–15).
    pub op: u8,
    /// Encoded length.
    pub len: usize,
    /// Operands, as `decode_insn` returns them (unused ones are 0).
    pub operands: [u32; 3],
}

/// The table is not decodable.
#[derive(Debug, PartialEq, Eq)]
pub enum TimeslotError {
    /// A byte that is no instruction (`0x18..=0x1f`).
    Unhandled(u8),
    /// An instruction runs past the end.
    Truncated,
    /// A patch would overflow a byte (python-validity raises `ValueError` too).
    Overflow,
    /// The instruction or register the program needs is not there.
    NotFound,
}

/// Decodes the instruction at the start of `b`.
///
/// # Errors
/// [`TimeslotError::Unhandled`] or [`TimeslotError::Truncated`].
pub fn decode(b: &[u8]) -> Result<Insn, TimeslotError> {
    let byte = |i: usize| {
        b.get(i)
            .copied()
            .map(u32::from)
            .ok_or(TimeslotError::Truncated)
    };
    let b0 = byte(0)?;
    let or_256 = |v: u32| if v == 0 { 0x100 } else { v };
    let (op, len, operands) = match b0 {
        0..=4 => (b0, 1, [0; 3]),
        5 | 6 => (b0, 2, [byte(1)?, 0, 0]),
        7 => (7, 2, [or_256(byte(1)?), 0, 0]),
        0x08 | 0x09 => (8, 2, [(b0 & 1) << 8 | byte(1)?, 0, 0]),
        0x0a | 0x0b => (9, 2, [(b0 & 1) << 8 | byte(1)?, 0, 0]),
        0x0c..=0x0f => (10, 1, [b0 & 3, 0, 0]),
        0x10..=0x17 => (11, 3, [b0 & 7, byte(1)? << 2, or_256(byte(2)?)]),
        0x18..=0x1f => return Err(TimeslotError::Unhandled(b[0])),
        0x20..=0x3f => (12, 1, [b0 & 0x1f, 0, 0]),
        0x40..=0x7f => (
            13,
            3,
            [(b0 & 0x3f) * 4 + 0x8000_2000, byte(1)? | byte(2)? << 8, 0],
        ),
        0x80..=0xbf => (14, 1, [(b0 & 0x38) >> 3, b0 & 7, 0]),
        _ => (15, 2, [(b0 & 0x38) >> 3, b0 & 7, or_256(byte(1)?)]),
    };
    let op = u8::try_from(op).map_err(|_| TimeslotError::Unhandled(b[0]))?; // always < 16
    Ok(Insn { op, len, operands })
}

/// Offset of the `n`th (1-based) instruction matching `pred` (`find_nth_insn`, `find_nth_regwrite`).
///
/// # Errors
/// [`TimeslotError`] for an undecodable table or no such instruction.
pub fn find_nth(b: &[u8], n: usize, pred: impl Fn(&Insn) -> bool) -> Result<usize, TimeslotError> {
    let (mut pc, mut seen) = (0, 0);
    while pc < b.len() {
        let insn = decode(&b[pc..])?;
        if pred(&insn) {
            seen += 1;
            if seen == n {
                return Ok(pc);
            }
        }
        pc += insn.len;
    }
    Err(TimeslotError::NotFound)
}

/// Offset of the `n`th Register Write to `addr`.
///
/// # Errors
/// As [`find_nth`].
pub fn find_nth_regwrite(b: &[u8], addr: u32, n: usize) -> Result<usize, TimeslotError> {
    find_nth(b, n, |i| i.op == op::REG_WRITE && i.operands[0] == addr)
}

/// `patch_timeslot_table`: multiplies Call repeat counts (> 1) by `mult`, optionally bumping
/// their address, while the table starts with Calls, NOOPs and Idle Rx; stops at anything else.
///
/// # Errors
/// [`TimeslotError::Overflow`] when a patched byte exceeds 255.
pub fn patch_repeats(table: &[u8], inc_address: bool, mult: u8) -> Result<Vec<u8>, TimeslotError> {
    let mut b = table.to_vec();
    let mut i = 0;
    while i + 3 < b.len() {
        match b[i] {
            x if x & 0xf8 == 0x10 => {
                if b[i + 2] > 1 {
                    b[i + 2] = b[i + 2].checked_mul(mult).ok_or(TimeslotError::Overflow)?;
                    if inc_address {
                        b[i + 1] = b[i + 1].checked_add(1).ok_or(TimeslotError::Overflow)?;
                    }
                }
                i += 3;
            }
            0 => i += 1,
            7 => i += 2,
            _ => break,
        }
    }
    Ok(b)
}

/// `patch_timeslot_again`: follows the last Call before the end of the table and, in the
/// routine it calls, sets the last Register Write to `0x8000203c` to `value` (low byte).
/// Leaves the table as is when there is no Call or no such write, like python-validity.
///
/// # Errors
/// [`TimeslotError`] for an undecodable table.
pub fn patch_key_register(table: &[u8], value: u8) -> Result<Vec<u8>, TimeslotError> {
    let mut b = table.to_vec();
    let Some(target) = last_before_end(&b, 0, |i| i.op == op::CALL)? else {
        return Ok(b);
    };
    let target =
        usize::try_from(operand_at(&b, target, 1)?).map_err(|_| TimeslotError::Truncated)?;
    let found = last_before_end(&b, target, |i| {
        i.op == op::REG_WRITE && i.operands[0] == 0x8000_203c
    })?;
    if let Some(pc) = found {
        b[pc + 1] = value;
    }
    Ok(b)
}

fn operand_at(b: &[u8], pc: usize, n: usize) -> Result<u32, TimeslotError> {
    Ok(decode(&b[pc..])?.operands[n])
}

/// Offset of the last instruction matching `pred` from `pc` until End of Table/Return/End of Data.
fn last_before_end(
    b: &[u8],
    mut pc: usize,
    pred: impl Fn(&Insn) -> bool,
) -> Result<Option<usize>, TimeslotError> {
    let mut found = None;
    while pc < b.len() {
        let insn = decode(&b[pc..])?;
        if matches!(insn.op, op::END_OF_TABLE | op::RETURN | op::END_OF_DATA) {
            break;
        }
        if pred(&insn) {
            found = Some(pc);
        }
        pc += insn.len;
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
