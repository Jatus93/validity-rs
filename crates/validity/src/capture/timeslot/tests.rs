// Instruction bytes are built by hand from the encoding table in python-validity's timeslot.py.
use super::{
    Insn, TimeslotError, decode, find_nth, find_nth_regwrite, op, patch_key_register, patch_repeats,
};

#[test]
fn decodes_each_encoding() {
    let d = |b: &[u8]| decode(b).unwrap();
    assert_eq!(
        d(&[0x04]),
        Insn {
            op: 4,
            len: 1,
            operands: [0; 3]
        }
    );
    assert_eq!(d(&[0x07, 0]).operands[0], 0x100);
    assert_eq!(
        d(&[0x09, 0x10]),
        Insn {
            op: 8,
            len: 2,
            operands: [0x110, 0, 0]
        }
    );
    assert_eq!(d(&[0x0b, 0x01]).op, 9);
    assert_eq!(
        d(&[0x0e]),
        Insn {
            op: 10,
            len: 1,
            operands: [2, 0, 0]
        }
    );
    assert_eq!(
        d(&[0x13, 0x05, 0]),
        Insn {
            op: 11,
            len: 3,
            operands: [3, 0x14, 0x100]
        }
    );
    assert_eq!(d(&[0x25]).operands[0], 5);
    assert_eq!(
        d(&[0x4f, 0x34, 0x12]),
        Insn {
            op: 13,
            len: 3,
            operands: [0x8000_203c, 0x1234, 0]
        }
    );
    assert_eq!(
        d(&[0x9a]),
        Insn {
            op: 14,
            len: 1,
            operands: [3, 2, 0]
        }
    );
    assert_eq!(
        d(&[0xd1, 0x00]),
        Insn {
            op: 15,
            len: 2,
            operands: [2, 1, 0x100]
        }
    );
    assert_eq!(decode(&[0x18]), Err(TimeslotError::Unhandled(0x18)));
    assert_eq!(decode(&[0x4f, 0x34]), Err(TimeslotError::Truncated));
}

#[test]
fn finds_nth_instruction_and_register_write() {
    // Enable Rx, Reg write 203c, Enable Rx, Reg write 2040, Reg write 203c
    let t = [0x06, 1, 0x4f, 1, 0, 0x06, 2, 0x50, 0, 0, 0x4f, 2, 0];
    assert_eq!(find_nth(&t, 2, |i| i.op == op::ENABLE_RX), Ok(5));
    assert_eq!(find_nth_regwrite(&t, 0x8000_203c, 2), Ok(10));
    assert_eq!(
        find_nth_regwrite(&t, 0x8000_203c, 3),
        Err(TimeslotError::NotFound)
    );
}

#[test]
fn patch_repeats_scales_leading_calls_only() {
    // Call(repeat 3), NOOP, Idle Rx, Call(repeat 1), Sample (stops), Call(repeat 3)
    let t = [
        0x10, 0x08, 3, 0x00, 0x07, 5, 0x10, 0x09, 1, 0x80, 0x10, 0x0a, 3, 0,
    ];
    let p = patch_repeats(&t, true, 2).unwrap();
    assert_eq!(&p[..3], &[0x10, 0x09, 6]);
    assert_eq!(&p[6..9], &[0x10, 0x09, 1]);
    assert_eq!(&p[10..13], &[0x10, 0x0a, 3]);
    assert_eq!(
        patch_repeats(&[0x10, 0, 200, 0], false, 2),
        Err(TimeslotError::Overflow)
    );
}

#[test]
fn patch_key_register_follows_the_last_call() {
    // 0: Call addr 0x08 (byte 2 -> 2<<2), 3: Call addr 0x0c, 6: End of Table, 7: NOOP
    // 8: routine A: reg write 203c = 1, Return
    // 12: routine B: reg write 203c = 1, reg write 203c = 2, Return
    let t = [
        0x10, 2, 1, 0x10, 3, 1, 0x01, 0x00, 0x4f, 1, 0, 0x02, 0x4f, 1, 0, 0x4f, 2, 0, 0x02,
    ];
    let p = patch_key_register(&t, 0xaa).unwrap();
    assert_eq!(p[16], 0xaa);
    assert_eq!(&p[..16], &t[..16]);
    assert_eq!(
        patch_key_register(&[0x06, 1, 0x01], 0xaa).unwrap(),
        [0x06, 1, 0x01]
    );
}
