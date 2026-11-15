// Structural checks against the reference algorithm, worked out by hand; the base program is
// the real type-0x199 table entry.
use super::{Mode, ProgramError, bitpack, build};
use crate::capture::chunks::{self, Chunk};
use crate::capture::setup::{self, Setup};
use crate::probe::RomInfo;
use crate::tables;

fn setup(product: u8) -> Setup {
    let rom = RomInfo {
        timestamp: 0,
        build: 164,
        major: 6,
        minor: 7,
        product,
        u1: 0,
    };
    let device = tables::device_info(0x0190, 0x4a).unwrap();
    let values = (0..0x90).map(|i| 0x70 + (i % 16)).collect();
    setup::build::<()>(device, rom, values, None).unwrap()
}

fn parse(cmd: &[u8]) -> (u16, u16, Vec<Chunk>) {
    let u = |i: usize| u16::from_le_bytes([cmd[i], cmd[i + 1]]);
    assert_eq!(cmd[0], 2);
    (u(1), u(3), chunks::split(&cmd[5..]).unwrap())
}

fn kinds(c: &[Chunk]) -> Vec<u16> {
    c.iter().map(|c| c.kind).collect()
}

#[test]
fn bitpack_matches_the_reference_bit_order() {
    assert_eq!(bitpack(&[1, 2, 3]), Ok((2, 1, vec![0x24])));
    assert_eq!(bitpack(&[0, 255]), Ok((8, 0, vec![0, 255])));
    assert_eq!(bitpack(&[3, 4, 4, 3, 4]), Ok((1, 3, vec![0b10110])));
    assert_eq!(bitpack(&[5, 5]), Err(ProgramError::BadFactoryValues));
}

#[test]
fn calibrate_command_header_and_chunks() {
    let s = setup(0x30);
    let (bpl, req, c) = parse(&build(&s, Mode::Calibrate, &[]).unwrap());
    assert_eq!(bpl, 0x78);
    assert_eq!(usize::from(req), 3 * s.lines_per_frame + 1);
    let base = kinds(&s.base_prog);
    assert_eq!(&kinds(&c)[..base.len()], base.as_slice());
    assert_eq!(&kinds(&c)[base.len()..], &[0x17, 0x44, 0x30, 0x43]);
    // No calibration data yet: the 2D table starts with a zero key line.
    let tst = c.iter().find(|c| c.kind == 0x34).unwrap();
    assert!(tst.data[..112].iter().all(|&b| b == 0));
    // Line update: 2 lines, both transformed (count 2 and 3), so no inline data.
    let update = &c.iter().find(|c| c.kind == 0x30).unwrap().data;
    assert_eq!(update.len(), 4 + 2 * 8);
    assert_eq!(update[..4], 2_u32.to_le_bytes());
}

#[test]
fn identify_adds_detect_and_reconstruction_and_no_requested_lines() {
    let s = setup(0x30);
    let (_, req, c) = parse(&build(&s, Mode::Identify, &[]).unwrap());
    assert_eq!(req, 0);
    let k = kinds(&c);
    assert_eq!(&k[k.len() - 6..], &[0x17, 0x4e, 0x2e, 0x44, 0x30, 0x43]);
    let (_, _, e) = parse(&build(&s, Mode::Enroll, &[]).unwrap());
    assert!(kinds(&e).contains(&0x26));
}

#[test]
fn calibration_data_adds_28_inline_lines() {
    let s = setup(0x30);
    let calib = vec![0x11; 112 * 0x78];
    let (_, _, c) = parse(&build(&s, Mode::Calibrate, &calib).unwrap());
    let update = &c.iter().find(|c| c.kind == 0x30).unwrap().data;
    assert_eq!(update[..4], 30_u32.to_le_bytes());
    assert_eq!(update.len(), 4 + 30 * 8 + 28 * 112 * 4);
    let tst = c.iter().find(|c| c.kind == 0x34).unwrap();
    assert!(tst.data[..112].iter().all(|&b| b == 0x11));
}

#[test]
fn other_rom_products_are_refused() {
    assert_eq!(
        build(&setup(0x31), Mode::Calibrate, &[]),
        Err(ProgramError::UnsupportedProduct(0x31))
    );
}
