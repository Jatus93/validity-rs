// Expected entries are read off the reference tables by hand.
use super::{capture_prog, device_info, generated, sensor_type};
use crate::probe::RomInfo;

fn rom(major: u8, minor: u8, build: u32, u1: u8) -> RomInfo {
    RomInfo {
        timestamp: 0,
        build,
        major,
        minor,
        product: 0,
        u1,
    }
}

#[test]
fn tables_have_the_reference_sizes() {
    assert_eq!(
        (
            generated::DEVICE_INFO.len(),
            generated::SENSOR_TYPES.len(),
            generated::CAPTURE_PROGS.len()
        ),
        (417, 27, 42)
    );
}

#[test]
fn device_info_exact_and_fuzzy() {
    assert_eq!(device_info(0x0071, 0x01).unwrap().name, "VSI 55E  FM72-001");
    assert_eq!(device_info(0x0190, 0x4a).unwrap().kind, 0x0199);
    assert!(device_info(0x7777, 1).is_none());
}

#[test]
fn sensor_type_geometry() {
    let t = sensor_type(0x00db).unwrap();
    assert_eq!(
        (t.bytes_per_line, t.repeat_multiplier, t.line_width),
        (0x98, 1, 144)
    );
    assert_eq!(&t.calibration_blob[..3], &[0x10, 0x11, 0x12]);
    assert!(sensor_type(0x1234).is_none());
}

#[test]
fn capture_prog_matches_rom_major_and_type() {
    let found = capture_prog(&rom(6, 7, 164, 0), 0x199, 0x18, 0x19).unwrap();
    let entry = generated::CAPTURE_PROGS
        .iter()
        .find(|p| (p.major, p.dev_type, p.a0) == (6, 0x199, 0x18))
        .unwrap();
    assert_eq!(found, entry.blob);
    assert!(capture_prog(&rom(9, 0, 0, 0), 0x199, 0x18, 0x19).is_none());
}
