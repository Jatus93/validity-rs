// Replies are built by hand from the struct layouts in python-validity (`RomInfo.get`,
// `get_flash_info`, `get_fw_info`), field by field.
use super::{FlashInfo, FwInfo, FwModule, Partition, RomInfo, probe};
use crate::command::CommandError;
use crate::transport::{Transport, TransportError};

fn rom_reply() -> Vec<u8> {
    let mut r = vec![0, 0];
    r.extend(0x5a74_8cc2_u32.to_le_bytes()); // timestamp
    r.extend(1234_u32.to_le_bytes()); // build
    r.extend([6, 7, 0xee, 0x35, 0xee, 0xee, 0xee, 0x02]); // major, minor, pad, product, pad×3, u1
    r
}

fn flash_reply() -> Vec<u8> {
    let mut r = vec![0, 0];
    for v in [0x00ef_u16, 0x4014, 0x0100, 0, 0x1000, 0, 2] {
        r.extend(v.to_le_bytes());
    }
    for (id, kind, access, offset, size) in [
        (1u8, 4u8, 7u16, 0x1000u32, 0x1000u32),
        (2, 1, 2, 0x2000, 0x4_9000),
    ] {
        r.extend([id, kind]);
        r.extend(access.to_le_bytes());
        r.extend(offset.to_le_bytes());
        r.extend(size.to_le_bytes());
    }
    r
}

fn fw_reply() -> Vec<u8> {
    let mut r = vec![0, 0];
    for v in [6_u16, 0x7f, 1] {
        r.extend(v.to_le_bytes());
    }
    r.extend(0x5a74_8cc2_u32.to_le_bytes());
    for v in [3_u16, 4, 5, 6] {
        r.extend(v.to_le_bytes());
    }
    r.extend(0x100_u32.to_le_bytes());
    r
}

#[test]
fn parses_rom_info() {
    let rom = RomInfo::parse(&rom_reply()).unwrap();
    assert_eq!(
        rom,
        RomInfo {
            timestamp: 0x5a74_8cc2,
            build: 1234,
            major: 6,
            minor: 7,
            product: 0x35,
            u1: 2
        }
    );
}

#[test]
fn parses_flash_info_with_partitions() {
    let flash = FlashInfo::parse(&flash_reply()).unwrap();
    assert_eq!(flash.jedec_id, (0x00ef, 0x4014));
    assert_eq!((flash.blocks, flash.block_size), (0x100, 0x1000));
    assert_eq!(
        flash.partitions[1],
        Partition {
            id: 2,
            kind: 1,
            access_lvl: 2,
            offset: 0x2000,
            size: 0x4_9000
        }
    );
    assert_eq!(flash.partitions.len(), 2);
}

#[test]
fn parses_firmware_info_and_its_absence() {
    let fw = FwInfo::parse(&fw_reply()).unwrap().unwrap();
    assert_eq!((fw.major, fw.minor, fw.build_time), (6, 0x7f, 0x5a74_8cc2));
    assert_eq!(
        fw.modules,
        [FwModule {
            kind: 3,
            subtype: 4,
            major: 5,
            minor: 6,
            size: 0x100
        }]
    );
    assert_eq!(FwInfo::parse(&[0xb0, 0x04]), Ok(None));
}

#[test]
fn short_and_failed_replies_are_errors_not_panics() {
    let mut flash = flash_reply();
    flash.truncate(flash.len() - 1); // partition table cut short
    assert_eq!(FlashInfo::parse(&flash), Err(CommandError::Short));
    assert_eq!(RomInfo::parse(&rom_reply()[..10]), Err(CommandError::Short));
    assert_eq!(FwInfo::parse(&fw_reply()[..20]), Err(CommandError::Short));
    assert_eq!(
        RomInfo::parse(&[0x01, 0x04]),
        Err(CommandError::Status(0x0401))
    );
}

/// Answers from a script and records what was sent.
struct Scripted {
    replies: Vec<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}

impl Transport for Scripted {
    fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.sent.push(command.to_vec());
        Ok(self.replies.remove(0))
    }
}

#[test]
fn probe_sends_only_the_three_read_commands() {
    let mut t = Scripted {
        replies: vec![rom_reply(), flash_reply(), vec![0xb0, 0x04]],
        sent: vec![],
    };
    let report = probe(&mut t).unwrap();
    assert_eq!(t.sent, [vec![0x01], vec![0x3e], vec![0x43, 0x02]]);
    assert_eq!(report.rom.product, 0x35);
    assert!(report.firmware.is_none());
}
