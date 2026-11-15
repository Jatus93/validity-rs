use super::{Image, ImageError, Plan, UploadError, check, upload};
use crate::blobs::DB_WRITE_ENABLE;
use crate::command::{Channel, CommandError};

const NO_FW: [u8; 2] = [0xb0, 0x04];
const OK: [u8; 2] = [0, 0];

/// A sensor that answers by opcode and records every command.
struct FakeSensor {
    sent: Vec<Vec<u8>>,
    fw_loaded: bool,
    state_reg: u32,
    partition_size: u32,
    write_status: [u8; 2],
}

impl FakeSensor {
    fn new() -> Self {
        Self {
            sent: vec![],
            fw_loaded: false,
            state_reg: 2,
            partition_size: 0x3_e000,
            write_status: OK,
        }
    }

    fn opcodes(&self) -> Vec<u8> {
        self.sent.iter().map(|c| c[0]).collect()
    }
}

fn fw_info_reply() -> Vec<u8> {
    let mut r = vec![0, 0, 6, 0, 0x7f, 0, 0, 0];
    r.extend(0x5a74_8cc2_u32.to_le_bytes());
    r
}

fn flash_info_reply(size: u32) -> Vec<u8> {
    let mut r = vec![0, 0];
    for v in [0x00ef_u16, 0x40, 0x1000, 0, 0x100, 0, 1] {
        r.extend(v.to_le_bytes());
    }
    r.extend([2, 1, 2, 0]);
    r.extend(0x2000_u32.to_le_bytes());
    r.extend(size.to_le_bytes());
    r
}

impl Channel for FakeSensor {
    type Error = ();
    fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, ()> {
        self.sent.push(command.to_vec());
        Ok(match command[0] {
            0x43 if self.fw_loaded => fw_info_reply(),
            0x43 => NO_FW.to_vec(),
            0x3e => flash_info_reply(self.partition_size),
            0x07 => [&OK[..], &self.state_reg.to_le_bytes()].concat(),
            0x75 => vec![0, 0, 0, 0, 0, 0, 2, 0, 0x0d, 0],
            0x41 => self.write_status.to_vec(),
            0x1a => vec![0x91, 0x04],
            0x42 => {
                self.fw_loaded = true;
                OK.to_vec()
            }
            _ => OK.to_vec(),
        })
    }
}

fn file(body_len: usize) -> Vec<u8> {
    let mut f = b"header text\r\n\x1a".to_vec();
    f.extend((0..body_len).map(|i| u8::try_from(i % 251).unwrap()));
    f.extend([0x5a; 0x100]);
    f
}

#[test]
fn parse_drops_header_and_splits_signature() {
    let f = file(10);
    let image = Image::parse(&f).unwrap();
    assert_eq!(image.body, &f[14..24]);
    assert_eq!(image.signature, &[0x5a; 0x100][..]);
    assert_eq!(Image::parse(b"no header"), Err(ImageError::NoHeaderEnd));
    assert_eq!(Image::parse(&file(0)), Err(ImageError::TooShort));
}

#[test]
fn loaded_firmware_means_nothing_is_written() {
    let mut s = FakeSensor::new();
    s.fw_loaded = true;
    let f = file(10);
    assert!(matches!(
        upload(&mut s, &Image::parse(&f).unwrap()),
        Ok(Plan::AlreadyLoaded(_))
    ));
    assert_eq!(s.sent, [vec![0x43, 0x02]]);
}

#[test]
fn check_is_read_only() {
    let mut s = FakeSensor::new();
    let f = file(10);
    let plan = check(&mut s, &Image::parse(&f).unwrap()).unwrap();
    assert!(matches!(
        plan,
        Plan::Upload {
            partition_size: 0x3_e000
        }
    ));
    assert_eq!(s.opcodes(), [0x43, 0x3e]);
}

#[test]
fn upload_writes_chunks_then_signature_in_reference_order() {
    let mut s = FakeSensor::new();
    let f = file(0x1800);
    let image = Image::parse(&f).unwrap();
    assert!(matches!(upload(&mut s, &image), Ok(Plan::Uploaded(_))));
    let write = DB_WRITE_ENABLE[0];
    assert_eq!(
        s.opcodes(),
        [
            0x43, 0x3e, 0x08, 0x07, 0x75, write, 0x41, 0x1a, write, 0x41, 0x1a, 0x42, 0x43
        ]
    );
    assert_eq!(s.sent[5], DB_WRITE_ENABLE);
    let (first, second) = (&s.sent[6], &s.sent[9]);
    assert_eq!(&first[..13], &[0x41, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0]);
    assert_eq!(&first[13..], &image.body[..0x1000]);
    assert_eq!(
        &second[..13],
        &[0x41, 2, 1, 0, 0, 0, 0x10, 0, 0, 0, 8, 0, 0]
    );
    assert_eq!(&second[13..], &image.body[0x1000..]);
    assert_eq!(
        s.sent[11],
        [&[0x42, 2, 0, 0, 1][..], image.signature].concat()
    );
}

#[test]
fn wrong_state_register_stops_before_any_flash_write() {
    let mut s = FakeSensor::new();
    s.state_reg = 5;
    let f = file(10);
    let result = upload(&mut s, &Image::parse(&f).unwrap());
    assert!(
        matches!(result, Err(UploadError::UnexpectedRegister(5))),
        "{result:?}"
    );
    assert!(!s.opcodes().contains(&0x41));
}

#[test]
fn image_larger_than_partition_is_refused_read_only() {
    let mut s = FakeSensor::new();
    s.partition_size = 8;
    let f = file(10);
    let result = upload(&mut s, &Image::parse(&f).unwrap());
    assert!(
        matches!(
            result,
            Err(UploadError::TooLarge {
                body: 10,
                partition: 8
            })
        ),
        "{result:?}"
    );
    assert_eq!(s.opcodes(), [0x43, 0x3e]);
}

#[test]
fn failed_write_still_commits_and_stops() {
    let mut s = FakeSensor::new();
    s.write_status = [0x01, 0x04];
    let f = file(0x1800);
    let result = upload(&mut s, &Image::parse(&f).unwrap());
    assert!(
        matches!(
            result,
            Err(UploadError::Command(
                "write_flash (41)",
                CommandError::Status(0x0401)
            ))
        ),
        "{result:?}"
    );
    assert_eq!(s.sent.iter().filter(|c| c[0] == 0x41).count(), 1);
    assert_eq!(*s.opcodes().last().unwrap(), 0x1a);
}

#[test]
fn missing_firmware_after_upload_is_an_error() {
    struct Forgetful(FakeSensor);
    impl Channel for Forgetful {
        type Error = ();
        fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, ()> {
            let reply = self.0.cmd(command);
            self.0.fw_loaded = false;
            reply
        }
    }
    let mut s = Forgetful(FakeSensor::new());
    let f = file(10);
    let result = upload(&mut s, &Image::parse(&f).unwrap());
    assert!(matches!(result, Err(UploadError::NotLoaded)), "{result:?}");
}
