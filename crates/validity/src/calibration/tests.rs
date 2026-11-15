// Expected values are worked out by hand from the python-validity formulas.
use sha2::{Digest, Sha256};

use super::{
    Calibration, CalibrationError, Persisted, average, clean_slate, host_data, host_file, persist,
    process, run, stored_clean_slate,
};
use crate::blobs::DB_WRITE_ENABLE;
use crate::capture::setup::{self, Setup};
use crate::command::{Channel, ImageChannel};
use crate::probe::RomInfo;
use crate::tables;

fn setup_199() -> Setup {
    let rom = RomInfo {
        timestamp: 0,
        build: 164,
        major: 6,
        minor: 7,
        product: 0x30,
        u1: 0,
    };
    let values = (0..0x90).map(|i| 0x70 + (i % 16)).collect();
    setup::build::<()>(
        tables::device_info(0x0190, 0x4a).unwrap(),
        rom,
        values,
        None,
    )
    .unwrap()
}

#[test]
fn scale_and_add_saturate_like_the_reference() {
    // bpl 10: header 1..=8, then 0x80 -> 0, 0xff -> 127*10/34 = 37, 0x00 -> -37 (truncated)
    let cooked = [
        1, 2, 3, 4, 5, 6, 7, 8, 0x80, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x81,
    ];
    let first = process(&cooked, &[], 10);
    assert_eq!(
        first,
        [
            1, 2, 3, 4, 5, 6, 7, 8, 0, 37, 1, 2, 3, 4, 5, 6, 7, 8, 0xdb, 0
        ]
    );
    let previous = [
        9, 9, 9, 9, 9, 9, 9, 9, 0x10, 0x7f, 9, 9, 9, 9, 9, 9, 9, 9, 0x80, 0xf0,
    ];
    let combined = process(&cooked, &previous, 10);
    // old headers kept; 0x10+0, 0x7f+37 saturates, -128-37 saturates, -16+0
    assert_eq!(
        combined,
        [
            9, 9, 9, 9, 9, 9, 9, 9, 0x10, 0x7f, 9, 9, 9, 9, 9, 9, 9, 9, 0x80, 0xf0
        ]
    );
}

#[test]
fn average_interleaved_uses_the_second_frame_only() {
    let mut s = setup_199();
    s.lines_per_frame = 224; // 2 lines per calibration line
    let frame = 224 * 0x78;
    let mut raw = vec![0xff; frame];
    for line in 0..224 {
        raw.extend(std::iter::repeat_n(
            if line % 2 == 0 { 10 } else { 21 },
            0x78,
        ));
    }
    let out = average::<()>(&raw, &s).unwrap();
    assert_eq!(out.len(), 112 * 0x78);
    assert!(out.iter().all(|&b| b == 15)); // (10 + 21) / 2, floored
    assert!(matches!(
        average::<()>(&raw[..raw.len() - 1], &s),
        Err(CalibrationError::ShortImage { .. })
    ));
}

#[test]
fn average_plain_skips_two_frames() {
    let mut s = setup_199();
    s.lines_per_frame = 112; // interleave 1
    s.tuning.calibration_frames = 6;
    let frame = 112 * 0x78;
    let raw: Vec<u8> = [0xff, 0xff, 2, 4, 6, 9]
        .iter()
        .flat_map(|&v| std::iter::repeat_n(v, frame))
        .collect();
    let out = average::<()>(&raw, &s).unwrap();
    assert_eq!(out.len(), frame);
    assert!(out.iter().all(|&b| b == 5)); // 21 / 4
}

#[test]
fn clean_slate_layout() {
    let cs = clean_slate(&[0xaa, 0xbb]);
    let body = [2, 0, 0xaa, 0xbb, 0, 0];
    assert_eq!(&cs[..4], &[0x02, 0x50, 6, 0]);
    assert_eq!(&cs[4..0x24], Sha256::digest(body).as_slice());
    assert_eq!(&cs[0x24..0x44], &[0; 0x20]);
    assert_eq!(&cs[0x44..], &body);
}

/// A sensor with a flash partition 6 and a scan endpoint.
struct FakeSensor {
    sent: Vec<Vec<u8>>,
    flash: Vec<u8>,
    image: Vec<u8>,
}

impl FakeSensor {
    fn new(image: Vec<u8>) -> Self {
        Self {
            sent: vec![],
            flash: vec![0xff; 0x8000],
            image,
        }
    }

    fn opcodes(&self) -> Vec<u8> {
        self.sent.iter().map(|c| c[0]).collect()
    }
}

impl Channel for FakeSensor {
    type Error = ();
    fn cmd(&mut self, c: &[u8]) -> Result<Vec<u8>, ()> {
        self.sent.push(c.to_vec());
        let u32_at = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap()) as usize;
        Ok(match c[0] {
            0x40 => {
                let (addr, size) = (u32_at(5), u32_at(9));
                let data = &self.flash[addr..addr + size];
                let mut r = vec![0, 0];
                r.extend(u32::try_from(size).unwrap().to_le_bytes());
                r.extend([0, 0]);
                r.extend(data);
                r
            }
            0x41 => {
                let (addr, len) = (u32_at(5), u32_at(9));
                self.flash[addr..addr + len].copy_from_slice(&c[13..]);
                vec![0, 0]
            }
            0x3f => {
                self.flash.fill(0xff);
                vec![0, 0]
            }
            0x1a => vec![0x91, 0x04],
            _ => vec![0, 0],
        })
    }
}

impl ImageChannel for FakeSensor {
    fn read_image(&mut self) -> Result<Vec<u8>, ()> {
        Ok(self.image.clone())
    }

    fn wait_interrupt(&mut self, _: std::time::Duration) -> Result<Option<Vec<u8>>, ()> {
        Ok(None)
    }
}

#[test]
fn run_does_three_scans_then_the_clean_slate_and_writes_nothing() {
    let s = setup_199();
    let need = 2 * s.lines_per_frame * 0x78;
    let mut sensor = FakeSensor::new(vec![0x90; need]);
    let cal = run(&mut sensor, &s).unwrap();
    assert_eq!(sensor.opcodes(), [2, 0x02, 0x02, 0x02]);
    assert!(
        sensor.sent[1].len() > sensor.sent[0].len(),
        "2nd scan carries calibration lines"
    );
    assert_eq!(cal.data.len(), s.lines_per_frame / 2 * 0x78);
    assert!(
        cal.data
            .chunks(0x78)
            .all(|l| l[8..].iter().all(|&b| b == 12))
    ); // 3 × scale(0x90)=4
    assert!(sensor.flash.iter().all(|&b| b == 0xff));
}

#[test]
fn persist_writes_once_and_replaces_a_different_record() {
    let mut sensor = FakeSensor::new(vec![]);
    let record = clean_slate(&[7; 0x1100]);
    assert_eq!(persist(&mut sensor, &record).unwrap(), Persisted::Written);
    assert!(!sensor.opcodes().contains(&0x3f));
    assert_eq!(
        sensor
            .sent
            .iter()
            .filter(|c| c.as_slice() == DB_WRITE_ENABLE)
            .count(),
        2
    ); // 2 chunks
    assert_eq!(&sensor.flash[..record.len()], record.as_slice());
    assert_eq!(
        stored_clean_slate(&mut sensor).unwrap(),
        Some(record[4..0x24].try_into().unwrap())
    );

    sensor.sent.clear();
    assert_eq!(persist(&mut sensor, &record).unwrap(), Persisted::Unchanged);
    assert_eq!(sensor.opcodes(), [0x40]);

    let other = clean_slate(&[8; 0x10]);
    assert_eq!(persist(&mut sensor, &other).unwrap(), Persisted::Replaced);
    assert!(sensor.opcodes().contains(&0x3f));
}

#[test]
fn stored_clean_slate_rejects_corruption() {
    let mut sensor = FakeSensor::new(vec![]);
    assert_eq!(stored_clean_slate(&mut sensor).unwrap(), None);
    let record = clean_slate(&[7; 0x20]);
    sensor.flash[..record.len()].copy_from_slice(&record);
    sensor.flash[0x50] ^= 1;
    assert_eq!(stored_clean_slate(&mut sensor).unwrap(), None);
}

#[test]
fn host_file_is_tied_to_the_clean_slate() {
    let cs = clean_slate(&[1, 2, 3]);
    let cal = Calibration {
        data: vec![9; 4],
        clean_slate: cs.clone(),
    };
    let file = host_file(&cal);
    let stored: [u8; 32] = cs[4..0x24].try_into().unwrap();
    assert_eq!(host_data(&file, &stored), Some(&[9; 4][..]));
    assert_eq!(host_data(&file, &[0; 32]), None);
    assert_eq!(host_data(&file[..32], &stored), None);
}
