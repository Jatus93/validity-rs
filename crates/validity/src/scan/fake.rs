//! A scripted sensor for the scan tests: answers by opcode and queues the interrupts the
//! real sensor would raise.

use std::collections::VecDeque;
use std::time::Duration;

use crate::blobs::DB_WRITE_ENABLE;
use crate::capture::setup::{self, Setup};
use crate::command::{Channel, ImageChannel};
use crate::probe::RomInfo;
use crate::tables;

use super::{Event, Hooks};

pub struct FakeSensor {
    pub sent: Vec<Vec<u8>>,
    interrupts: VecDeque<Vec<u8>>,
    /// Errors to report from successive `51` status reads (0 = fine).
    pub scan_errors: VecDeque<u32>,
    /// Payloads of successive completing `6b` updates.
    pub updates: VecDeque<Vec<u8>>,
    update_calls: usize,
    next_record: u16,
    /// Whether `5e` matches.
    pub matches: bool,
}

impl FakeSensor {
    pub fn new() -> Self {
        Self {
            sent: vec![],
            interrupts: VecDeque::new(),
            scan_errors: VecDeque::new(),
            updates: VecDeque::new(),
            update_calls: 0,
            next_record: 20,
            matches: true,
        }
    }

    /// Drops queued interrupts (a sensor that never raises any).
    pub fn wait_interrupt_all(&mut self) -> usize {
        let n = self.interrupts.len();
        self.interrupts.clear();
        n
    }

    pub fn opcodes(&self) -> Vec<u8> {
        self.sent.iter().map(|c| c[0]).collect()
    }

    fn reply(&mut self, c: &[u8]) -> Vec<u8> {
        let ok = |payload: &[u8]| [&[0, 0][..], payload].concat();
        if c == DB_WRITE_ENABLE {
            return ok(&[]);
        }
        match c[0] {
            0x02 => {
                self.interrupts
                    .extend([vec![0], vec![2], vec![3, 0, 0], vec![3, 0, 4]]);
                ok(&[])
            }
            0x51 => {
                let mut p = 12_u32.to_le_bytes().to_vec();
                p.extend([10, 0, 20, 0, 1, 0, 2, 0]);
                p.extend(self.scan_errors.pop_front().unwrap_or(0).to_le_bytes());
                ok(&p)
            }
            0x68 => {
                self.interrupts.push_back(vec![0]);
                let key = u32::from_le_bytes(c[1..5].try_into().unwrap()) + 1;
                ok(&key.to_le_bytes())
            }
            0x6b => {
                self.update_calls += 1;
                self.interrupts.push_back(vec![0]);
                if self.update_calls % 2 == 1 {
                    ok(&[])
                } else {
                    ok(&self.updates.pop_front().unwrap())
                }
            }
            0x1a => vec![0x91, 0x04],
            0x4b => {
                let mut p = vec![3, 0, 0, 0, 11, 0, 0, 0];
                p.extend(b"StgWindsor\0");
                ok(&p)
            }
            0x4a => vec![0xb3, 0x04],
            0x45 => ok(&[0; 24]),
            0x47 => {
                self.next_record += 1;
                if c[3] == 0x0b {
                    self.interrupts.push_back(vec![0]);
                }
                ok(&self.next_record.to_le_bytes())
            }
            0x5e => {
                self.interrupts
                    .push_back(vec![if self.matches { 3 } else { 2 }]);
                ok(&[])
            }
            0x60 => {
                let mut p = vec![];
                for (tag, v) in [
                    (1_u16, &[7_u8, 0, 0, 0][..]),
                    (3, &[2, 0][..]),
                    (4, &[0xab; 4][..]),
                ] {
                    p.extend(tag.to_le_bytes());
                    p.extend(u16::try_from(v.len()).unwrap().to_le_bytes());
                    p.extend(v);
                }
                ok(&[&u16::try_from(p.len()).unwrap().to_le_bytes()[..], &p].concat())
            }
            _ => ok(&[]),
        }
    }
}

impl Channel for FakeSensor {
    type Error = ();
    fn cmd(&mut self, c: &[u8]) -> Result<Vec<u8>, ()> {
        self.sent.push(c.to_vec());
        Ok(self.reply(c))
    }
}

impl ImageChannel for FakeSensor {
    fn read_image(&mut self) -> Result<Vec<u8>, ()> {
        Err(())
    }

    fn wait_interrupt(&mut self, _: Duration) -> Result<Option<Vec<u8>>, ()> {
        Ok(self.interrupts.pop_front())
    }
}

/// Records events; cancels after `cancel_after` empty polls.
#[derive(Default)]
pub struct Recorder {
    pub events: Vec<Event>,
    pub polls: usize,
    pub pauses: usize,
}

impl Hooks for Recorder {
    fn cancelled(&mut self) -> bool {
        self.polls += 1;
        self.polls > 3
    }
    fn event(&mut self, event: Event) {
        self.events.push(event);
    }
    fn pause(&mut self) {
        self.pauses += 1;
    }
}

pub fn setup_199() -> Setup {
    let rom = RomInfo {
        timestamp: 0,
        build: 164,
        major: 6,
        minor: 7,
        product: 0x30,
        u1: 0,
    };
    let values = (0..0x70).map(|i| 0x70 + (i % 16)).collect();
    setup::build::<()>(
        tables::device_info(0x0190, 0x4a).unwrap(),
        rom,
        values,
        None,
    )
    .unwrap()
}

/// A `6b` reply payload with the given tagged values (each data after the 0x38 prefix).
pub fn update(items: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = vec![];
    for &(tag, data) in items {
        let mut item = vec![0; 0x38];
        item[..2].copy_from_slice(&tag.to_le_bytes());
        item[2..4].copy_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
        item.extend(data);
        body.extend(item);
    }
    [&u16::try_from(body.len()).unwrap().to_le_bytes()[..], &body].concat()
}
