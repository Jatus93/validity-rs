//! A scripted sensor for the scan tests: answers by opcode and queues the interrupts the
//! real sensor would raise.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use crate::blobs::DB_WRITE_ENABLE;
use crate::capture::setup::{self, Setup};
use crate::command::{Channel, ImageChannel};
use crate::db::identity_bytes;
use crate::probe::RomInfo;
use crate::sid::Sid;
use crate::tables;

use super::{Event, Hooks};

/// An enrolled user: owner, record id and `(record, subtype)` of each finger.
pub type FakeUser = (Sid, u16, Vec<(u16, u16)>);

#[allow(clippy::struct_excessive_bools)] // independent switches of a test double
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
    /// Whether the `StgWindsor` storage exists (`4b`); creating it (`47` under 1) sets it.
    pub storage: bool,
    /// The one enrolled user: owner, record id and `(record, subtype)` of each finger. A
    /// `4a` lookup finds it only by that owner's identity or by that record id. `48` removes
    /// a finger from it; a `47` finger for a subtype it still has is refused (`0x04c3`).
    pub user: Option<FakeUser>,
    /// Raises no interrupts at all (a finger that never comes), so hooks cancel the scan.
    pub silent: bool,
    /// Raises nothing after a finger record is stored (`47` type 0xb), as if the client
    /// cancelled before the sensor's write-done interrupt.
    pub store_silent: bool,
    /// `49` answers with the header of another record (id + 1).
    pub misreport: bool,
    /// Record values `49` returns: what `47` stored, or set by a test. A finger of `user`
    /// without one reads as [`finger_value`].
    pub values: HashMap<u16, Vec<u8>>,
}

/// The value `49` returns for a preset finger record that no test set.
pub fn finger_value(record: u16) -> Vec<u8> {
    format!("finger record {record}").into_bytes()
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
            storage: true,
            user: None,
            silent: false,
            store_silent: false,
            misreport: false,
            values: HashMap::new(),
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

    /// A `47` finger record under the user for a subtype it already has: the real sensor
    /// refuses it with status 0x04c3 (seen on hardware; python-validity never re-enrolls).
    fn duplicate_finger(&self, c: &[u8]) -> bool {
        let Some((_, user, fingers)) = &self.user else {
            return false;
        };
        let subtype = c.get(9..11).map(|b| u16::from_le_bytes([b[0], b[1]]));
        c[1..3] == user.to_le_bytes()
            && c[3] == 0x0b
            && fingers.iter().any(|&(_, t)| Some(t) == subtype)
    }

    /// What `49` reads for `record`: a stored value, or the default of a preset finger.
    fn value(&self, record: u16) -> Option<Vec<u8>> {
        let preset = self
            .user
            .as_ref()
            .is_some_and(|(_, _, f)| f.iter().any(|&(r, _)| r == record));
        self.values
            .get(&record)
            .cloned()
            .or_else(|| preset.then(|| finger_value(record)))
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
            0x4b if !self.storage => vec![0xb3, 0x04],
            0x4b => {
                let mut p = vec![3, 0, 0, 0, 11, 0, 0, 0];
                p.extend(b"StgWindsor\0");
                ok(&p)
            }
            0x4a => self
                .user
                .as_ref()
                .filter(|(owner, dbid, _)| asks_for(c, owner, *dbid))
                .map_or_else(|| vec![0xb3, 0x04], user_reply),
            0x45 => ok(&[0; 24]),
            0x47 if self.duplicate_finger(c) => vec![0xc3, 0x04],
            0x47 => {
                self.next_record += 1;
                if c[1..5] == [1, 0, 4, 0] {
                    self.storage = true;
                }
                if c[3] == 0x0b && self.store_silent {
                    self.interrupts.clear();
                } else if c[3] == 0x0b {
                    self.interrupts.push_back(vec![0]);
                }
                // A value a test preset stands for what the sensor keeps.
                self.values
                    .entry(self.next_record)
                    .or_insert_with(|| c[9..].to_vec());
                ok(&self.next_record.to_le_bytes())
            }
            0x49 => {
                let record = u16::from_le_bytes([c[1], c[2]]);
                self.value(record).map_or_else(
                    || vec![0xb3, 0x04],
                    |v| ok(&record_value_reply(record + u16::from(self.misreport), &v)),
                )
            }
            0x48 => {
                let record = u16::from_le_bytes([c[1], c[2]]);
                if let Some((_, _, fingers)) = &mut self.user {
                    fingers.retain(|&(r, _)| r != record);
                }
                ok(&[])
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

/// Whether `4a` command `c` asks for `owner`'s identity (`4a 0 storage len identity`) or for
/// record `dbid` (`4a dbid 0 0`).
fn asks_for(c: &[u8], owner: &Sid, dbid: u16) -> bool {
    match c.get(7..) {
        Some(identity) if !identity.is_empty() => identity == identity_bytes(owner),
        _ => c[1..3] == dbid.to_le_bytes(),
    }
}

/// A `49` reply payload: `dbid kind storage size`, two unused bytes, then the value.
fn record_value_reply(record: u16, value: &[u8]) -> Vec<u8> {
    let size = u16::try_from(value.len()).unwrap();
    let mut p: Vec<u8> = [record, 0x0b, 3, size, 0]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect();
    p.extend(value);
    p
}

/// A `4a` reply for `(owner, record id, fingers)`.
fn user_reply((owner, dbid, fingers): &FakeUser) -> Vec<u8> {
    let id = identity_bytes(owner);
    let count = u16::try_from(fingers.len()).unwrap();
    let id_len = u16::try_from(id.len()).unwrap();
    let mut p: Vec<u8> = [*dbid, count, 0, id_len]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect();
    for &(record, subtype) in fingers {
        p.extend(
            [record, subtype, 3, 0x100]
                .iter()
                .flat_map(|x| x.to_le_bytes()),
        );
    }
    p.extend(id);
    [&[0, 0][..], &p].concat()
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
        Ok(self.interrupts.pop_front().filter(|_| !self.silent))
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
