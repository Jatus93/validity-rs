use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{Allowlist, HEADER, Owner};

/// A fresh directory under the system temp dir, removed when dropped.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "validityd-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn file(&self) -> PathBuf {
        self.0.join("allowlist")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gianm() -> Owner {
    Owner {
        uid: 1000,
        username: "gianm".into(),
    }
}

const D1: [u8; 32] = [0x11; 32];
const D2: [u8; 32] = [0x22; 32];

#[test]
fn a_missing_file_allows_nothing() {
    let dir = Scratch::new();
    let list = Allowlist::load(dir.file());
    assert!(!list.allows(&gianm(), 2, &D1));
    assert_eq!(list.subtypes(&gianm()), [] as [u16; 0]);
}

#[test]
fn an_enrolled_print_is_allowed_after_a_restart() {
    let dir = Scratch::new();
    Allowlist::load(dir.file()).insert(&gianm(), 2, D1).unwrap();
    let list = Allowlist::load(dir.file());
    assert!(list.allows(&gianm(), 2, &D1));
    assert_eq!(list.subtypes(&gianm()), [2]);
    let mode = fs::metadata(dir.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn only_the_exact_print_of_that_user_and_finger_is_allowed() {
    let dir = Scratch::new();
    let mut list = Allowlist::load(dir.file());
    list.insert(&gianm(), 2, D1).unwrap();
    assert!(!list.allows(&gianm(), 2, &D2), "another record");
    assert!(!list.allows(&gianm(), 3, &D1), "another finger");
    let reused = Owner {
        username: "newcomer".into(),
        ..gianm()
    };
    assert!(
        !list.allows(&reused, 2, &D1),
        "a new account on the same uid"
    );
    assert_eq!(list.subtypes(&reused), [] as [u16; 0]);
    let other = Owner {
        uid: 1001,
        ..gianm()
    };
    assert!(!list.allows(&other, 2, &D1), "another uid");
}

#[test]
fn re_enrolling_a_finger_replaces_its_print() {
    let dir = Scratch::new();
    let mut list = Allowlist::load(dir.file());
    list.insert(&gianm(), 2, D1).unwrap();
    list.insert(&gianm(), 2, D2).unwrap();
    assert!(!list.allows(&gianm(), 2, &D1));
    assert!(list.allows(&gianm(), 2, &D2));
}

#[test]
fn removing_one_finger_or_all_of_them_is_saved() {
    let dir = Scratch::new();
    let mut list = Allowlist::load(dir.file());
    list.insert(&gianm(), 2, D1).unwrap();
    list.insert(&gianm(), 3, D2).unwrap();
    list.remove(1000, Some(2)).unwrap();
    assert_eq!(Allowlist::load(dir.file()).subtypes(&gianm()), [3]);
    list.remove(1000, None).unwrap();
    assert_eq!(
        Allowlist::load(dir.file()).subtypes(&gianm()),
        [] as [u16; 0]
    );
}

#[test]
fn a_failed_save_changes_nothing() {
    let dir = Scratch::new();
    let mut list = Allowlist::load(dir.0.join("missing-dir/allowlist"));
    assert!(list.insert(&gianm(), 2, D1).is_err());
    assert!(!list.allows(&gianm(), 2, &D1));
}

#[test]
fn a_user_name_the_file_cannot_hold_is_refused() {
    let dir = Scratch::new();
    let mut list = Allowlist::load(dir.file());
    for name in ["", "two words", "new\nline"] {
        let owner = Owner {
            username: name.into(),
            ..gianm()
        };
        assert!(list.insert(&owner, 2, D1).is_err(), "{name:?}");
    }
}

#[test]
fn a_malformed_file_is_set_aside_and_allows_nothing() {
    let dir = Scratch::new();
    let good = format!("{HEADER}\n1000 gianm 2 {}\n", "11".repeat(32));
    for text in [
        "garbage\n".to_owned(),
        format!("{HEADER}\n1000 gianm 2 {}\n", "11".repeat(31)),
        format!("{HEADER}\n1000 gianm 2 {} extra\n", "11".repeat(32)),
        format!("{good}1000 gianm 2 {}\n", "22".repeat(32)),
    ] {
        fs::write(dir.file(), &text).unwrap();
        let list = Allowlist::load(dir.file());
        assert!(!list.allows(&gianm(), 2, &D1), "{text:?}");
        assert!(!dir.file().exists(), "{text:?}");
        assert_eq!(
            fs::read_to_string(dir.0.join("allowlist.corrupt")).unwrap(),
            text
        );
    }
    fs::write(dir.file(), &good).unwrap();
    assert!(Allowlist::load(dir.file()).allows(&gianm(), 2, &D1));
}
