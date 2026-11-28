use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{Allowlist, HEADER, Owner};

/// A fresh directory under the system temp dir, removed when dropped.
pub struct Scratch(pub PathBuf);

impl Scratch {
    /// Creates the directory, unique per process and call.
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

    /// Where the allowlist goes in it.
    pub fn file(&self) -> PathBuf {
        self.0.join("allowlist")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The user most tests enroll.
fn gianm() -> Owner {
    Owner {
        uid: 1000,
        username: "gianm".into(),
    }
}

/// The fingers `owner` has in `list`, in order.
fn subtypes(list: &Allowlist, owner: &Owner) -> Vec<u16> {
    list.entries
        .iter()
        .filter(|((uid, _), (name, _))| *uid == owner.uid && *name == owner.username)
        .map(|(&(_, subtype), _)| subtype)
        .collect()
}

/// Two distinct record digests.
const D1: [u8; 32] = [0x11; 32];
/// See [`D1`].
const D2: [u8; 32] = [0x22; 32];

#[test]
fn a_missing_file_allows_nothing() {
    let dir = Scratch::new();
    let list = Allowlist::load(dir.file());
    assert!(!list.allows(&gianm(), 2, &D1));
    assert_eq!(subtypes(&list, &gianm()), [] as [u16; 0]);
}

#[test]
fn an_enrolled_print_is_allowed_after_a_restart() {
    let dir = Scratch::new();
    Allowlist::load(dir.file()).insert(&gianm(), 2, D1).unwrap();
    let list = Allowlist::load(dir.file());
    assert!(list.allows(&gianm(), 2, &D1));
    assert_eq!(subtypes(&list, &gianm()), [2]);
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
    assert_eq!(subtypes(&list, &reused), [] as [u16; 0]);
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
    assert_eq!(subtypes(&Allowlist::load(dir.file()), &gianm()), [3]);
    list.remove(1000, None).unwrap();
    assert_eq!(
        subtypes(&Allowlist::load(dir.file()), &gianm()),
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
        format!("{HEADER}\n1000 gianm 2 {}\n", "+1".repeat(32)),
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
        fs::remove_file(dir.0.join("allowlist.corrupt")).unwrap();
    }
    fs::write(dir.file(), &good).unwrap();
    assert!(Allowlist::load(dir.file()).allows(&gianm(), 2, &D1));
}

#[test]
fn a_file_that_is_not_text_is_set_aside_too() {
    let dir = Scratch::new();
    let bytes = [HEADER.as_bytes(), b"\n1000 gianm 2 \xff\n"].concat();
    fs::write(dir.file(), &bytes).unwrap();
    let mut list = Allowlist::load(dir.file());
    assert!(!dir.file().exists());
    assert_eq!(fs::read(dir.0.join("allowlist.corrupt")).unwrap(), bytes);
    list.insert(&gianm(), 2, D1).unwrap();
}

#[test]
fn a_file_that_can_be_neither_read_nor_moved_is_never_overwritten() {
    let dir = Scratch::new();
    fs::create_dir(dir.file()).unwrap(); // reading it fails
    for aside in super::asides(&dir.file()) {
        fs::write(aside, "kept").unwrap(); // and every place to move it to is taken
    }
    let mut list = Allowlist::load(dir.file());
    assert!(list.insert(&gianm(), 2, D1).is_err());
    assert!(list.remove(1000, None).is_err());
    assert!(dir.file().is_dir(), "left as it was");
}

#[test]
fn a_second_bad_file_does_not_replace_the_first_one_set_aside() {
    let dir = Scratch::new();
    for text in ["first\n", "second\n"] {
        fs::write(dir.file(), text).unwrap();
        Allowlist::load(dir.file());
    }
    let read = |name: &str| fs::read_to_string(dir.0.join(name)).unwrap();
    assert_eq!(read("allowlist.corrupt"), "first\n");
    assert_eq!(read("allowlist.corrupt.1"), "second\n");
}
