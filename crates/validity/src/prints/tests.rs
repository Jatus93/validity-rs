// The fake sensor's match result always names user record 7, finger subtype 2.
use super::{Enrolled, Verdict, delete, enroll, fingers, verify};
use crate::scan::fake::{FakeSensor, Recorder, setup_199, update};
use crate::sid::Sid;

fn sid() -> Sid {
    Sid::for_uid(1000)
}

/// A sensor where uid 1000 (the caller in these tests) is record `user` with `fingers`.
fn enrolled(user: u16, fingers: &[(u16, u16)]) -> FakeSensor {
    enrolled_for(1000, user, fingers)
}

/// A sensor where `uid` is record `user` with `fingers`.
fn enrolled_for(uid: u32, user: u16, fingers: &[(u16, u16)]) -> FakeSensor {
    let mut s = FakeSensor::new();
    s.user = Some((Sid::for_uid(uid), user, fingers.to_vec()));
    s
}

/// Record ids deleted (`48`), in order.
fn deleted(s: &FakeSensor) -> Vec<u16> {
    s.sent
        .iter()
        .filter(|c| c[0] == 0x48)
        .map(|c| u16::from_le_bytes([c[1], c[2]]))
        .collect()
}

/// Two `6b` updates that complete an enrollment (as in the scan tests).
fn enrollable(mut s: FakeSensor) -> FakeSensor {
    s.updates.push_back(update(&[(0, &[1]), (1, &[0x10])]));
    s.updates
        .push_back(update(&[(0, &[1, 2]), (1, &[0x20]), (3, &[0x77])]));
    s
}

#[test]
fn fingers_are_the_subtypes_of_the_users_record() {
    assert_eq!(
        fingers(&mut enrolled(7, &[(9, 2), (10, 3)]), &sid()).unwrap(),
        [2, 3]
    );
    assert_eq!(
        fingers(&mut FakeSensor::new(), &sid()).unwrap(),
        [] as [u16; 0]
    );
    let mut no_storage = enrolled(7, &[(9, 2)]);
    no_storage.storage = false;
    assert_eq!(fingers(&mut no_storage, &sid()).unwrap(), [] as [u16; 0]);
}

#[test]
fn fingers_are_listed_in_finger_order_not_record_order() {
    // A re-enrolled right index (subtype 2) gets a newer record than the right middle (3).
    assert_eq!(
        fingers(&mut enrolled(7, &[(9, 3), (12, 2)]), &sid()).unwrap(),
        [2, 3]
    );
}

#[test]
fn a_match_counts_only_for_the_callers_own_record() {
    let mut h = Recorder::default();
    let mut mine = enrolled(7, &[(9, 2)]);
    assert_eq!(
        verify(&mut mine, &setup_199(), &[], &sid(), &mut h).unwrap(),
        Verdict::Match(2)
    );
    // Someone else's finger (record 7) while the caller is record 8.
    let mut other = enrolled(8, &[(11, 2)]);
    assert_eq!(
        verify(&mut other, &setup_199(), &[], &sid(), &mut h).unwrap(),
        Verdict::NoMatch
    );
    let mut not_enrolled = FakeSensor::new();
    assert_eq!(
        verify(&mut not_enrolled, &setup_199(), &[], &sid(), &mut h).unwrap(),
        Verdict::NoMatch
    );
}

#[test]
fn an_unrecognized_finger_is_no_match_and_a_cancel_is_cancelled() {
    let mut h = Recorder::default();
    let mut nobody = enrolled(7, &[(9, 2)]);
    nobody.matches = false;
    assert_eq!(
        verify(&mut nobody, &setup_199(), &[], &sid(), &mut h).unwrap(),
        Verdict::NoMatch
    );
    let mut silent = enrolled(7, &[(9, 2)]);
    silent.silent = true;
    assert_eq!(
        verify(
            &mut silent,
            &setup_199(),
            &[],
            &sid(),
            &mut Recorder::default()
        )
        .unwrap(),
        Verdict::Cancelled
    );
}

#[test]
fn deleting_one_finger_keeps_the_user_while_others_remain() {
    let mut s = enrolled(7, &[(9, 2), (10, 3)]);
    assert_eq!(delete(&mut s, &sid(), Some(2)).unwrap(), 1);
    assert_eq!(deleted(&s), [9]);
}

#[test]
fn deleting_the_last_finger_drops_the_user_record() {
    let mut s = enrolled(7, &[(9, 2)]);
    assert_eq!(delete(&mut s, &sid(), Some(2)).unwrap(), 1);
    assert_eq!(deleted(&s), [9, 7]);
    let mut all = enrolled(7, &[(9, 2), (10, 3)]);
    assert_eq!(delete(&mut all, &sid(), None).unwrap(), 2);
    assert_eq!(deleted(&all), [9, 10, 7]);
}

#[test]
fn deleting_what_is_not_enrolled_changes_nothing() {
    let mut s = enrolled(7, &[(9, 2)]);
    assert_eq!(delete(&mut s, &sid(), Some(3)).unwrap(), 0);
    assert_eq!(deleted(&s), [] as [u16; 0]);
    let mut nobody = FakeSensor::new();
    assert_eq!(delete(&mut nobody, &sid(), None).unwrap(), 0);
    assert_eq!(deleted(&nobody), [] as [u16; 0]);
}

#[test]
fn re_enrolling_drops_the_old_print_after_the_scan_and_before_the_store() {
    let mut s = enrollable(enrolled(7, &[(9, 2), (10, 3)]));
    let r = enroll(
        &mut s,
        &setup_199(),
        &[],
        &sid(),
        2,
        &mut Recorder::default(),
    );
    assert_eq!(r.unwrap(), Enrolled::Done);
    assert_eq!(deleted(&s), [9], "only the old print of the same finger");
    // The sensor refuses a second record for the same finger, so the old one must go first,
    // but only once the scan has produced a template.
    let last_update = s.sent.iter().rposition(|c| c[0] == 0x6b).unwrap();
    let removed = s.sent.iter().position(|c| c[0] == 0x48).unwrap();
    let stored = s.sent.iter().position(|c| c[0] == 0x47).unwrap();
    assert!(
        last_update < removed,
        "old print kept until the scan completes"
    );
    assert!(
        removed < stored,
        "old print gone before the new one is stored"
    );
}

#[test]
fn a_cancelled_or_failed_enrollment_keeps_the_old_print() {
    let mut cancelled = enrolled(7, &[(9, 2)]);
    cancelled.silent = true;
    let r = enroll(
        &mut cancelled,
        &setup_199(),
        &[],
        &sid(),
        2,
        &mut Recorder::default(),
    );
    assert_eq!(r.unwrap(), Enrolled::Cancelled);
    assert_eq!(deleted(&cancelled), [] as [u16; 0]);

    let mut failing = enrolled(7, &[(9, 2)]);
    failing.scan_errors.extend([0x4f1; 20]); // every capture fails: the scan gives up
    let r = enroll(
        &mut failing,
        &setup_199(),
        &[],
        &sid(),
        2,
        &mut Recorder::default(),
    );
    assert!(r.is_err(), "{r:?}");
    assert_eq!(deleted(&failing), [] as [u16; 0]);
}

#[test]
fn enrolling_creates_the_storage_when_missing() {
    let mut s = enrollable(FakeSensor::new());
    s.storage = false;
    let r = enroll(
        &mut s,
        &setup_199(),
        &[],
        &sid(),
        2,
        &mut Recorder::default(),
    );
    assert_eq!(r.unwrap(), Enrolled::Done);
    let first_record = s.sent.iter().find(|c| c[0] == 0x47).unwrap();
    assert_eq!(
        &first_record[1..7],
        &[1, 0, 4, 0, 3, 0],
        "StgWindsor under root 1"
    );
}

#[test]
fn another_users_finger_never_matches_for_the_caller() {
    // Record 7, the one the sensor matched, belongs to uid 1001; the caller is uid 1000.
    let mut s = enrolled_for(1001, 7, &[(9, 2)]);
    assert_eq!(
        verify(&mut s, &setup_199(), &[], &sid(), &mut Recorder::default()).unwrap(),
        Verdict::NoMatch
    );
}

#[test]
fn one_user_cannot_list_or_delete_another_users_prints() {
    let mut s = enrolled_for(1001, 7, &[(9, 2)]);
    assert_eq!(fingers(&mut s, &sid()).unwrap(), [] as [u16; 0]);
    assert_eq!(delete(&mut s, &sid(), None).unwrap(), 0);
    assert_eq!(deleted(&s), [] as [u16; 0]);
}
