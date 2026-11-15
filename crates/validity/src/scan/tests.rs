use super::enroll::{enroll, finger_data, parse_update};
use super::fake::{FakeSensor, Recorder, setup_199, update};
use super::identify::identify;
use super::{Event, Placement, ScanError, capture};
use crate::capture::program::Mode;
use crate::db::identity_bytes;
use crate::sid::Sid;

#[test]
fn capture_follows_the_interrupts_and_always_stops() {
    let (mut s, mut h) = (FakeSensor::new(), Recorder::default());
    let p = capture(&mut s, &setup_199(), &[], Mode::Identify, &mut h).unwrap();
    assert_eq!(
        p,
        Placement {
            x: 10,
            y: 20,
            w1: 1,
            w2: 2
        }
    );
    assert_eq!(s.opcodes(), [0x02, 0x51, 0x04]);
    assert_eq!(h.events, [Event::PlaceFinger]);

    s.scan_errors.push_back(0x4f1);
    let r = capture(&mut s, &setup_199(), &[], Mode::Identify, &mut h);
    assert!(matches!(r, Err(ScanError::ScanProblem(0x4f1))), "{r:?}");
    assert_eq!(*s.opcodes().last().unwrap(), 0x04);
}

#[test]
fn waiting_without_interrupts_is_cancellable() {
    struct Silent(FakeSensor);
    impl crate::command::Channel for Silent {
        type Error = ();
        fn cmd(&mut self, c: &[u8]) -> Result<Vec<u8>, ()> {
            let r = self.0.cmd(c);
            let _ = self.0.wait_interrupt_all();
            r
        }
    }
    impl crate::command::ImageChannel for Silent {
        fn read_image(&mut self) -> Result<Vec<u8>, ()> {
            Err(())
        }
        fn wait_interrupt(&mut self, _: std::time::Duration) -> Result<Option<Vec<u8>>, ()> {
            Ok(None)
        }
    }
    let mut s = Silent(FakeSensor::new());
    let r = capture(
        &mut s,
        &setup_199(),
        &[],
        Mode::Enroll,
        &mut Recorder::default(),
    );
    assert!(matches!(r, Err(ScanError::Cancelled)), "{r:?}");
    assert_eq!(*s.0.opcodes().last().unwrap(), 0x04);
}

#[test]
fn update_parsing_and_finger_record_layout() {
    let u = parse_update::<()>(&update(&[(0, &[1, 2]), (1, &[9]), (3, &[7, 7])])).unwrap();
    assert_eq!(u.template.unwrap().len(), 0x38 + 2);
    assert_eq!((u.header.unwrap(), u.tid.unwrap()), (vec![9], vec![7, 7]));
    assert!(parse_update::<()>(&[5, 0, 1]).is_err());
    let f = finger_data(2, &[0xaa; 3], &[0xbb]);
    assert_eq!(&f[..8], &[2, 0, 3, 0, 12, 0, 0x20, 0]);
    assert_eq!(&f[8..15], &[1, 0, 3, 0, 0xaa, 0xaa, 0xaa]);
    assert_eq!(&f[15..20], &[2, 0, 1, 0, 0xbb]);
    assert_eq!(f.len(), 20 + 0x20);
}

#[test]
fn enroll_merges_until_a_template_id_then_stores_user_and_finger() {
    let mut s = FakeSensor::new();
    s.updates.push_back(update(&[(0, &[1]), (1, &[0x10])]));
    s.updates
        .push_back(update(&[(0, &[1, 2]), (1, &[0x20]), (3, &[0x77])]));
    s.scan_errors.extend([0, 0x4f1, 0]); // the second capture fails once and is retried
    let mut h = Recorder::default();
    let sid = Sid::for_uid(1000);
    let finger = enroll(&mut s, &setup_199(), &[], &sid, 2, &mut h).unwrap();
    assert_eq!(finger, 22);
    assert_eq!(h.pauses, 1);
    let records: Vec<&Vec<u8>> = s.sent.iter().filter(|c| c[0] == 0x47).collect();
    assert_eq!(records.len(), 2);
    assert_eq!(&records[0][1..7], &[3, 0, 5, 0, 3, 0]); // user under storage 3
    assert_eq!(&records[0][9..], identity_bytes(&sid).as_slice());
    assert_eq!(&records[1][1..7], &[21, 0, 0x0b, 0, 3, 0]); // finger under the new user
    let mut template = vec![0; 0x38 + 2];
    template[..4].copy_from_slice(&[0, 0, 2, 0]);
    template[0x38..].copy_from_slice(&[1, 2]);
    assert_eq!(
        &records[1][9..],
        finger_data(2, &template, &[0x77]).as_slice()
    );
    assert!(h.events.contains(&Event::EnrollProgress(vec![0x20])));
}

#[test]
fn identify_matches_or_reports_not_recognized() {
    let (mut s, mut h) = (FakeSensor::new(), Recorder::default());
    let m = identify(&mut s, &setup_199(), &[], &mut h).unwrap();
    assert_eq!(
        (m.user, m.subtype, m.hash.as_slice()),
        (7, 2, &[0xab; 4][..])
    );
    assert_eq!(*s.opcodes().last().unwrap(), 0x62);

    let mut s = FakeSensor::new();
    s.matches = false;
    let r = identify(&mut s, &setup_199(), &[], &mut h);
    assert!(matches!(r, Err(ScanError::NotRecognized)), "{r:?}");
    assert_eq!(*s.opcodes().last().unwrap(), 0x62);
}
