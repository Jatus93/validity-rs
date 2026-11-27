// Replies are built field by field from the struct layouts in python-validity's db.py.
use super::{
    Finger, User, delete, identity_bytes, info, lookup_user, new_record, record_children,
    record_value, user, user_storage,
};
use crate::blobs::DB_WRITE_ENABLE;
use crate::command::Channel;
use crate::sid::Sid;

struct Replies(Vec<Vec<u8>>, Vec<Vec<u8>>);

impl Channel for Replies {
    type Error = ();
    fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, ()> {
        self.1.push(command.to_vec());
        Ok(self.0.remove(0))
    }
}

fn le(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn user_reply(sid: &Sid) -> Vec<u8> {
    let id = identity_bytes(sid);
    let mut r = vec![0, 0];
    r.extend(le(&[7, 1, 0, u16::try_from(id.len()).unwrap()]));
    r.extend(le(&[9, 2, 3, 0x100]));
    r.extend(id);
    r
}

#[test]
fn identity_is_padded_to_0x4c() {
    let id = identity_bytes(&Sid::for_uid(1000));
    assert_eq!(id.len(), 0x4c);
    assert_eq!(&id[..8], &[3, 0, 0, 0, 28, 0, 0, 0]);
}

#[test]
fn storage_lookup_and_not_found() {
    let mut stg = vec![0, 0];
    stg.extend(le(&[3, 1, 11, 0, 7, 0x60]));
    stg.extend(b"StgWindsor\0");
    let mut ch = Replies(vec![stg, vec![0xb3, 0x04]], vec![]);
    let s = user_storage(&mut ch, "StgWindsor").unwrap().unwrap();
    assert_eq!(
        (s.dbid, s.name.as_str(), s.users.as_slice()),
        (3, "StgWindsor", &[(7, 0x60)][..])
    );
    assert_eq!(ch.1[0][..5], [0x4b, 0, 0, 11, 0]);
    assert!(user_storage(&mut ch, "StgWindsor").unwrap().is_none());
}

#[test]
fn users_parse_and_lookup_by_identity() {
    let sid = Sid::for_uid(1000);
    let mut ch = Replies(
        vec![user_reply(&sid), user_reply(&sid), vec![0xb3, 0x04]],
        vec![],
    );
    let expected = User {
        dbid: 7,
        sid: sid.clone(),
        fingers: vec![Finger {
            dbid: 9,
            subtype: 2,
            storage: 3,
            value_size: 0x100,
        }],
    };
    assert_eq!(user(&mut ch, 7).unwrap(), expected);
    assert_eq!(lookup_user(&mut ch, 3, &sid).unwrap(), Some(expected));
    assert_eq!(&ch.1[1][..7], &[0x4a, 0, 0, 3, 0, 0x4c, 0]);
    assert_eq!(lookup_user(&mut ch, 3, &sid).unwrap(), None);
}

#[test]
fn records_and_info() {
    let mut value = vec![0, 0];
    value.extend(le(&[9, 6, 3, 2, 0]));
    value.extend([0xaa, 0xbb]);
    let mut children = vec![0, 0];
    children.extend(le(&[9, 6, 3, 0, 1, 0, 12, 8]));
    let mut db = vec![0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    for v in [0x1_0000_u32, 0x200, 0xf000] {
        db.extend(v.to_le_bytes());
    }
    db.extend(le(&[5, 1, 1]));
    let mut ch = Replies(vec![value, children, db], vec![]);
    assert_eq!(record_value(&mut ch, 9).unwrap().value, [0xaa, 0xbb]);
    assert_eq!(record_children(&mut ch, 9).unwrap().children, [(12, 8)]);
    let i = info(&mut ch).unwrap();
    assert_eq!(
        (i.total, i.free, i.records, i.roots.as_slice()),
        (0x1_0000, 0xf000, 5, &[1][..])
    );
}

#[test]
fn new_record_enables_writes_and_commits() {
    let mut db = vec![0; 2 + 24];
    db[2] = 1;
    let mut ch = Replies(
        vec![db, vec![0, 0], vec![0, 0, 0x2a, 0], vec![0x91, 0x04]],
        vec![],
    );
    assert_eq!(new_record(&mut ch, 3, 5, 3, &[1, 2]).unwrap(), 0x2a);
    assert_eq!(ch.1[1], DB_WRITE_ENABLE);
    assert_eq!(ch.1[2], [0x47, 3, 0, 5, 0, 3, 0, 2, 0, 1, 2]);
    assert_eq!(ch.1[3], [0x1a]);
    let mut ch = Replies(vec![vec![0, 0]], vec![]);
    delete(&mut ch, 9).unwrap();
    assert_eq!(ch.1[0], [0x48, 9, 0]);
}

proptest::proptest! {
    /// Database replies come from the sensor: garbage is an error, never a panic.
    #[test]
    fn garbage_replies_never_panic(r in crate::robustness_tests::reply()) {
        let _ = super::parse::not_found(&r);
        let _ = super::parse::user_storage(&r);
        let _ = super::parse::user(&r);
        let _ = super::parse::record_value(&r);
        let _ = super::parse::record_children(&r);
        let _ = super::parse::db_info(&r);
    }
}
