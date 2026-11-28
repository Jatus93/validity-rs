//! The prints validityd enrolled: for each user and finger, the digest of the record the
//! sensor stored. Verify accepts a match only for a print listed here, so a record that
//! reached the sensor some other way (another OS, a raw-USB tool) never authenticates.
//!
//! Persisted as text in the state directory, one `uid username subtype sha256hex` line per
//! print, replaced atomically on every change. The worker thread is the only reader and
//! writer. A file that can't be read or parsed is set aside and treated as empty: fail closed
//! (nobody verifies until they re-enroll) but keep the daemon on the bus, rather than
//! restart-looping while `sudo` waits on it. If it can't even be set aside, it is never
//! overwritten: enroll and delete fail until someone looks at it.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use validity::prints::Digest;
use validity::sid::Sid;

/// Where validityd keeps the allowlist (`StateDirectory=validity-rs`).
pub const PATH: &str = "/var/lib/validity-rs/allowlist";

/// First line of the file: names the format, so a later one can be told apart.
const HEADER: &str = "# validity-rs allowlist v1: uid username subtype sha256";

/// Whose prints: the uid (which names the sensor record) and the user name it had at enroll,
/// so a new account that reuses the uid doesn't inherit the old one's fingers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The Unix uid.
    pub uid: u32,
    /// The account name, as NSS resolves it.
    pub username: String,
}

impl Owner {
    /// The sensor identity of this user's prints.
    pub fn sid(&self) -> Sid {
        Sid::for_uid(self.uid)
    }
}

/// One finger of one user: `(uid, subtype)`. The sensor keeps one record per finger.
type Key = (u32, u16);

/// The enrolled prints, mirrored in a file.
#[derive(Debug)]
pub struct Allowlist {
    path: PathBuf,
    entries: BTreeMap<Key, (String, Digest)>,
    /// A bad file is still at `path`: saving would destroy the other users' entries.
    stuck: bool,
}

impl Allowlist {
    /// Reads the allowlist at `path`. A missing file is empty; one that can't be read or
    /// parsed is logged, set aside (see [`set_aside`]) and treated as empty.
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let read = match fs::read(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(e.to_string()),
            Ok(bytes) => String::from_utf8(bytes)
                .map_err(|_| "not text".to_owned())
                .and_then(|text| parse(&text)),
        };
        let (entries, stuck) = match read {
            Ok(entries) => (entries, false),
            Err(why) => (BTreeMap::new(), !set_aside(&path, &why)),
        };
        Self {
            path,
            entries,
            stuck,
        }
    }

    /// Whether `owner`'s finger `subtype` was enrolled here with this exact record.
    pub fn allows(&self, owner: &Owner, subtype: u16, digest: &Digest) -> bool {
        self.entries
            .get(&(owner.uid, subtype))
            .is_some_and(|(name, d)| *name == owner.username && d == digest)
    }

    /// Records `owner`'s new print of `subtype`, replacing any older one of that finger, and
    /// saves.
    ///
    /// # Errors
    /// A user name the file can't hold, or the save failed; nothing changes then.
    pub fn insert(&mut self, owner: &Owner, subtype: u16, digest: Digest) -> io::Result<()> {
        if owner.username.is_empty() || owner.username.contains(char::is_whitespace) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("user name {:?} can't be stored", owner.username),
            ));
        }
        let mut next = self.entries.clone();
        next.insert((owner.uid, subtype), (owner.username.clone(), digest));
        self.commit(next)
    }

    /// Forgets uid `uid`'s print of `subtype`, or all its prints, and saves.
    ///
    /// # Errors
    /// The save failed; nothing changes then.
    pub fn remove(&mut self, uid: u32, subtype: Option<u16>) -> io::Result<()> {
        let mut next = self.entries.clone();
        next.retain(|&(u, s), _| u != uid || subtype.is_some_and(|t| t != s));
        self.commit(next)
    }

    /// Saves `next`, then makes it current.
    fn commit(&mut self, next: BTreeMap<Key, (String, Digest)>) -> io::Result<()> {
        if self.stuck {
            return Err(io::Error::other(format!(
                "{} is unreadable and in the way; move it aside",
                self.path.display()
            )));
        }
        if next != self.entries {
            save(&self.path, &render(&next))?;
            self.entries = next;
        }
        Ok(())
    }
}

/// How many bad files are kept for inspection before validityd stops setting them aside.
const ASIDES: usize = 10;

/// Where bad files go, in order: `<path>.corrupt`, then `<path>.corrupt.1` and so on.
fn asides(path: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    (0..ASIDES).map(|n| match n {
        0 => path.with_extension("corrupt"),
        n => path.with_extension(format!("corrupt.{n}")),
    })
}

/// Moves a bad file to the first free [`asides`] name (never over an earlier one, which may be
/// the only copy of the users' entries) and says why; whether it moved.
fn set_aside(path: &Path, why: &str) -> bool {
    eprintln!("allowlist {}: {why}", path.display());
    let Some(aside) = asides(path).find(|a| fs::symlink_metadata(a).is_err()) else {
        eprintln!("allowlist: {ASIDES} bad files already kept; not saving until they are cleared");
        return false;
    };
    match fs::rename(path, &aside) {
        Ok(()) => {
            eprintln!(
                "allowlist: moved to {}; starting empty: re-enroll to verify again",
                aside.display()
            );
            true
        }
        Err(e) => {
            eprintln!("allowlist: could not move it aside ({e}); not saving");
            false
        }
    }
}

/// Writes `text` to `path` atomically: a `0600` temp file beside it, synced, renamed over it,
/// then the directory synced so the rename survives a crash. Once renamed the new content is
/// what a restart reads, so a failed directory sync is only a warning: reporting the save as
/// failed would leave memory and disk disagreeing.
fn save(path: &Path, text: &str) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
        return written;
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
        eprintln!("allowlist: saved, but syncing {}: {e}", dir.display());
    }
    Ok(())
}

/// The file's text for `entries`.
fn render(entries: &BTreeMap<Key, (String, Digest)>) -> String {
    let mut text = format!("{HEADER}\n");
    for (&(uid, subtype), (name, digest)) in entries {
        let _ = writeln!(text, "{uid} {name} {subtype} {}", to_hex(digest)); // can't fail
    }
    text
}

/// Parses the file's text; any malformed or duplicate line rejects the whole file.
fn parse(text: &str) -> Result<BTreeMap<Key, (String, Digest)>, String> {
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err("unknown format".into());
    }
    let mut entries = BTreeMap::new();
    for (n, line) in lines.enumerate() {
        let bad = || format!("line {}: malformed", n + 2);
        let (key, value) = parse_line(line).ok_or_else(bad)?;
        if entries.insert(key, value).is_some() {
            return Err(format!("line {}: duplicate finger", n + 2));
        }
    }
    Ok(entries)
}

/// `uid username subtype sha256hex`.
fn parse_line(line: &str) -> Option<(Key, (String, Digest))> {
    let mut fields = line.split(' ');
    let uid = fields.next()?.parse().ok()?;
    let name = fields.next().filter(|n| !n.is_empty())?.to_owned();
    let subtype = fields.next()?.parse().ok()?;
    let digest = from_hex(fields.next()?)?;
    fields
        .next()
        .is_none()
        .then_some(((uid, subtype), (name, digest)))
}

/// Lower-case hex of `digest`.
fn to_hex(digest: &Digest) -> String {
    digest.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}"); // can't fail
        s
    })
}

/// A digest from exactly 64 hex digits.
fn from_hex(s: &str) -> Option<Digest> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(digest)
}

#[cfg(test)]
pub mod tests;
