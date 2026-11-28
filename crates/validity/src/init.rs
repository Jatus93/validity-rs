//! `Usb.send_init`: the plain (pre-TLS) start-up sequence python-validity sends every time it
//! opens the sensor: `01`, `19`, `43 02`, `init_hardcoded`, and `init_hardcoded_clean_slate`
//! when no firmware is loaded. It changes no flash; it sets up the sensor's working state,
//! which capture needs (a scan without it dropped the sensor off USB on the T580).

use crate::blobs::{INIT_HARDCODED, INIT_HARDCODED_CLEAN_SLATE};
use crate::command::{self, CommandError};
use crate::transport::{Transport, TransportError};

/// Why the start-up sequence failed.
#[derive(Debug)]
pub enum InitError {
    /// USB failure.
    Transport(TransportError),
    /// Which command failed, and how.
    Command(&'static str, CommandError),
}

/// The status a plain command gets while the sensor still holds an earlier connection's TLS
/// session (seen on the T580 after any tool exits). The rejection itself ends that session.
const STALE_TLS: u16 = 0x0315;

/// Readies the sensor for plain commands: sends `01` (ROM info, read-only) and, if the sensor
/// rejects it as [`STALE_TLS`], once more. Send it first on every open. We deliberately differ
/// from python-validity, which avoids the stale session by resetting the USB device on exit;
/// settling on open also covers a previous process that crashed or was killed.
///
/// # Errors
/// [`InitError`]: USB failure, or `01` refused for another reason or twice.
pub fn settle(t: &mut impl Transport) -> Result<(), InitError> {
    let mut rom_info = || {
        let reply = t.cmd(&[0x01]).map_err(InitError::Transport)?;
        command::payload(&reply)
            .map(|_| ())
            .map_err(|e| InitError::Command("rom info (01)", e))
    };
    match rom_info() {
        Err(InitError::Command(_, CommandError::Status(STALE_TLS))) => rom_info(),
        other => other,
    }
}

/// Sends the sequence; returns whether firmware was loaded.
///
/// # Errors
/// [`InitError`]; like python-validity, `43 02` and the clean-slate blob are not status-checked.
pub fn send_init(t: &mut impl Transport) -> Result<bool, InitError> {
    let mut ask = |command: &[u8]| t.cmd(command).map_err(InitError::Transport);
    let ok = |name, reply: Vec<u8>| {
        command::payload(&reply)
            .map(|_| ())
            .map_err(|e| InitError::Command(name, e))
    };
    ok("rom info (01)", ask(&[0x01])?)?;
    ok("19", ask(&[0x19])?)?;
    let fw = ask(&[0x43, 0x02])?;
    ok("init_hardcoded", ask(INIT_HARDCODED)?)?;
    let loaded = command::payload(&fw).is_ok();
    if !loaded {
        ask(INIT_HARDCODED_CLEAN_SLATE)?;
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::{send_init, settle};
    use crate::blobs::{INIT_HARDCODED, INIT_HARDCODED_CLEAN_SLATE};
    use crate::transport::{Transport, TransportError};

    struct Scripted(Vec<Vec<u8>>, Vec<Vec<u8>>);

    impl Transport for Scripted {
        fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.1.push(command.to_vec());
            Ok(self.0.remove(0))
        }
    }

    #[test]
    fn with_firmware_sends_the_reference_sequence() {
        let mut t = Scripted(vec![vec![0, 0]; 4], vec![]);
        assert!(send_init(&mut t).unwrap());
        assert_eq!(
            t.1,
            [
                vec![0x01],
                vec![0x19],
                vec![0x43, 0x02],
                INIT_HARDCODED.to_vec()
            ]
        );
    }

    #[test]
    fn without_firmware_adds_the_clean_slate_blob() {
        let mut t = Scripted(
            vec![
                vec![0, 0],
                vec![0, 0],
                vec![0xb0, 0x04],
                vec![0, 0],
                vec![0, 0],
            ],
            vec![],
        );
        assert!(!send_init(&mut t).unwrap());
        assert_eq!(t.1.last().unwrap(), INIT_HARDCODED_CLEAN_SLATE);
    }

    /// The status a sensor still in an earlier connection's TLS session gives a plain command.
    const IN_TLS: [u8; 2] = [0x15, 0x03];

    #[test]
    fn settling_a_fresh_sensor_sends_one_rom_info() {
        let mut t = Scripted(vec![vec![0, 0]], vec![]);
        settle(&mut t).unwrap();
        assert_eq!(t.1, [vec![0x01]]);
    }

    #[test]
    fn settling_drops_a_tls_session_left_open() {
        // The rejection ends the old session (seen on the T580); the second try answers.
        let mut t = Scripted(vec![IN_TLS.to_vec(), vec![0, 0]], vec![]);
        settle(&mut t).unwrap();
        assert_eq!(t.1, [vec![0x01], vec![0x01]]);
    }

    #[test]
    fn settling_retries_only_once_and_only_that_status() {
        let mut stuck = Scripted(vec![IN_TLS.to_vec(), IN_TLS.to_vec()], vec![]);
        assert!(settle(&mut stuck).is_err());
        let mut other = Scripted(vec![vec![0x01, 0x04], vec![0, 0]], vec![]);
        assert!(settle(&mut other).is_err());
        assert_eq!(other.1.len(), 1, "no retry for another status");
    }

    #[test]
    fn failed_init_blob_is_an_error() {
        let mut t = Scripted(
            vec![vec![0, 0], vec![0, 0], vec![0, 0], vec![0x01, 0x04]],
            vec![],
        );
        assert!(send_init(&mut t).is_err());
    }
}
