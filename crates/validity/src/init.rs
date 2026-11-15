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
    use super::send_init;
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

    #[test]
    fn failed_init_blob_is_an_error() {
        let mut t = Scripted(
            vec![vec![0, 0], vec![0, 0], vec![0, 0], vec![0x01, 0x04]],
            vec![],
        );
        assert!(send_init(&mut t).is_err());
    }
}
