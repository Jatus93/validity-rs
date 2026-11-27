//! Releases the claim of a client that leaves the bus without calling `Release` (killed,
//! crashed, Ctrl-C), as fprintd does, so its scan stops and the device is free again at once.
//! `Claim` still evicts a holder it finds gone, in case a signal is missed.

use std::sync::{Arc, Mutex, PoisonError};

use crate::state::State;

/// The unique name that just left the bus, if `NameOwnerChanged(name, _, new_owner)` says so.
/// Well-known names changing hands are not departures; a client is its unique `:1.N` name.
fn departed<'a>(name: &'a str, new_owner: Option<&str>) -> Option<&'a str> {
    (name.starts_with(':') && new_owner.is_none_or(str::is_empty)).then_some(name)
}

/// Watches `NameOwnerChanged` until the bus connection ends.
///
/// # Errors
/// When the bus daemon can't be subscribed to.
pub fn watch(conn: &zbus::blocking::Connection, state: &Arc<Mutex<State>>) -> zbus::Result<()> {
    let bus = zbus::blocking::fdo::DBusProxy::new(conn)?;
    for signal in bus.receive_name_owner_changed()? {
        let Ok(args) = signal.args() else { continue };
        let new_owner = args
            .new_owner()
            .as_ref()
            .map(zbus::names::UniqueName::as_str);
        let Some(name) = departed(args.name().as_str(), new_owner) else {
            continue;
        };
        let released = state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .vanished(name);
        if released {
            eprintln!("validityd: claim holder {name} left the bus; claim released");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::departed;

    #[test]
    fn a_unique_name_losing_its_owner_has_departed() {
        assert_eq!(departed(":1.42", None), Some(":1.42"));
        assert_eq!(departed(":1.42", Some("")), Some(":1.42"));
    }

    #[test]
    fn arrivals_and_well_known_names_are_not_departures() {
        assert_eq!(
            departed(":1.42", Some(":1.42")),
            None,
            "a client connecting"
        );
        assert_eq!(departed("org.example.App", None), None);
        assert_eq!(departed("org.example.App", Some(":1.7")), None);
    }
}
