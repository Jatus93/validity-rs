//! fprintd's D-Bus errors (`net.reactivated.Fprint.Error.*`).

use crate::state::Refusal;

/// The errors `pam_fprintd` and `fprintd-*` understand.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
pub enum FprintError {
    /// A D-Bus failure.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// Not authorized (polkit or another user's data).
    PermissionDenied(String),
    /// Claimed by someone else, or busy.
    AlreadyInUse(String),
    /// Something broke (sensor, USB, ...).
    Internal(String),
    /// The user has no enrolled fingerprints.
    NoEnrolledPrints(String),
    /// The caller has not claimed the device.
    ClaimDevice(String),
    /// Not a finger name.
    InvalidFingername(String),
    /// Nothing to stop.
    NoActionInProgress(String),
    /// Deleting failed.
    PrintsNotDeleted(String),
}

impl From<Refusal> for FprintError {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::AlreadyInUse => {
                Self::AlreadyInUse("device busy or claimed by another client".into())
            }
            Refusal::ClaimDevice => Self::ClaimDevice("claim the device first".into()),
            Refusal::NoActionInProgress => Self::NoActionInProgress("no action in progress".into()),
        }
    }
}
