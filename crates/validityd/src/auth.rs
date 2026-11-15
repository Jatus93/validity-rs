//! Who is calling and what they may do: the caller's uid from the bus, user names via NSS,
//! and polkit for the fprintd actions (`net.reactivated.fprint.device.{verify,enroll,setusername}`,
//! whose policy ships with the `fprintd` package). Root is always allowed, as polkit would.

use std::collections::HashMap;

use nix::unistd::{Uid, User};
use zbus::zvariant::Value;

use crate::error::FprintError;

/// fprintd's polkit actions.
#[derive(Debug, Clone, Copy)]
pub enum Action {
    /// Verify fingers.
    Verify,
    /// Enroll or delete fingers.
    Enroll,
}

impl Action {
    fn id(self) -> &'static str {
        match self {
            Self::Verify => "net.reactivated.fprint.device.verify",
            Self::Enroll => "net.reactivated.fprint.device.enroll",
        }
    }
}

const SETUSERNAME: &str = "net.reactivated.fprint.device.setusername";

async fn caller_uid(conn: &zbus::Connection, sender: &str) -> Result<u32, FprintError> {
    let dbus = zbus::fdo::DBusProxy::new(conn)
        .await
        .map_err(FprintError::ZBus)?;
    let name =
        zbus::names::BusName::try_from(sender).map_err(|e| FprintError::Internal(e.to_string()))?;
    dbus.get_connection_unix_user(name)
        .await
        .map_err(|e| FprintError::Internal(e.to_string()))
}

/// polkit `CheckAuthorization` for the calling bus name, allowing interaction (a password
/// prompt for `auth_self_keep` actions such as enroll).
async fn polkit(conn: &zbus::Connection, sender: &str, action: &str) -> Result<(), FprintError> {
    let subject_details: HashMap<&str, Value> = HashMap::from([("name", Value::from(sender))]);
    let subject = ("system-bus-name", subject_details);
    let details: HashMap<&str, &str> = HashMap::new();
    let reply = conn
        .call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(subject, action, details, 1_u32, ""),
        )
        .await
        .map_err(|e| FprintError::PermissionDenied(format!("polkit: {e}")))?;
    let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) = reply
        .body()
        .deserialize()
        .map_err(|e| FprintError::PermissionDenied(format!("polkit: {e}")))?;
    if authorized {
        Ok(())
    } else {
        Err(FprintError::PermissionDenied(format!(
            "not authorized for {action}"
        )))
    }
}

/// Resolves `username` ("" = the caller) and checks the caller may do `action` for it.
/// Returns the user name and uid.
pub async fn authorize(
    conn: &zbus::Connection,
    sender: &str,
    username: &str,
    action: Action,
) -> Result<(String, u32), FprintError> {
    let caller = caller_uid(conn, sender).await?;
    let user = if username.is_empty() {
        User::from_uid(Uid::from_raw(caller))
    } else {
        User::from_name(username)
    }
    .map_err(|e| FprintError::Internal(e.to_string()))?
    .ok_or_else(|| FprintError::PermissionDenied(format!("no such user {username:?}")))?;
    let uid = user.uid.as_raw();
    if caller != 0 {
        if uid != caller {
            polkit(conn, sender, SETUSERNAME).await?;
        }
        polkit(conn, sender, action.id()).await?;
    }
    Ok((user.name, uid))
}

/// Checks the caller may do `action` (for the already-claimed user).
pub async fn check(
    conn: &zbus::Connection,
    sender: &str,
    action: Action,
) -> Result<(), FprintError> {
    if caller_uid(conn, sender).await? == 0 {
        Ok(())
    } else {
        polkit(conn, sender, action.id()).await
    }
}
