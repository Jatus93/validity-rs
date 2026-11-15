//! M5 read-only check: lists the on-chip database (storage, users, fingers). Never writes.

mod common;

use std::process::ExitCode;

use validity::db::{self, STORAGE_NAME};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validity-db: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut session = common::open_paired_with(true)?;
    let info = db::info(&mut session).map_err(|e| format!("{e:?}"))?;
    println!(
        "db: {} bytes total, {} used, {} free, {} records, roots {:?}",
        info.total, info.used, info.free, info.records, info.roots
    );
    let Some(storage) =
        db::user_storage(&mut session, STORAGE_NAME).map_err(|e| format!("{e:?}"))?
    else {
        println!("no {STORAGE_NAME} storage (python-validity's init_db would create it)");
        return Ok(());
    };
    println!(
        "storage {:?} (record {}): {} users",
        storage.name,
        storage.dbid,
        storage.users.len()
    );
    for &(dbid, _) in &storage.users {
        let user = db::user(&mut session, dbid).map_err(|e| format!("user {dbid}: {e:?}"))?;
        println!(
            "  user {} {}: {} fingers",
            user.dbid,
            user.sid,
            user.fingers.len()
        );
        for f in &user.fingers {
            println!(
                "    finger record {}: subtype {} ({})",
                f.dbid,
                f.subtype,
                finger_name(f.subtype)
            );
        }
    }
    Ok(())
}

fn finger_name(subtype: u16) -> &'static str {
    const NAMES: [&str; 10] = [
        "right thumb",
        "right index",
        "right middle",
        "right ring",
        "right little",
        "left thumb",
        "left index",
        "left middle",
        "left ring",
        "left little",
    ];
    usize::from(subtype)
        .checked_sub(1)
        .and_then(|i| NAMES.get(i))
        .copied()
        .unwrap_or("other")
}
