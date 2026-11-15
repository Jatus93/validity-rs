//! M5: identifies fingers against the on-chip database, N times (default 1). Read-only on the
//! database. `validity-verify [N]`.

mod common;

use std::process::ExitCode;
use std::time::Duration;

use validity::scan::ScanError;
use validity::scan::identify::identify;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validity-verify: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let count: usize = match args.as_slice() {
        [] => 1,
        [n] => n.parse().map_err(|_| "usage: validity-verify [N]")?,
        _ => return Err("usage: validity-verify [N]".into()),
    };
    let (mut session, setup, calib) = common::open_for_scanning()?;
    let (mut matched, mut rejected) = (0, 0);
    for attempt in 1..=count {
        println!("[{attempt}/{count}]");
        let mut hooks = common::CliHooks::new(Duration::from_secs(30));
        match identify(&mut session, &setup, &calib, &mut hooks) {
            Ok(m) => {
                matched += 1;
                let finger = usize::from(m.subtype)
                    .checked_sub(1)
                    .and_then(|i| common::FINGERS.get(i));
                println!(
                    "match: user record {}, {}",
                    m.user,
                    finger.copied().unwrap_or("other finger")
                );
            }
            Err(ScanError::NotRecognized) => {
                rejected += 1;
                println!("no match");
            }
            Err(e) => return Err(format!("identify: {e:?}")),
        }
    }
    println!("{matched} matched, {rejected} not recognized");
    Ok(())
}
