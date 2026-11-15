//! Driver for Synaptics/Validity match-on-chip fingerprint sensors (`06cb:009a` and
//! relatives), ported from [python-validity](https://github.com/uunicorn/python-validity).
//!
//! See `docs/ARCHITECTURE.md` for the layering and `docs/ROADMAP.md` for what exists.

pub mod command;
pub mod flash;
pub mod probe;
pub mod tls;
pub mod transport;
