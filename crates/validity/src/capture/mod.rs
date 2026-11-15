//! Capture programs: what the sensor runs to scan (calibrate, enroll, identify).
//! Ported from python-validity's `sensor.py` (`Sensor.open`, `build_cmd_02`) and `timeslot.py`.

pub mod chunks;
pub mod factory;
pub mod program;
pub mod setup;
pub mod timeslot;
