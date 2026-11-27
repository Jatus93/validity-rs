# Porting map: python-validity → validity-rs

Reference: `reference/python-validity` (submodule, 0.15, `a6bbc21`). Paths below are relative
to it. Read it as specification; don't run it from inside the repo.

| python-validity | Lines | validity-rs | Notes |
|---|---|---|---|
| `validitysensor/tls.py` `prf` | 12 | `tls::prf` | ✅ ported; tested against RFC 5246 vectors |
| `validitysensor/tls.py` `pad`/`unpad` | 10 | `tls::padding` | ✅ ported; `unpad` now verifies every padding byte |
| `validitysensor/tls.py` `sign`/`validate`/`encrypt`/`decrypt` | ~40 | `tls::record` | ✅ ported; constant-time MAC, full padding check, uniform `BadRecord` error |
| `validitysensor/tls.py` `set_hwkey`, `hs_key`, `make_keys` | ~40 | `tls::keys` | ✅ ported; no DMI fallback, keys zeroized; ECDH itself belongs to `tls::handshake` |
| `validitysensor/tls.py` `open`, handshake, `save`/`load` | ~350 | `tls::handshake` | ✅ `open` ported (sans-IO); flash blocks / `handle_priv` / `handle_ecdh` go to `flash`; `save` (`pickle`) dropped |
| `validitysensor/usb.py` | 146 | `transport` | bulk out 0x01, bulk in 0x81, interrupt 0x83; `send_init` |
| `validitysensor/flash.py`, `init_flash.py` | 353 | `flash`, `probe` | ✅ `write_flash`/`write_fw_signature`/`call_cleanups` commands; ✅ `get_flash_info`/`get_fw_info` (probe), `read_flash`, `parse_tls_flash`/`handle_priv`/`handle_ecdh` (`flash::pairing`); writes pending |
| `validitysensor/upload_fwext.py`, `bin/validity-sensors-firmware` | 169 | `fwext`, `sensor`, `tools/fetch_firmware.sh` | ✅ upload flow (fake sensor); extraction via `innoextract` in the script |
| `validitysensor/sensor.py` | 928 | `capture`, `calibration`, `sensor` | ✅ `Sensor.open`, `build_cmd_02`, `calibrate`/`average`/`process_calibration_results`, clean slate; ✅ `capture`/`enroll`/`identify`/`match_finger` (`scan`; `enroll` split into `collect` + `store` so a re-enrolled finger's old record can be deleted in between) |
| `validitysensor/timeslot.py` | 231 | `capture::timeslot` | ✅ ported literally; hand-built instruction tests |
| `validitysensor/db.py`, `sid.py`, `init_db.py` | 349 | `db`, `sid` | ✅ storage/user/finger records, `init_db` (`db::create_storage`); SIDs per Unix uid |
| `validitysensor/blobs_9a.py`, `hw_tables.py`, `generated_tables.py`, `table_types.py`, `firmware_tables.py` | ~1,700 | `tables`, `blobs` | ✅ generated (`tools/gen_tables.py`, `tools/extract_blobs.py`) |
| `dbus_service/dbus-service` (+ open-fprintd) | 305 | daemon crate | `net.reactivated.Fprint` Manager + Device |
