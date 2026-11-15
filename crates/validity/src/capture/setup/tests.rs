use super::{SetupError, build, read, tuning};
use crate::command::Channel;
use crate::probe::RomInfo;
use crate::tables;

fn rom() -> RomInfo {
    RomInfo {
        timestamp: 0x545e_b0f0,
        build: 164,
        major: 6,
        minor: 7,
        product: 0x30,
        u1: 0,
    }
}

fn type_199() -> &'static tables::DeviceInfo {
    tables::device_info(0x0190, 0x4a).unwrap()
}

#[test]
fn tuning_is_hardcoded_per_type() {
    assert_eq!(tuning(0x199).unwrap().calibration_iterations, 3);
    assert_eq!(tuning(0xdb).unwrap().key_calibration_line, 0x48);
    assert!(tuning(0xe4).is_none());
}

#[test]
fn build_finds_program_and_geometry_for_type_199() {
    let setup = build::<()>(type_199(), rom(), vec![1; 0x90], None).unwrap();
    assert!(setup.base_prog.iter().any(|c| c.kind == 0x2f));
    let lines_2d = setup.lines_per_frame / usize::from(setup.type_info.repeat_multiplier);
    assert!(lines_2d > 0);
    assert_eq!(setup.type_info.sensor_type, 0x199);
}

#[test]
fn unsupported_type_is_an_error() {
    let dev = tables::device_info(0x0071, 0x01).unwrap(); // type 0xdb is supported
    assert!(build::<()>(dev, rom(), vec![], None).is_ok());
    let unsupported = tables::device_info(0x0000, 0).unwrap();
    assert!(matches!(
        build::<()>(unsupported, rom(), vec![], None),
        Err(SetupError::UnsupportedType(_))
    ));
}

struct Replies(Vec<Vec<u8>>, Vec<Vec<u8>>);

impl Channel for Replies {
    type Error = ();
    fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, ()> {
        self.1.push(command.to_vec());
        Ok(self.0.remove(0))
    }
}

#[test]
fn read_sends_only_read_commands_and_strips_factory_headers() {
    let identify = vec![0, 0, 0, 0, 0, 0, 0x4a, 0, 0x90, 0x01];
    let mut rom_reply = vec![0, 0];
    rom_reply.extend(0x545e_b0f0_u32.to_le_bytes());
    rom_reply.extend(164_u32.to_le_bytes());
    rom_reply.extend([6, 7, 0, 0x30, 0, 0, 0, 0]);
    let mut bits = vec![0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
    bits.extend([8, 0, 0, 0, 6, 0, 0x0e, 0, 3, 0, 0, 0x80]);
    bits.extend([7, 0, 0, 0, 0xaa, 0xbb]);
    let mut ch = Replies(vec![identify, rom_reply, bits], vec![]);
    let setup = read(&mut ch).unwrap();
    assert_eq!(
        ch.1,
        [
            vec![0x75],
            vec![0x01],
            vec![0x6f, 0, 0x0e, 0, 0, 0, 0, 0, 0]
        ]
    );
    assert_eq!(setup.device.name, type_199().name);
    assert_eq!(setup.factory_values, [0xaa, 0xbb]);
    assert!(setup.factory_data.is_none());
}
