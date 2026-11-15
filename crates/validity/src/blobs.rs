//! Opaque, sensor-signed command blobs for `06cb:009a`, copied byte for byte from
//! python-validity's `blobs_9a.py` by `tools/extract_blobs.py`. We never build these.

/// `db_write_enable`: unlocks the next flash write.
pub const DB_WRITE_ENABLE: &[u8] = include_bytes!("../blobs/9a/db_write_enable.bin");

/// `init_hardcoded`: sent in clear before TLS on every start (`Usb.send_init`); it appears to
/// load the sensor-specific configuration the capture code needs.
pub const INIT_HARDCODED: &[u8] = include_bytes!("../blobs/9a/init_hardcoded.bin");
/// `init_hardcoded_clean_slate`: sent after [`INIT_HARDCODED`] when no firmware is loaded.
pub const INIT_HARDCODED_CLEAN_SLATE: &[u8] =
    include_bytes!("../blobs/9a/init_hardcoded_clean_slate.bin");

#[cfg(test)]
mod tests {
    #[test]
    fn db_write_enable_is_the_reference_blob() {
        assert_eq!(super::DB_WRITE_ENABLE.len(), 3621);
        assert_eq!(
            &super::DB_WRITE_ENABLE[..6],
            &[0x06, 0x02, 0, 0, 0x01, 0xf4]
        );
    }
}
