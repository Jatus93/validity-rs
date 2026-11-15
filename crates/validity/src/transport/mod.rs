//! How commands reach the sensor. Everything above this module talks to [`Transport`] only.

mod usb;

pub use usb::UsbTransport;

/// Sends one command and returns the sensor's reply (python-validity's `Usb.cmd`).
pub trait Transport {
    /// Writes `command` to the bulk OUT endpoint and reads one reply from bulk IN.
    ///
    /// # Errors
    /// [`TransportError`] when USB I/O fails or times out.
    fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, TransportError>;

    /// Reads one image (calibration or capture data) from the data endpoint `0x82`
    /// (python-validity's `Usb.read_82`). Transports without one return
    /// [`TransportError::Unsupported`].
    ///
    /// # Errors
    /// [`TransportError`] when USB I/O fails or times out.
    fn read_image(&mut self) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::Unsupported)
    }

    /// Waits up to `timeout` for one event on the interrupt endpoint `0x83`
    /// (python-validity's `Usb.wait_int`); `Ok(None)` on timeout, so callers can poll for
    /// cancellation between waits.
    ///
    /// # Errors
    /// [`TransportError`] when USB I/O fails.
    fn wait_interrupt(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let _ = timeout;
        Err(TransportError::Unsupported)
    }
}

/// Why a USB exchange failed.
#[derive(Debug)]
pub enum TransportError {
    /// No `06cb:009a` on the bus.
    NotFound,
    /// Opening or claiming the device failed (often: permissions on `/dev/bus/usb`).
    Open(std::io::Error),
    /// A bulk transfer failed or timed out.
    Transfer(nusb::transfer::TransferError),
    /// This transport has no image endpoint.
    Unsupported,
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "sensor 06cb:009a not found"),
            Self::Open(e) => write!(f, "cannot open the sensor: {e}"),
            Self::Transfer(e) => write!(f, "USB transfer failed: {e}"),
            Self::Unsupported => write!(f, "operation not supported by this transport"),
        }
    }
}

impl std::error::Error for TransportError {}
