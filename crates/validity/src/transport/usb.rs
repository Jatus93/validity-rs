//! [`Transport`] over USB with `nusb` (no libusb): bulk OUT `0x01`, bulk IN `0x81`, and the
//! image endpoint `0x82` (opened on first use).
//!
//! Unlike python-validity's `close`, dropping this does **not** reset the device: a reset
//! re-enumerates the sensor, which is not something a read-only tool should cause.

use std::time::Duration;

use nusb::MaybeFuture;
use nusb::transfer::{Bulk, In, Interrupt, Out, TransferError};

use super::{Transport, TransportError};

const VENDOR: u16 = 0x06cb;
const PRODUCT: u16 = 0x009a;
const EP_OUT: u8 = 0x01;
const EP_IN: u8 = 0x81;
const EP_IMAGE: u8 = 0x82;
const EP_INTERRUPT: u8 = 0x83;
/// python-validity reads up to 1 KiB per interrupt.
const MAX_INTERRUPT: usize = 1024;
/// python-validity reads up to 1 MiB of image data, with a 10 s timeout.
const MAX_IMAGE: usize = 1024 * 1024;
const IMAGE_TIMEOUT: Duration = Duration::from_secs(10);
/// python-validity reads up to 100 KiB per reply.
const MAX_REPLY: usize = 100 * 1024;
/// python-validity's `default_timeout` (15 s).
const TIMEOUT: Duration = Duration::from_secs(15);

/// The sensor, opened and with interface 0 claimed.
pub struct UsbTransport {
    interface: nusb::Interface,
    out: nusb::Endpoint<Bulk, Out>,
    inp: nusb::Endpoint<Bulk, In>,
    image: Option<nusb::Endpoint<Bulk, In>>,
    interrupt: Option<nusb::Endpoint<Interrupt, In>>,
}

impl UsbTransport {
    /// Opens the first `06cb:009a` on the system.
    ///
    /// # Errors
    /// [`TransportError::NotFound`] or [`TransportError::Open`].
    pub fn open() -> Result<Self, TransportError> {
        let info = nusb::list_devices()
            .wait()
            .map_err(|e| TransportError::Open(e.into()))?
            .find(|d| d.vendor_id() == VENDOR && d.product_id() == PRODUCT)
            .ok_or(TransportError::NotFound)?;
        let device = info
            .open()
            .wait()
            .map_err(|e| TransportError::Open(e.into()))?;
        let interface = device
            .claim_interface(0)
            .wait()
            .map_err(|e| TransportError::Open(e.into()))?;
        let endpoint_err = |e: nusb::Error| TransportError::Open(e.into());
        Ok(Self {
            out: interface
                .endpoint::<Bulk, Out>(EP_OUT)
                .map_err(endpoint_err)?,
            inp: interface
                .endpoint::<Bulk, In>(EP_IN)
                .map_err(endpoint_err)?,
            interface,
            image: None,
            interrupt: None,
        })
    }
}

impl Transport for UsbTransport {
    fn cmd(&mut self, command: &[u8]) -> Result<Vec<u8>, TransportError> {
        let sent = self.out.transfer_blocking(command.to_vec().into(), TIMEOUT);
        sent.status.map_err(TransportError::Transfer)?;
        let buf = self.inp.allocate(MAX_REPLY);
        let reply = self.inp.transfer_blocking(buf, TIMEOUT);
        reply.status.map_err(TransportError::Transfer)?;
        Ok(reply.buffer[..reply.actual_len].to_vec())
    }

    fn read_image(&mut self) -> Result<Vec<u8>, TransportError> {
        if self.image.is_none() {
            let ep = self
                .interface
                .endpoint::<Bulk, In>(EP_IMAGE)
                .map_err(|e| TransportError::Open(e.into()))?;
            self.image = Some(ep);
        }
        let Some(ep) = self.image.as_mut() else {
            return Err(TransportError::Unsupported);
        };
        let buf = ep.allocate(MAX_IMAGE);
        let reply = ep.transfer_blocking(buf, IMAGE_TIMEOUT);
        reply.status.map_err(TransportError::Transfer)?;
        Ok(reply.buffer[..reply.actual_len].to_vec())
    }

    fn wait_interrupt(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, TransportError> {
        if self.interrupt.is_none() {
            let ep = self
                .interface
                .endpoint::<Interrupt, In>(EP_INTERRUPT)
                .map_err(|e| TransportError::Open(e.into()))?;
            self.interrupt = Some(ep);
        }
        let Some(ep) = self.interrupt.as_mut() else {
            return Err(TransportError::Unsupported);
        };
        let buf = ep.allocate(MAX_INTERRUPT);
        let reply = ep.transfer_blocking(buf, timeout);
        match reply.status {
            Ok(()) => Ok(Some(reply.buffer[..reply.actual_len].to_vec())),
            Err(TransferError::Cancelled) => Ok(None), // timed out
            Err(e) => Err(TransportError::Transfer(e)),
        }
    }
}
