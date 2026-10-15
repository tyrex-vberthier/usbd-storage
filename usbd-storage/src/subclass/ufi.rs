//! USB Floppy Interface

use crate::CLASS_MASS_STORAGE;
use crate::fmt::trace;
use crate::subclass::is_class_request_for_interface;
use crate::transport::Transport;
use usb_device::bus::InterfaceNumber;
use usb_device::bus::UsbBus;
use usb_device::class::{ControlIn, ControlOut, UsbClass};
use usb_device::descriptor::DescriptorWriter;

#[cfg(feature = "bbb")]
use {
    crate::fmt::debug,
    crate::subclass::Command,
    crate::transport::TransportError,
    crate::transport::bbb::{BulkOnly, BulkOnlyError},
    core::borrow::BorrowMut,
    usb_device::bus::UsbBusAllocator,
};

/// UFI device subclass code
pub const SUBCLASS_UFI: u8 = 0x04; // UFI command set

/* UFI codes */
const FORMAT_UNIT: u8 = 0x04;
const INQUIRY: u8 = 0x12;
const MODE_SELECT: u8 = 0x55;
const MODE_SENSE: u8 = 0x5A;
const PREVENT_ALLOW_MEDIUM_REMOVAL: u8 = 0x1E;
const READ_10: u8 = 0x28;
const READ_12: u8 = 0xA8;
const READ_CAPACITY: u8 = 0x25;
const READ_FORMAT_CAPACITIES: u8 = 0x23;
const REQUEST_SENSE: u8 = 0x03;
const REZERO_UNIT: u8 = 0x01;
const SEEK_10: u8 = 0x2B;
const SEND_DIAGNOSTIC: u8 = 0x1D;
const START_STOP: u8 = 0x1B;
const TEST_UNIT_READY: u8 = 0x00;
const VERIFY: u8 = 0x2F;
const WRITE_10: u8 = 0x2A;
const WRITE_12: u8 = 0xAA;
const WRITE_AND_VERIFY: u8 = 0x2E;

pub fn lba_to_sector(lba: u32, sec_trk: u8) -> u32 {
    lba % sec_trk as u32 + 1
}

pub fn lba_to_head(lba: u32, sec_trk: u8, head_trk: u8) -> u32 {
    (lba / sec_trk as u32) % head_trk as u32
}

pub fn lba_to_track(lba: u32, sec_trk: u8, head_trk: u8) -> u32 {
    (lba / sec_trk as u32) / head_trk as u32
}

/// UFI command
///
/// Refer to specification
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum UfiCommand {
    Unknown,

    FormatUnit {
        track: u8,
        parameter_list_len: u16,
    },

    Inquiry {
        alloc_len: u8,
    },

    TestUnitReady,

    PreventAllowMediumRemoval {
        prevent: bool,
    },

    ReadCapacity,

    RequestSense {
        alloc_len: u8,
    },

    ModeSense {
        page_control: u8,
        page_code: u8,
        param_list_len: u16,
    },

    ModeSelect {
        parameter_list_len: u16,
    },

    StartStop {
        start: bool,
        eject: bool,
    },

    Read {
        lba: u32,
        len: u32,
    },

    Write {
        lba: u32,
        len: u32,
        verify: bool,
    },

    ReadFormatCapacities {
        alloc_len: u16,
    },

    RezeroUnit,

    Seek {
        lba: u32,
    },

    SendDiagnostic {
        default: bool,
    },

    Verify {
        lba: u32,
        len: u16,
    },
}

#[allow(dead_code)]
fn parse_cb(cb: &[u8]) -> UfiCommand {
    debug_assert!(!cb.is_empty());

    match (cb[0], cb.len()) {
        (REQUEST_SENSE, 5..) => UfiCommand::RequestSense { alloc_len: cb[4] },
        (INQUIRY, 5..) => UfiCommand::Inquiry { alloc_len: cb[4] },
        (TEST_UNIT_READY, _) => UfiCommand::TestUnitReady,
        (READ_CAPACITY, _) => UfiCommand::ReadCapacity,
        (PREVENT_ALLOW_MEDIUM_REMOVAL, 5..) => UfiCommand::PreventAllowMediumRemoval {
            prevent: cb[4] != 0,
        },
        (MODE_SENSE, 9..) => UfiCommand::ModeSense {
            page_control: cb[2] >> 6,
            page_code: cb[2] & 0b00111111,
            param_list_len: u16::from_be_bytes([cb[7], cb[8]]),
        },
        (READ_10, 9..) => UfiCommand::Read {
            lba: u32::from_be_bytes([cb[2], cb[3], cb[4], cb[5]]),
            len: u16::from_be_bytes([cb[7], cb[8]]) as u32,
        },
        (READ_12, 10..) => UfiCommand::Read {
            lba: u32::from_be_bytes([cb[2], cb[3], cb[4], cb[5]]),
            len: u32::from_be_bytes([cb[6], cb[7], cb[8], cb[9]]),
        },
        (WRITE_10, 9..) => UfiCommand::Write {
            lba: u32::from_be_bytes([cb[2], cb[3], cb[4], cb[5]]),
            len: u16::from_be_bytes([cb[7], cb[8]]) as u32,
            verify: false,
        },
        (WRITE_12, 10..) => UfiCommand::Write {
            lba: u32::from_be_bytes([cb[2], cb[3], cb[4], cb[5]]),
            len: u32::from_be_bytes([cb[6], cb[7], cb[8], cb[9]]),
            verify: false,
        },
        (WRITE_AND_VERIFY, 9..) => UfiCommand::Write {
            lba: u32::from_be_bytes([cb[2], cb[3], cb[4], cb[5]]),
            len: u16::from_be_bytes([cb[7], cb[8]]) as u32,
            verify: true,
        },
        (FORMAT_UNIT, 9..) => UfiCommand::FormatUnit {
            track: cb[2],
            parameter_list_len: u16::from_be_bytes([cb[7], cb[8]]),
        },
        (MODE_SELECT, 9..) => UfiCommand::ModeSelect {
            parameter_list_len: u16::from_be_bytes([cb[7], cb[8]]),
        },
        (READ_FORMAT_CAPACITIES, 9..) => UfiCommand::ReadFormatCapacities {
            alloc_len: u16::from_be_bytes([cb[7], cb[8]]),
        },
        (REZERO_UNIT, _) => UfiCommand::RezeroUnit,
        (SEEK_10, 6..) => UfiCommand::Seek {
            lba: u32::from_be_bytes([cb[2], cb[3], cb[4], cb[5]]),
        },
        (SEND_DIAGNOSTIC, 2..) => UfiCommand::SendDiagnostic {
            default: cb[1] & 1 << 2 > 0,
        },
        (START_STOP, 5..) => UfiCommand::StartStop {
            start: cb[4] & 1 > 0,
            eject: cb[4] == 2,
        },
        (VERIFY, 9..) => UfiCommand::Verify {
            lba: u32::from_be_bytes([cb[2], cb[3], cb[4], cb[5]]),
            len: u16::from_be_bytes([cb[7], cb[8]]),
        },
        _ => UfiCommand::Unknown,
    }
}

/// UFI subclass
pub struct Ufi<T: Transport> {
    interface: InterfaceNumber,
    pub(crate) transport: T,
}

/// UFI subclass implementation with [Bulk Only Transport]
///
/// [Bulk Only Transport]: crate::transport::bbb::BulkOnly
#[cfg(feature = "bbb")]
impl<'alloc, Bus: UsbBus + 'alloc, Buf: BorrowMut<[u8]>> Ufi<BulkOnly<'alloc, Bus, Buf>> {
    /// Creates a UFI over Bulk Only Transport instance
    ///
    /// # Arguments
    /// * `alloc` - [UsbBusAllocator]
    /// * `packet_size` - Maximum USB packet size. Allowed values: 8,16,32,64
    /// * `max_lun` - The max index of the Logical Unit
    /// * `buf` - The underlying IO buffer. It is **required** to fit at least a `CBW` and/or a single
    ///   packet. It is **recommended** that buffer fits at least one sector
    ///
    /// # Errors
    /// * [InvalidMaxLun]
    /// * [BufferTooSmall]
    ///
    /// # Panics
    /// Panics if endpoint allocation fails.
    ///
    /// [InvalidMaxLun]: crate::transport::bbb::BulkOnlyError::InvalidMaxLun
    /// [BufferTooSmall]: crate::transport::bbb::BulkOnlyError::BufferTooSmall
    /// [UsbBusAllocator]: usb_device::bus::UsbBusAllocator
    pub fn new(
        alloc: &'alloc UsbBusAllocator<Bus>,
        packet_size: u16,
        buf: Buf,
    ) -> Result<Self, BulkOnlyError> {
        BulkOnly::new(alloc, packet_size, 0, buf).map(|transport| Self {
            interface: alloc.interface(),
            transport,
        })
    }

    /// Poll current UFI command
    ///
    /// # Arguments
    /// * `callback` - closure, in which the UFI command is processed. If there
    ///   is no current command available or it doesn't require any input, this
    ///   callback is *not* called.
    pub fn poll_command<F>(&mut self, mut callback: F) -> Result<(), TransportError<BulkOnlyError>>
    where
        F: FnMut(
            Command<UfiCommand, Ufi<BulkOnly<'alloc, Bus, Buf>>>,
        ) -> Result<(), TransportError<BulkOnlyError>>,
    {
        trace!("usb: ufi: poll_command");

        if let Some(raw_cb) = self.transport.get_command() {
            // exec callback only if user action required
            if !self.transport.has_status() {
                let lun = raw_cb.lun;
                let kind = parse_cb(raw_cb.bytes);

                debug!("usb: ufi: poll_command: Command: {}", kind);

                callback(Command {
                    class: self,
                    kind,
                    lun,
                })?;

                self.transport.poll()?;
            }
        }

        Ok(())
    }
}

impl<Bus, T> UsbClass<Bus> for Ufi<T>
where
    Bus: UsbBus,
    T: Transport<Bus = Bus>,
{
    fn get_configuration_descriptors(
        &self,
        writer: &mut DescriptorWriter,
    ) -> usb_device::Result<()> {
        writer.iad(
            self.interface,
            1,
            CLASS_MASS_STORAGE,
            SUBCLASS_UFI,
            T::PROTO,
            None,
        )?;
        writer.interface(self.interface, CLASS_MASS_STORAGE, SUBCLASS_UFI, T::PROTO)?;

        self.transport.get_endpoint_descriptors(writer)?;

        Ok(())
    }

    fn reset(&mut self) {
        self.transport.reset()
    }

    fn control_out(&mut self, xfer: ControlOut<Bus>) {
        if is_class_request_for_interface(xfer.request(), self.interface) {
            self.transport.control_out(xfer)
        }
    }

    fn control_in(&mut self, xfer: ControlIn<Bus>) {
        if is_class_request_for_interface(xfer.request(), self.interface) {
            self.transport.control_in(xfer)
        }
    }

    fn poll(&mut self) {
        if let Err(err) = self.transport.poll() {
            trace!("usb: ufi: poll: {}", err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every opcode the parser knows about, paired with the minimum CB length
    /// its fields require.
    const OPCODES: [(u8, usize); 20] = [
        (FORMAT_UNIT, 9),
        (INQUIRY, 5),
        (MODE_SELECT, 9),
        (MODE_SENSE, 9),
        (PREVENT_ALLOW_MEDIUM_REMOVAL, 5),
        (READ_10, 9),
        (READ_12, 10),
        (READ_CAPACITY, 1),
        (READ_FORMAT_CAPACITIES, 9),
        (REQUEST_SENSE, 5),
        (REZERO_UNIT, 1),
        (SEEK_10, 6),
        (SEND_DIAGNOSTIC, 2),
        (START_STOP, 5),
        (TEST_UNIT_READY, 1),
        (VERIFY, 9),
        (WRITE_10, 9),
        (WRITE_12, 10),
        (WRITE_AND_VERIFY, 9),
        (0xFF, 1), // not a UFI opcode
    ];

    #[test]
    fn parse_cb_short_command_blocks_do_not_panic() {
        // bCBWCBLength is host-controlled (1..=16). Every length shorter than
        // what an opcode needs must yield Unknown instead of panicking.
        for (opcode, min_len) in OPCODES {
            for len in 1..min_len {
                let mut cb = [0u8; 16];
                cb[0] = opcode;
                assert!(
                    matches!(parse_cb(&cb[..len]), UfiCommand::Unknown),
                    "opcode {opcode:#04x} with CB length {len}"
                );
            }
        }
    }

    #[test]
    fn parse_cb_any_length_does_not_panic() {
        for (opcode, _) in OPCODES {
            for len in 1..=16 {
                let mut cb = [0u8; 16];
                cb[0] = opcode;
                let _ = parse_cb(&cb[..len]);
            }
        }
    }

    #[test]
    fn parse_cb_full_read10_parses() {
        let cb = [READ_10, 0, 0, 0, 0x01, 0x02, 0, 0x00, 0x08, 0, 0, 0];
        match parse_cb(&cb) {
            UfiCommand::Read { lba, len } => {
                assert_eq!(lba, 0x0102);
                assert_eq!(len, 8);
            }
            other => panic!("expected Read, got {other:?}"),
        }
    }

    #[test]
    fn parse_cb_full_write12_parses() {
        let cb = [WRITE_12, 0, 0, 0, 0, 0x10, 0, 0, 0x01, 0x00, 0, 0];
        match parse_cb(&cb) {
            UfiCommand::Write { lba, len, verify } => {
                assert_eq!(lba, 0x10);
                assert_eq!(len, 0x100);
                assert!(!verify);
            }
            other => panic!("expected Write, got {other:?}"),
        }
    }

    /// LBA to cylinder/head/sector on a 1.44 MB floppy: 18 sectors per track, 2 heads.
    #[test]
    fn lba_to_chs() {
        let chs = |lba| {
            (
                lba_to_track(lba, 18, 2),
                lba_to_head(lba, 18, 2),
                lba_to_sector(lba, 18),
            )
        };
        assert_eq!(chs(0), (0, 0, 1), "sectors count from 1");
        assert_eq!(chs(17), (0, 0, 18), "last sector of the first track");
        assert_eq!(chs(18), (0, 1, 1), "second head");
        assert_eq!(chs(36), (1, 0, 1), "second cylinder");
        assert_eq!(chs(2879), (79, 1, 18), "last sector of the disk");
    }

    mod class {
        use super::*;
        use crate::test_support::{HostBus, allocator, control, device, setup, summary};
        use usb_device::device::UsbDevice;
        use usb_device::endpoint::EndpointAddress;

        type Class = Ufi<BulkOnly<'static, HostBus, Vec<u8>>>;

        const IN_EP: u8 = 0x81;
        const OUT_EP: u8 = 0x02;

        fn new_class() -> (HostBus, Class, UsbDevice<'static, HostBus>) {
            let (bus, alloc) = allocator();
            let class = Ufi::new(alloc, 64, vec![0u8; 512]).unwrap();
            let device = device(alloc);
            (bus, class, device)
        }

        /// A CBW for TEST UNIT READY with `len` bytes of data in direction `dir_in`.
        fn cbw(len: u32, dir_in: bool) -> Vec<u8> {
            let mut c = vec![0u8; 31];
            c[..4].copy_from_slice(&0x4342_5355u32.to_le_bytes());
            c[8..12].copy_from_slice(&len.to_le_bytes());
            c[12] = if dir_in { 0x80 } else { 0 };
            c[14] = 12;
            c
        }

        fn poll(class: &mut Class, device: &mut UsbDevice<'static, HostBus>) {
            for _ in 0..8 {
                device.poll(&mut [&mut *class]);
                class.poll();
            }
        }

        /// Sends `cbw` (and `data`), runs `handle` on the command, and returns what the
        /// device sent back: the data, then the CSW as (status, residue).
        fn run(
            cbw: Vec<u8>,
            data: &[u8],
            handle: impl FnMut(Command<UfiCommand, Class>) -> Result<(), TransportError<BulkOnlyError>>,
        ) -> (Vec<u8>, (u8, u32)) {
            let (bus, mut class, mut device) = new_class();
            let (in_ep, out_ep) = (EndpointAddress::from(IN_EP), EndpointAddress::from(OUT_EP));
            bus.send(out_ep, &cbw);
            if !data.is_empty() {
                bus.send(out_ep, data);
            }
            poll(&mut class, &mut device);
            class.poll_command(handle).unwrap();
            poll(&mut class, &mut device);
            let mut sent = bus.received(in_ep);
            let csw = sent.split_off(sent.len() - 13);
            (
                sent,
                (csw[12], u32::from_le_bytes(csw[8..12].try_into().unwrap())),
            )
        }

        #[test]
        fn descriptors_max_lun_and_reset() {
            let (bus, mut class, mut device) = new_class();
            let iface = u8::from(class.interface);

            let config = control(
                &bus,
                &mut device,
                &mut class,
                setup(0x80, 6, 0x0200, 0, 255),
            )
            .expect("GET_DESCRIPTOR");
            assert_eq!(
                summary(&config)[1..],
                [
                    (0x0B, vec![iface, 1, 0x08, 0x04, 0x50]),
                    (0x04, vec![iface, 0, 2, 0x08, 0x04, 0x50]),
                    (0x05, vec![IN_EP]),
                    (0x05, vec![OUT_EP]),
                ]
            );

            let max_lun = setup(0xA1, 0xFE, 0, u16::from(iface), 1);
            assert_eq!(
                control(&bus, &mut device, &mut class, max_lun),
                Some(vec![0])
            );

            bus.send(EndpointAddress::from(OUT_EP), &cbw(0, false));
            poll(&mut class, &mut device);
            assert!(class.transport.get_command().is_some(), "a command");
            bus.reset();
            device.poll(&mut [&mut class]);
            assert!(
                class.transport.get_command().is_none(),
                "a bus reset drops it"
            );
        }

        #[test]
        fn read_data_and_pass() {
            let mut got = [0u8; 8];
            let (_, csw) = run(cbw(8, false), &[1, 2, 3, 4, 5, 6, 7, 8], |mut cmd| {
                assert!(matches!(cmd.kind, UfiCommand::TestUnitReady));
                assert_eq!(cmd.read_data(&mut got)?, 8);
                cmd.pass(8);
                Ok(())
            });
            assert_eq!(got, [1, 2, 3, 4, 5, 6, 7, 8]);
            assert_eq!(csw, (0, 0));
        }

        #[test]
        fn write_data_and_fail() {
            let (data, csw) = run(cbw(8, true), &[], |mut cmd| {
                assert_eq!(cmd.write_data(&[1, 2, 3])?, 3);
                cmd.try_write_data_all(&[4, 5, 6])?;
                cmd.fail(6);
                Ok(())
            });
            assert_eq!(data[..6], [1, 2, 3, 4, 5, 6]);
            assert_eq!(csw, (1, 2), "failed, two bytes not processed");
        }

        #[test]
        fn fail_phase() {
            let (_, csw) = run(cbw(0, false), &[], |cmd| {
                cmd.fail_phase();
                Ok(())
            });
            assert_eq!(csw, (2, 0), "phase error");
        }
    }
}
