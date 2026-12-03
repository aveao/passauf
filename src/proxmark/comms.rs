use super::helpers::{merge_len_and_ng, split_len_and_ng};
use super::types::{
    CRCMismatchError, Command, DataTooLongError, PM3PacketCommandInternal,
    PM3PacketResponseMIXInternal, PM3PacketResponseNG, PM3PacketResponseNGInternal,
    PreambleMismatchError, UnexpectedResponse,
};
use serialport::{self, SerialPortType};
use simplelog::{debug, trace, warn};
use std::str;
use std::time::Duration;

const CMD_MAX_DATA_SIZE: usize = 512;
const CMD_MAX_FRAME_SIZE: usize = 544;
const PM3_BAUD: u32 = 115_200;
const COMMANDNG_PREAMBLE_MAGIC: u32 = 0x61334d50; // PM3a
const RESPONSENG_PREAMBLE_MAGIC: u32 = 0x62334d50; // PM3b
const COMMANDNG_POSTAMBLE_MAGIC: u16 = 0x3361; // a3
const RESPONSENG_POSTAMBLE_MAGIC: u16 = 0x3362; // b3

fn unexpected(text: &str) -> Box<dyn std::error::Error> {
    return Box::new(UnexpectedResponse {
        additional_text: text.to_string(),
    });
}

/// Finds a proxmark connected via USB.
pub fn find_proxmark_serial_port() -> Option<String> {
    let ports = serialport::available_ports().ok()?;
    for p in ports {
        // p.port_name
        match p.port_type {
            SerialPortType::UsbPort(usb_port_info) => {
                if usb_port_info.vid == 0x9ac4 && usb_port_info.pid == 0x4b8f {
                    return Some(p.port_name);
                }
            }
            // unknown may be valuable?
            _ => {}
        }
    }
    return None;
}

pub fn open_serial_comms(
    path: &str,
) -> Result<Box<dyn serialport::SerialPort>, Box<dyn std::error::Error>> {
    // connect to the proxmark
    let port = serialport::new(path, PM3_BAUD)
        .timeout(Duration::from_millis(2000))
        .open()?;

    return Ok(port);
}

pub fn clear_input_buffer(
    port: &mut Box<dyn serialport::SerialPort>,
) -> Result<(), Box<dyn std::error::Error>> {
    return Ok(port.clear(serialport::ClearBuffer::Input)?);
}

pub fn send_and_get_command(
    port: &mut Box<dyn serialport::SerialPort>,
    cmd: Command,
    data: &Vec<u8>,
    ng: bool,
) -> Result<PM3PacketResponseNG, Box<dyn std::error::Error>> {
    send_command(port, cmd, data, ng)?;
    let response = skip_debug_prints(|| get_response(port, cmd))?;

    let expected_command = (if ng { cmd } else { Command::Ack }) as u16;
    if response.cmd != expected_command {
        return Err(Box::new(UnexpectedResponse {
            additional_text: format!(
                "Command we received in response (0x{:04x}) does not match the one we sent (0x{:04x}).",
                response.cmd, expected_command
            ),
        }));
    }

    return Ok(response);
}

/// The most debug prints to read past while waiting for one answer.
///
/// Firmware with debugging on prints a handful of lines per command. Far more than
/// that is something stuck in a loop, and waiting on it forever helps nobody.
const MAX_DEBUG_PRINTS: usize = 64;

/// Take frames until one is not a debug print, logging those that are.
///
/// A Proxmark with its firmware's debug output on sends print frames whenever it has
/// something to say, which can be between a command and its answer. They are not the
/// answer, and the answer is still on its way behind them.
fn skip_debug_prints(
    mut next_frame: impl FnMut() -> Result<PM3PacketResponseNG, Box<dyn std::error::Error>>,
) -> Result<PM3PacketResponseNG, Box<dyn std::error::Error>> {
    for _ in 0..=MAX_DEBUG_PRINTS {
        let response = next_frame()?;
        if response.cmd != Command::DebugPrintString as u16 {
            return Ok(response);
        }
        warn!(
            "Proxmark: {}",
            crate::helpers::for_terminal(String::from_utf8_lossy(&response.data).trim_end())
        );
    }
    return Err(unexpected(
        "The Proxmark sent nothing but debug messages in place of a response.",
    ));
}

pub fn send_command(
    port: &mut Box<dyn serialport::SerialPort>,
    cmd: Command,
    data: &Vec<u8>,
    ng: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Ensure that we never try to send a message that's too long
    if data.len() > CMD_MAX_DATA_SIZE {
        return Err(Box::new(DataTooLongError {
            found_len: data.len(),
            max_len: CMD_MAX_DATA_SIZE,
        }));
    }

    // Form the command
    let command = PM3PacketCommandInternal {
        cmd: cmd as u16,
        length_and_ng: merge_len_and_ng(data.len() as u16, ng),
        magic: COMMANDNG_PREAMBLE_MAGIC,
    };
    debug!("> command: {:x?} data: {:02x?}", command, data);
    let partly_encoded_command = command.to_bytes();
    let postamble_vec = COMMANDNG_POSTAMBLE_MAGIC.to_le_bytes().to_vec();
    let serial_buf = vec![partly_encoded_command, data.clone(), postamble_vec].concat();

    trace!("> command (b): {:02x?}", serial_buf);

    clear_input_buffer(port)?;
    // write can stop part way; a command cut short is one the Proxmark waits on forever.
    port.write_all(serial_buf.as_slice())?;
    return Ok(());
}

fn get_response(
    port: &mut Box<dyn serialport::SerialPort>,
    sent_cmd: Command,
) -> Result<PM3PacketResponseNG, Box<dyn std::error::Error>> {
    // TODO: handle CMD_WTX
    // TODO: handle things better in case there's multiple queued responses
    let data_offset = PM3PacketResponseNGInternal::LEN;
    let mut data_length: u16 = 0;
    let mut ng = false;

    let mut serial_buf: Vec<u8> = vec![0; CMD_MAX_FRAME_SIZE];
    let mut total_read: usize = 0;
    // Until the header is in, all that is known is that there is one.
    let mut expected_length: usize = data_offset;
    let mut header_parsed = false;
    while total_read < expected_length {
        let read_size = port.read(&mut serial_buf[total_read..expected_length])?;
        if read_size == 0 {
            return Err(unexpected(
                "The Proxmark stopped sending part way through a response.",
            ));
        }
        total_read += read_size;
        trace!("Total read: {:?}", &total_read);

        // The header can arrive over more than one read, so it is only looked at once
        // all of it is here.
        if !header_parsed && total_read >= data_offset {
            header_parsed = true;
            // ensure that we're at the start of the response
            let first_four_bytes = &serial_buf[0..4];
            let expected_bytes = RESPONSENG_PREAMBLE_MAGIC.to_le_bytes().to_vec();
            if first_four_bytes != expected_bytes {
                return Err(unexpected(&format!(
                    "Data on our location in the serial buf ({:02x?}) does not match preamble ({:02x?}).",
                    first_four_bytes, expected_bytes
                )));
            }

            // split len and ng, as they're 15 and 1 bit respectively.
            let length_and_ng = u16::from_le_bytes(serial_buf[4..6].try_into()?);
            (data_length, ng) = split_len_and_ng(length_and_ng);
            if data_length as usize > CMD_MAX_DATA_SIZE {
                return Err(unexpected(&format!(
                    "The Proxmark announced {} bytes of data, more than a frame holds.",
                    data_length
                )));
            }

            // calculate the expected length so that we can read the entire response.
            // (2 bytes for the crc)
            expected_length = data_offset + (data_length as usize) + 2;
        }
    }
    trace!(
        "< response (b, {:?}): {:02x?}",
        total_read,
        &serial_buf[0..total_read]
    );

    // parse arg0/1/2 or not based on if we're on a NG command2
    let response = if ng {
        map_ng_to_packet_response(serial_buf, data_length, sent_cmd)
    } else {
        map_mix_to_packet_response(serial_buf, data_length, sent_cmd)
    };

    debug!("< response: {:02x?}", response);

    return Ok(response?);
}

fn map_ng_to_packet_response(
    serial_buf: Vec<u8>,
    data_length: u16,
    sent_cmd: Command,
) -> Result<PM3PacketResponseNG, Box<dyn std::error::Error>> {
    let mut data_length = data_length;
    let mut data_offset = PM3PacketResponseNGInternal::LEN;
    let partial_response = PM3PacketResponseNGInternal::from_bytes(&serial_buf)
        .ok_or_else(|| unexpected("A response too short for its header."))?;
    trace!("< partial_response: {:02x?}", partial_response);

    if partial_response.magic != RESPONSENG_PREAMBLE_MAGIC {
        return Err(Box::new(PreambleMismatchError {}));
    }

    // This is only here (not in MIX) because 14b is an NG command only.
    if sent_cmd == Command::HfIso14443BCommand {
        // response_byte (u8) + datalen (u16 LE)
        data_offset += 3;
        data_length = data_length
            .checked_sub(3)
            .ok_or_else(|| unexpected("A 14b response too short for its own header."))?;
    }

    let data_end = data_offset + data_length as usize;
    let data = serial_buf
        .get(data_offset..data_end)
        .ok_or_else(|| unexpected("A response longer than its frame."))?
        .to_vec();
    let crc = u16::from_le_bytes(
        serial_buf
            .get(data_end..data_end + 2)
            .ok_or_else(|| unexpected("A response longer than its frame."))?
            .try_into()?,
    );

    if crc != RESPONSENG_POSTAMBLE_MAGIC {
        return Err(Box::new(CRCMismatchError {}));
    }

    return Ok(PM3PacketResponseNG {
        length: data_length,
        ng: true,
        status: partial_response.status,
        reason: partial_response.reason,
        cmd: partial_response.cmd,
        data: data,
        arg0: 0,
        arg1: 0,
        arg2: 0,
    });
}

fn map_mix_to_packet_response(
    serial_buf: Vec<u8>,
    data_length: u16,
    sent_cmd: Command,
) -> Result<PM3PacketResponseNG, Box<dyn std::error::Error>> {
    let data_offset = PM3PacketResponseMIXInternal::LEN;
    let partial_response = PM3PacketResponseMIXInternal::from_bytes(&serial_buf)
        .ok_or_else(|| unexpected("A response too short for its header."))?;
    trace!("< partial_response: {:02x?}", partial_response);

    if partial_response.magic != RESPONSENG_PREAMBLE_MAGIC {
        return Err(Box::new(PreambleMismatchError {}));
    }

    // - 24 here as 3x u64s for the args
    let data_field_length = data_length
        .checked_sub(24)
        .ok_or_else(|| unexpected("A MIX response too short to hold its arguments."))?;
    let actual_data_length: u16 = match sent_cmd {
        // 14a says how much of the data field is the card's answer in arg0, and that
        // cannot be more than the field holds.
        Command::HfIso14443AReader => {
            if partial_response.arg0 > u64::from(data_field_length) {
                return Err(unexpected(
                    "The Proxmark said the card answered more than the response holds.",
                ));
            }
            partial_response.arg0 as u16
        }
        _ => data_field_length,
    };

    let data_field_end = data_offset + data_field_length as usize;
    let actual_data_end = data_offset + actual_data_length as usize;
    let data = serial_buf
        .get(data_offset..actual_data_end)
        .ok_or_else(|| unexpected("A response longer than its frame."))?
        .to_vec();
    let crc = u16::from_le_bytes(
        serial_buf
            .get(data_field_end..data_field_end + 2)
            .ok_or_else(|| unexpected("A response longer than its frame."))?
            .try_into()?,
    );

    if crc != RESPONSENG_POSTAMBLE_MAGIC {
        return Err(Box::new(CRCMismatchError {}));
    }

    return Ok(PM3PacketResponseNG {
        length: data_length,
        ng: false,
        status: partial_response.status,
        reason: partial_response.reason,
        arg0: partial_response.arg0,
        arg1: partial_response.arg1,
        arg2: partial_response.arg2,
        cmd: partial_response.cmd,
        data: data,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A response frame: the header, then `body`, then the postamble, padded out to
    /// the size get_response reads into.
    fn frame(length_and_ng: u16, body: &[u8]) -> Vec<u8> {
        let mut frame = RESPONSENG_PREAMBLE_MAGIC.to_le_bytes().to_vec();
        frame.extend_from_slice(&length_and_ng.to_le_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0]); // status, reason, cmd
        frame.extend_from_slice(body);
        frame.extend_from_slice(&RESPONSENG_POSTAMBLE_MAGIC.to_le_bytes());
        frame.resize(CMD_MAX_FRAME_SIZE, 0);
        return frame;
    }

    fn response(cmd: Command, data: &[u8]) -> PM3PacketResponseNG {
        return PM3PacketResponseNG {
            length: data.len() as u16,
            ng: true,
            status: 0,
            reason: 0,
            cmd: cmd as u16,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            data: data.to_vec(),
        };
    }

    /// Debug prints ahead of an answer are read past, and the answer is what comes back.
    #[test]
    fn debug_prints_do_not_stand_in_for_the_answer() {
        let mut frames = vec![
            response(Command::DebugPrintString, b"field on\n"),
            response(Command::DebugPrintString, b"\xFF not utf-8"),
            response(Command::Ping, &[1, 2, 3]),
        ]
        .into_iter();
        let answer = skip_debug_prints(|| Ok(frames.next().unwrap())).unwrap();
        assert_eq!(answer.cmd, Command::Ping as u16);
        assert_eq!(answer.data, vec![1, 2, 3]);
        assert!(frames.next().is_none());
    }

    /// A Proxmark that only ever prints is given up on, and a read error is passed on.
    #[test]
    fn endless_debug_prints_are_an_error() {
        let mut taken = 0;
        let result = skip_debug_prints(|| {
            taken += 1;
            return Ok(response(Command::DebugPrintString, b"again"));
        });
        assert!(result.is_err());
        assert_eq!(taken, MAX_DEBUG_PRINTS + 1);

        assert!(skip_debug_prints(|| Err(unexpected("gone"))).is_err());
    }

    #[test]
    fn short_responses_are_errors_not_underflows() {
        // A 14b answer too short for the three bytes it opens with.
        assert!(
            map_ng_to_packet_response(frame(2, &[0, 0]), 2, Command::HfIso14443BCommand).is_err()
        );
        // A MIX answer too short for its three arguments.
        assert!(map_mix_to_packet_response(frame(10, &[0; 10]), 10, Command::Ping).is_err());
    }

    #[test]
    fn a_14a_length_past_the_data_is_an_error() {
        // 24 bytes of arguments, arg0 first, claiming 200 bytes of answer in a
        // response that carries 4.
        let mut body = vec![0u8; 24];
        body[0] = 200;
        body.extend_from_slice(&[1, 2, 3, 4]);
        assert!(
            map_mix_to_packet_response(frame(28, &body), 28, Command::HfIso14443AReader).is_err()
        );
    }

    /// The command header bincode used to write: magic, length and NG, command, all
    /// little-endian with no padding.
    #[test]
    fn encodes_the_command_header_as_the_firmware_reads_it() {
        let command = PM3PacketCommandInternal {
            magic: COMMANDNG_PREAMBLE_MAGIC,
            length_and_ng: 0x8003,
            cmd: Command::Ping as u16,
        };
        assert_eq!(
            command.to_bytes(),
            vec![0x50, 0x4D, 0x33, 0x61, 0x03, 0x80, 0x09, 0x01]
        );
    }

    #[test]
    fn reads_the_mix_arguments_in_order() {
        let mut body = vec![];
        for arg in [1u64, 2, 0x0102030405060708] {
            body.extend_from_slice(&arg.to_le_bytes());
        }
        let header = PM3PacketResponseMIXInternal::from_bytes(&frame(24, &body)).unwrap();
        assert_eq!(
            (header.arg0, header.arg1, header.arg2),
            (1, 2, 0x0102030405060708)
        );
        assert!(PM3PacketResponseMIXInternal::from_bytes(&[0u8; 20]).is_none());
    }

    #[test]
    fn a_well_formed_ng_response_still_parses() {
        let response = map_ng_to_packet_response(frame(3, &[7, 8, 9]), 3, Command::Ping).unwrap();
        assert_eq!(response.data, vec![7, 8, 9]);
    }
}
