use std::io::{self, Cursor, Read, Write};
use tungstenite::{
    error::CapacityError,
    protocol::{
        frame::{
            coding::{Data, OpCode},
            Frame,
        },
        MessageType, Role, WebSocketConfig, WebSocketReadState,
    },
    Error, Message, WebSocket,
};

#[test]
fn handoff_with_two_messages_in_one_read() {
    let input = Cursor::new(b"\x82\x03one\x82\x03two".to_vec());
    let mut socket = WebSocket::from_raw_socket(input, Role::Client, None);
    assert_eq!(socket.read().unwrap(), Message::binary(b"one".as_slice()));
    assert_eq!(socket.get_ref().position(), 10);

    let (stream, state) = socket.try_into_read_parts().unwrap();
    let mut resumed = WebSocket::from_read_parts(stream, state, Role::Client, None).unwrap();
    assert_eq!(resumed.read().unwrap(), Message::binary(b"two".as_slice()));
}

#[test]
fn handoff_after_a_control_frame_between_fragments() {
    let input = Cursor::new(b"\x02\x03hel\x8a\x00\x80\x02lo".to_vec());
    let mut socket = WebSocket::from_raw_socket(input, Role::Client, None);
    assert!(matches!(socket.read().unwrap(), Message::Pong(_)));
    let (stream, state) = socket.try_into_read_parts().unwrap();
    let mut resumed = WebSocket::from_read_parts(stream, state, Role::Client, None).unwrap();
    assert_eq!(resumed.read().unwrap(), Message::binary(b"hello".as_slice()));
}

#[derive(Debug, Default)]
struct Transport<'a> {
    input: &'a [u8],
    output: Vec<u8>,
    writable: usize,
    block_flush: bool,
}

impl Read for Transport<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.input.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.input.read(buffer)
    }
}

impl Write for Transport<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.writable == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let len = self.writable.min(buffer.len());
        self.output.extend_from_slice(&buffer[..len]);
        self.writable -= len;
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.block_flush {
            Err(io::ErrorKind::WouldBlock.into())
        } else {
            Ok(())
        }
    }
}

fn would_block(error: Error) -> bool {
    matches!(error, Error::Io(e) if e.kind() == io::ErrorKind::WouldBlock)
}

#[test]
fn handoff_at_every_byte_of_a_fragmented_message() {
    // An extended frame length and a UTF-8 character split across three fragments.
    let first = [vec![b'a'; 128], vec![0xe2]].concat();
    let payload = [first.as_slice(), &[0x82, 0xac]].concat();
    let config = WebSocketConfig::default().max_frame_size(Some(first.len()));
    for role in [Role::Client, Role::Server] {
        for kind in [Data::Text, Data::Binary] {
            let fragments =
                [(kind, first.as_slice()), (Data::Continue, &[0x82]), (Data::Continue, &[0xac])];
            let mut wire = Vec::new();
            for (i, (opcode, bytes)) in fragments.into_iter().enumerate() {
                let mut frame = Frame::message(bytes.to_vec(), OpCode::Data(opcode), i == 2);
                if role == Role::Server {
                    frame.header_mut().mask = Some([1, 2, 3, 4]);
                }
                frame.format(&mut wire).unwrap();
            }
            let expected = match kind {
                Data::Text => Message::text(std::str::from_utf8(&payload).unwrap()),
                _ => Message::binary(payload.clone()),
            };
            for cut in 0..wire.len() {
                let input = Transport { input: &wire[..cut], ..Default::default() };
                let mut socket = WebSocket::from_raw_socket(input, role, Some(config));
                assert!(would_block(socket.read().unwrap_err()));
                let (mut stream, state) = socket.try_into_read_parts().unwrap();
                stream.input = &wire[cut..];
                let mut resumed =
                    WebSocket::from_read_parts(stream, state, role, Some(config)).unwrap();
                assert_eq!(resumed.read().unwrap(), expected, "{role:?} {kind:?} at byte {cut}");
                assert!(would_block(resumed.read().unwrap_err()));
            }
        }
    }
}

#[test]
fn flush_a_partial_write_before_handoff() {
    let stream = Transport { writable: 2, ..Default::default() };
    let mut socket = WebSocket::from_raw_socket(stream, Role::Server, None);
    socket.write(Message::text("hello")).unwrap();
    let mut socket = socket.try_into_read_parts().unwrap_err();
    assert!(would_block(socket.flush().unwrap_err()));
    let mut socket = socket.try_into_read_parts().unwrap_err();
    socket.get_mut().writable = 5;
    socket.flush().unwrap();
    let (stream, _) = socket.try_into_read_parts().unwrap();
    assert_eq!(stream.output, b"\x81\x05hello");
}

#[test]
fn a_queued_pong_survives_a_refused_handoff() {
    let mut ping = Frame::ping(b"?".as_slice());
    ping.header_mut().mask = Some([1, 2, 3, 4]);
    let mut wire = Vec::new();
    ping.format(&mut wire).unwrap();
    let stream = Transport { writable: 3, input: &wire, block_flush: true, ..Default::default() };
    let mut socket = WebSocket::from_raw_socket(stream, Role::Server, None);
    assert_eq!(socket.read().unwrap(), Message::Ping(b"?".as_slice().into()));
    let mut socket = socket.try_into_read_parts().unwrap_err();
    assert!(would_block(socket.read().unwrap_err()));
    assert_eq!(socket.get_ref().output, b"\x8a\x01?");
    let mut socket = socket.try_into_read_parts().unwrap_err();
    socket.get_mut().block_flush = false;
    socket.flush().unwrap();
    let (stream, state) = socket.try_into_read_parts().unwrap();
    let mut resumed = WebSocket::from_read_parts(stream, state, Role::Server, None).unwrap();
    assert!(would_block(resumed.read().unwrap_err()));
    assert_eq!(resumed.get_ref().output, b"\x8a\x01?");
}

#[test]
fn handoff_does_not_reopen_a_closing_socket() {
    let mut socket = WebSocket::from_raw_socket(Cursor::new(Vec::new()), Role::Client, None);
    socket.close(None).unwrap();
    assert!(!socket.try_into_read_parts().unwrap_err().can_write());
}

#[test]
fn restore_checks_the_accumulated_payload() {
    let stream = Cursor::new(Vec::<u8>::new());
    let config = WebSocketConfig::default().max_message_size(Some(2));
    for kind in [MessageType::Text, MessageType::Binary] {
        let state = WebSocketReadState {
            incomplete_message: Some((kind, b"abc".to_vec())),
            ..Default::default()
        };
        let error = WebSocket::from_read_parts(stream.clone(), state, Role::Client, Some(config))
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Capacity(CapacityError::MessageTooLong { size: 3, max_size: 2 })
        ));
    }
    let state = WebSocketReadState {
        incomplete_message: Some((MessageType::Text, vec![0xff])),
        ..Default::default()
    };
    assert!(matches!(
        WebSocket::from_read_parts(stream, state, Role::Client, None),
        Err(Error::Utf8(_))
    ));
}
