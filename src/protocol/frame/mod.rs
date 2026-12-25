//! Utilities to work with raw WebSocket frames.

pub mod coding;

#[allow(clippy::module_inception)]
mod frame;
mod mask;
mod utf8;

pub use self::{
    frame::{CloseFrame, Frame, FrameHeader},
    utf8::Utf8Bytes,
};

use crate::{
    error::{CapacityError, Error, ProtocolError, Result},
    protocol::frame::mask::apply_mask,
    Message,
};
use bytes::{Buf, BytesMut};
use log::*;
use std::io::{self, Cursor, Error as IoError, ErrorKind as IoErrorKind, Read, Write};

/// Read buffer size used for `FrameSocket`.
const READ_BUF_LEN: usize = 128 * 1024;

/// A reader and writer for WebSocket frames.
#[derive(Debug)]
pub struct FrameSocket<Stream> {
    /// The underlying network stream.
    stream: Stream,
    /// Codec for reading/writing frames.
    codec: FrameCodec,
}

impl<Stream> FrameSocket<Stream> {
    /// Create a new frame socket.
    pub fn new(stream: Stream) -> Self {
        FrameSocket { stream, codec: FrameCodec::new(READ_BUF_LEN) }
    }

    /// Create a new frame socket from partially read data.
    pub fn from_partially_read(stream: Stream, part: Vec<u8>) -> Self {
        FrameSocket { stream, codec: FrameCodec::from_partially_read(part, READ_BUF_LEN) }
    }

    /// Extract a stream from the socket.
    pub fn into_inner(self) -> (Stream, BytesMut) {
        (self.stream, self.codec.in_buffer)
    }

    /// Returns a shared reference to the inner stream.
    pub fn get_ref(&self) -> &Stream {
        &self.stream
    }

    /// Returns a mutable reference to the inner stream.
    pub fn get_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }
}

impl<Stream> FrameSocket<Stream>
where
    Stream: Read,
{
    /// Read a frame from stream.
    pub fn read(&mut self, max_size: Option<usize>) -> Result<Option<Frame>> {
        self.codec.read_frame(&mut self.stream, max_size, false, true)
    }
}

impl<Stream> FrameSocket<Stream>
where
    Stream: Write,
{
    /// Writes and immediately flushes a frame.
    /// Equivalent to calling [`write`](Self::write) then [`flush`](Self::flush).
    pub fn send(&mut self, frame: Frame) -> Result<()> {
        self.write(frame)?;
        self.flush()
    }

    /// Write a frame to stream.
    ///
    /// A subsequent call should be made to [`flush`](Self::flush) to flush writes.
    ///
    /// This function guarantees that the frame is queued unless [`Error::WriteBufferFull`]
    /// is returned.
    /// In order to handle WouldBlock or Incomplete, call [`flush`](Self::flush) afterwards.
    pub fn write(&mut self, frame: Frame) -> Result<()> {
        self.codec.buffer_frame(&mut self.stream, frame)
    }

    /// Flush writes.
    pub fn flush(&mut self) -> Result<()> {
        self.codec.write_out_buffer(&mut self.stream)?;
        Ok(self.stream.flush()?)
    }
}

/// Lower bound for the read buffer capacity above which `in_buffer` counts
/// as oversized. The limit is the larger of this and four times `in_buf_max_read`:
/// with full reads, `bytes` grows a busy buffer of small frames to up to that
/// size by itself, and such a buffer shouldn't be replaced at every gap.
const SHRINK_THRESHOLD: usize = 64 * 1024;

/// A codec for WebSocket frames.
#[derive(Debug)]
pub(super) struct FrameCodec {
    /// Buffer to read data from the stream.
    in_buffer: BytesMut,
    in_buf_max_read: usize,
    /// Whether `in_buffer`'s capacity right after a reserve was past the shrink
    /// limit. If so, it is replaced with a buffer of `in_buf_max_read` when a
    /// frame completes and no further frame header is buffered, so that a large
    /// frame's allocation isn't held until the connection closes.
    in_buffer_oversized: bool,
    /// Buffer to send packets to the network.
    out_buffer: BytesMut,
    /// Capacity limit for `out_buffer`.
    max_out_buffer_len: usize,
    /// Buffer target length to reach before writing to the stream
    /// on calls to `buffer_frame`.
    ///
    /// Setting this to non-zero will buffer small writes from hitting
    /// the stream.
    out_buffer_write_len: usize,
    /// Header and remaining size of the incoming packet being processed.
    header: Option<(FrameHeader, u64)>,
}

impl FrameCodec {
    /// Create a new frame codec.
    pub(super) fn new(in_buf_len: usize) -> Self {
        Self {
            in_buffer: BytesMut::with_capacity(in_buf_len),
            in_buf_max_read: in_buf_len.max(FrameHeader::MAX_SIZE),
            in_buffer_oversized: false,
            out_buffer: <_>::default(),
            max_out_buffer_len: usize::MAX,
            out_buffer_write_len: 0,
            header: None,
        }
    }

    /// Create a new frame codec from partially read data.
    pub(super) fn from_partially_read(part: Vec<u8>, min_in_buf_len: usize) -> Self {
        let mut in_buffer = BytesMut::from_iter(part);
        in_buffer.reserve(min_in_buf_len.saturating_sub(in_buffer.len()));
        Self {
            in_buffer,
            in_buf_max_read: min_in_buf_len.max(FrameHeader::MAX_SIZE),
            in_buffer_oversized: false,
            out_buffer: <_>::default(),
            max_out_buffer_len: usize::MAX,
            out_buffer_write_len: 0,
            header: None,
        }
    }

    /// Whether `in_buffer` starts with a complete frame header. An invalid
    /// header counts as complete; it is reported when the frame is read.
    fn next_header_buffered(&self) -> bool {
        let mut cursor = Cursor::new(&self.in_buffer[..]);
        !matches!(FrameHeader::parse(&mut cursor), Ok(None))
    }

    /// Marks `in_buffer` as oversized if its capacity is past the shrink limit.
    /// Called right after each reserve in `read_frame`, which may grow or reclaim the
    /// allocation; later splits and advances shrink the reported capacity while
    /// the allocation stays.
    fn note_in_buffer_growth(&mut self) {
        let limit = self.in_buf_max_read.saturating_mul(4).max(SHRINK_THRESHOLD);
        if self.in_buffer.capacity() > limit {
            self.in_buffer_oversized = true;
        }
    }

    /// Sets a maximum size for the out buffer.
    pub(super) fn set_max_out_buffer_len(&mut self, max: usize) {
        self.max_out_buffer_len = max;
    }

    /// Sets [`Self::buffer_frame`] buffer target length to reach before
    /// writing to the stream.
    pub(super) fn set_out_buffer_write_len(&mut self, len: usize) {
        self.out_buffer_write_len = len;
    }

    /// Read a frame from the provided stream.
    pub(super) fn read_frame(
        &mut self,
        stream: &mut impl Read,
        max_size: Option<usize>,
        unmask: bool,
        accept_unmasked: bool,
    ) -> Result<Option<Frame>> {
        let max_size = max_size.unwrap_or(usize::MAX);

        let mut payload = loop {
            if self.header.is_none() {
                let mut cursor = Cursor::new(&mut self.in_buffer);
                self.header = FrameHeader::parse(&mut cursor)?;
                let advanced = cursor.position();
                bytes::Buf::advance(&mut self.in_buffer, advanced as _);

                if let Some((_, len)) = &self.header {
                    // Enforce frame size limit early. Compare in u64 before
                    // narrowing so a length above usize::MAX can't wrap on
                    // 32-bit/wasm32 targets and slip past the check.
                    if *len > max_size as u64 {
                        return Err(Error::Capacity(CapacityError::MessageTooLong {
                            size: *len as usize,
                            max_size,
                        }));
                    }
                    let len = *len as usize;

                    // Reserve full message length only once, even for multiple
                    // loops or if WouldBlock errors cause multiple fn calls.
                    self.in_buffer.reserve(len);
                } else {
                    self.in_buffer.reserve(FrameHeader::MAX_SIZE);
                }
                self.note_in_buffer_growth();
            }

            if let Some((_, len)) = &self.header {
                let len = *len as usize;
                if len <= self.in_buffer.len() {
                    let payload = self.in_buffer.split_to(len);
                    // The tail shares an oversized allocation and later reserves
                    // can reclaim it whole, so it could stay allocated until the
                    // connection closes. Once the buffered frames run out, copy
                    // the few bytes left (less than a header) into a fresh
                    // buffer, so the old one is freed once the payloads read
                    // from it are dropped. While more frames are buffered it is
                    // kept, and a later reserve reuses it if their payloads have
                    // been dropped by then.
                    if self.in_buffer_oversized && !self.next_header_buffered() {
                        let mut fresh = BytesMut::with_capacity(self.in_buf_max_read);
                        fresh.extend_from_slice(&self.in_buffer);
                        self.in_buffer = fresh;
                        self.in_buffer_oversized = false;
                    }
                    break payload;
                }
            }

            // Not enough data in buffer.
            if self.read_in(stream)? == 0 {
                trace!("no frame received");
                return Ok(None);
            }
        };

        let (mut header, length) = self.header.take().expect("Bug: no frame header");
        debug_assert_eq!(payload.len() as u64, length);

        if unmask {
            if let Some(mask) = header.mask.take() {
                // A server MUST remove masking for data frames received from a client
                // as described in Section 5.3. (RFC 6455)
                apply_mask(&mut payload, mask);
            } else if !accept_unmasked {
                // The server MUST close the connection upon receiving a
                // frame that is not masked. (RFC 6455)
                // The only exception here is if the user explicitly accepts given
                // stream by setting WebSocketConfig.accept_unmasked_frames to true
                return Err(Error::Protocol(ProtocolError::UnmaskedFrameFromClient));
            }
        }

        let frame = Frame::from_payload(header, payload.freeze());
        trace!("received frame {frame}");
        Ok(Some(frame))
    }

    /// Read into available `in_buffer` capacity.
    fn read_in(&mut self, stream: &mut impl Read) -> io::Result<usize> {
        let len = self.in_buffer.len();
        debug_assert!(self.in_buffer.capacity() > len);
        self.in_buffer.resize(self.in_buffer.capacity().min(len + self.in_buf_max_read), 0);
        let size = stream.read(&mut self.in_buffer[len..]);
        self.in_buffer.truncate(len + size.as_ref().copied().unwrap_or(0));
        size
    }

    /// Writes a frame into the `out_buffer`.
    /// If the out buffer size is over the `out_buffer_write_len` will also write
    /// the out buffer into the provided `stream`.
    ///
    /// To ensure buffered frames are written call [`Self::write_out_buffer`].
    ///
    /// May write to the stream, will **not** flush.
    pub(super) fn buffer_frame<Stream>(&mut self, stream: &mut Stream, frame: Frame) -> Result<()>
    where
        Stream: Write,
    {
        if frame.len() + self.out_buffer.len() > self.max_out_buffer_len {
            return Err(Error::WriteBufferFull(Message::Frame(frame).into()));
        }

        trace!("writing frame {frame}");

        self.out_buffer.reserve(frame.len());
        frame.format_into_buf(&mut self.out_buffer);

        if self.out_buffer.len() > self.out_buffer_write_len {
            self.write_out_buffer(stream)
        } else {
            Ok(())
        }
    }

    /// Writes the out_buffer to the provided stream.
    ///
    /// Does **not** flush.
    pub(super) fn write_out_buffer<Stream>(&mut self, stream: &mut Stream) -> Result<()>
    where
        Stream: Write,
    {
        while !self.out_buffer.is_empty() {
            let len = stream.write(&self.out_buffer)?;
            if len == 0 {
                // This is the same as "Connection reset by peer"
                return Err(IoError::new(
                    IoErrorKind::ConnectionReset,
                    "Connection reset while sending",
                )
                .into());
            }
            // `advance` also gives up the written capacity, which a later `reserve` must
            // reclaim. A full write clears instead, so the next frame starts at the same place.
            if len == self.out_buffer.len() {
                self.out_buffer.clear();
            } else {
                self.out_buffer.advance(len);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use crate::{
        error::{CapacityError, Error},
        util::NonBlockingResult,
    };

    use super::{
        coding::{Data, OpCode},
        Frame, FrameCodec, FrameSocket,
    };

    use std::io::{self, Cursor};

    #[test]
    fn read_frames() {
        env_logger::init();

        let raw = Cursor::new(vec![
            0x82, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x82, 0x03, 0x03, 0x02, 0x01,
            0x99,
        ]);
        let mut sock = FrameSocket::new(raw);

        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07][..]
        );
        assert_eq!(sock.read(None).unwrap().unwrap().into_payload(), &[0x03, 0x02, 0x01][..]);
        assert!(sock.read(None).unwrap().is_none());

        let (_, rest) = sock.into_inner();
        assert_eq!(rest, vec![0x99]);
    }

    #[test]
    fn from_partially_read() {
        let raw = Cursor::new(vec![0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        let mut sock = FrameSocket::from_partially_read(raw, vec![0x82, 0x07, 0x01]);
        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07][..]
        );
    }

    #[test]
    fn write_frames() {
        let mut sock = FrameSocket::new(Vec::new());

        let frame = Frame::ping(vec![0x04, 0x05]);
        sock.send(frame).unwrap();

        let frame = Frame::pong(vec![0x01]);
        sock.send(frame).unwrap();

        let (buf, _) = sock.into_inner();
        assert_eq!(buf, vec![0x89, 0x02, 0x04, 0x05, 0x8a, 0x01, 0x01]);
    }

    /// Accepts at most 7 bytes per write and fails every other write with `WouldBlock`.
    #[derive(Default)]
    struct TrickleWrite {
        wire: Vec<u8>,
        block: bool,
    }

    impl io::Write for TrickleWrite {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.block = !self.block;
            if self.block {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let len = buf.len().min(7);
            self.wire.extend_from_slice(&buf[..len]);
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_frames_in_partial_writes() {
        let frames = || {
            (0..4).map(|i| {
                Frame::message(vec![i; 10 + 40 * i as usize], OpCode::Data(Data::Binary), true)
            })
        };
        let mut expected = Vec::new();
        for frame in frames() {
            frame.format(&mut expected).unwrap();
        }

        // Queue each frame while earlier ones are still partly written.
        let mut sock = FrameSocket::new(TrickleWrite::default());
        for frame in frames() {
            sock.write(frame).no_block().unwrap();
            sock.flush().no_block().unwrap();
        }
        while sock.flush().no_block().unwrap().is_none() {}

        assert_eq!(sock.into_inner().0.wire, expected);
    }

    #[test]
    fn parse_overflow() {
        let raw = Cursor::new(vec![
            0x83, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        ]);
        let mut sock = FrameSocket::new(raw);
        let _ = sock.read(None); // should not crash
    }

    #[test]
    fn size_limit_hit() {
        let raw = Cursor::new(vec![0x82, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        let mut sock = FrameSocket::new(raw);
        assert!(matches!(
            sock.read(Some(5)),
            Err(Error::Capacity(CapacityError::MessageTooLong { size: 7, max_size: 5 }))
        ));
    }

    #[test]
    #[cfg(target_pointer_width = "32")]
    fn length_above_usize_max_rejected() {
        // 64-bit payload length 0x1_0000_0005 does not fit a 32-bit usize; it
        // must be rejected rather than wrapping to 5 when narrowed.
        let raw = Cursor::new(vec![0x82, 0x7f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05]);
        let mut sock = FrameSocket::new(raw);
        assert!(matches!(
            sock.read(None),
            Err(Error::Capacity(CapacityError::MessageTooLong { size: 5, max_size: usize::MAX }))
        ));
    }

    /// Appends an unmasked binary frame with a `len` byte payload.
    fn push_frame(out: &mut Vec<u8>, len: usize) {
        out.push(0x82);
        if len < 126 {
            out.push(len as u8);
        } else if len <= 0xffff {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.resize(out.len() + len, 0xab);
    }

    #[test]
    fn read_buffer_shrinks_after_large_frame() {
        const IN_BUF: usize = 16 * 1024;
        const BIG: usize = 8 * 1024 * 1024;
        const SMALL: usize = 1024;
        const SMALL_COUNT: usize = 64;
        let limit = (4 * IN_BUF).max(super::SHRINK_THRESHOLD);

        let mut raw = Vec::new();
        push_frame(&mut raw, BIG);
        let mut sock = FrameSocket { stream: Cursor::new(raw), codec: FrameCodec::new(IN_BUF) };

        // Once the read buffer stops sharing the frame's allocation, the
        // payload is its only owner, so dropping it frees the allocation.
        let big = sock.read(None).unwrap().unwrap().into_payload();
        assert_eq!(big.len(), BIG);
        assert!(big.is_unique(), "the read buffer still shares the large frame's allocation");
        drop(big);
        assert!(sock.read(None).unwrap().is_none());

        // Frames that arrive later must not grow the buffer back to its old size.
        for _ in 0..SMALL_COUNT {
            push_frame(sock.get_mut().get_mut(), SMALL);
        }
        for i in 0..SMALL_COUNT {
            let payload = sock.read(None).unwrap().unwrap().into_payload();
            assert_eq!(payload.len(), SMALL);
            assert!(!payload.is_unique(), "small frame {i} replaced the buffer again");
            assert!(
                sock.codec.in_buffer.capacity() <= limit,
                "after small frame {i}: capacity {} > {limit}",
                sock.codec.in_buffer.capacity()
            );
        }
        assert!(sock.read(None).unwrap().is_none());
    }

    #[test]
    fn read_buffer_kept_while_frames_are_buffered() {
        const IN_BUF: usize = 16 * 1024;
        const BIG: usize = 1024 * 1024;
        const SMALL: usize = 1024;
        // Each read takes 16 KiB, so each big frame that another frame follows
        // ends partway through a read, with the next frame's header buffered.
        let sizes = [BIG, BIG, SMALL, SMALL, BIG];
        let mut raw = Vec::new();
        for len in sizes {
            push_frame(&mut raw, len);
        }
        let mut sock = FrameSocket { stream: Cursor::new(raw), codec: FrameCodec::new(IN_BUF) };

        // While another frame is buffered the oversized buffer is kept, so the
        // payload shares its allocation. The last frame releases it.
        let mut unique = Vec::new();
        for len in sizes {
            let payload = sock.read(None).unwrap().unwrap().into_payload();
            assert_eq!(payload.len(), len);
            unique.push(payload.is_unique());
        }
        assert!(sock.read(None).unwrap().is_none());
        assert_eq!(unique, [false, false, false, false, true]);
    }

    #[test]
    fn read_buffer_shrinks_after_large_partially_read_part() {
        const IN_BUF: usize = 16 * 1024;
        const SMALL: usize = 1024;
        const COUNT: usize = 400;
        const FRAME_LEN: usize = SMALL + 4;

        // Spare room in the part means no reserve has to grow it, so its
        // visible capacity shrinks below the limit as it drains while the
        // allocation stays the same.
        let mut part = Vec::with_capacity(COUNT * FRAME_LEN + 4 * 1024);
        for _ in 0..COUNT {
            push_frame(&mut part, SMALL);
        }
        assert_eq!(part.len(), COUNT * FRAME_LEN);
        let mut sock = FrameSocket {
            stream: Cursor::new(Vec::new()),
            codec: FrameCodec::from_partially_read(part, IN_BUF),
        };

        // The part is replaced once, after its last frame, not on every frame.
        let mut unique = Vec::new();
        for i in 0..COUNT {
            let payload = sock.read(None).unwrap().unwrap().into_payload();
            assert_eq!(payload.len(), SMALL);
            if payload.is_unique() {
                unique.push(i);
            }
        }
        assert!(sock.read(None).unwrap().is_none());
        assert_eq!(unique, [COUNT - 1]);
        assert!(
            sock.codec.in_buffer.capacity() <= 2 * IN_BUF,
            "capacity {}",
            sock.codec.in_buffer.capacity()
        );
    }

    #[test]
    fn read_buffer_release_keeps_partial_header() {
        for partial in 1..=3 {
            // A big frame, then only the first bytes of the next frame's header.
            let mut next = Vec::new();
            push_frame(&mut next, 300);
            let mut raw = Vec::new();
            push_frame(&mut raw, 1024 * 1024);
            raw.extend_from_slice(&next[..partial]);
            let mut sock =
                FrameSocket { stream: Cursor::new(raw), codec: FrameCodec::new(16 * 1024) };

            // The buffer is replaced, and the partial header moves with it.
            let big = sock.read(None).unwrap().unwrap().into_payload();
            assert!(big.is_unique(), "partial {partial}: buffer not replaced");
            assert_eq!(sock.codec.in_buffer.len(), partial);
            assert!(sock.read(None).unwrap().is_none());

            sock.get_mut().get_mut().extend_from_slice(&next[partial..]);
            let payload = sock.read(None).unwrap().unwrap().into_payload();
            assert_eq!(payload.len(), 300);
            assert!(payload.iter().all(|&b| b == 0xab));
            assert!(sock.read(None).unwrap().is_none());
        }
    }

    #[test]
    fn read_buffer_kept_for_busy_small_frames() {
        // With full reads, a busy stream of small frames grows the buffer to up
        // to four times the read size. That is not oversized, so the buffer is
        // never replaced: no payload ends up unique.
        const IN_BUF: usize = 128 * 1024;
        const SMALL: usize = 4000;
        let mut raw = Vec::new();
        while raw.len() < 1024 * 1024 {
            push_frame(&mut raw, SMALL);
        }
        let mut sock = FrameSocket { stream: Cursor::new(raw), codec: FrameCodec::new(IN_BUF) };
        let mut frames = 0;
        while let Some(frame) = sock.read(None).unwrap() {
            let payload = frame.into_payload();
            assert_eq!(payload.len(), SMALL);
            assert!(!payload.is_unique(), "frame {frames} replaced the buffer");
            frames += 1;
        }
        assert!(frames > 200);
    }
}
