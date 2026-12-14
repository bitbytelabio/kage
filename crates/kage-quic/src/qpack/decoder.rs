//! QPACK decoder: applies the peer's encoder stream to a dynamic table, decodes field sections
//! (waiting while they are blocked) and queues decoder-stream instructions for the caller.

use std::collections::VecDeque;
use std::sync::Mutex;

use tokio::sync::Notify;

use super::{huffman, static_table, take_int};

/// A decoded field section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodedSection {
    pub fields: Vec<(Vec<u8>, Vec<u8>)>,
    /// Whether any literal string in the section was Huffman-coded.
    pub huffman: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    /// `QPACK_DECOMPRESSION_FAILED` (0x200).
    #[error("qpack decompression failed: {0}")]
    Decompression(&'static str),
    /// `QPACK_ENCODER_STREAM_ERROR` (0x201).
    #[error("qpack encoder stream error: {0}")]
    EncoderStream(&'static str),
    #[error("field section exceeds the advertised size limit")]
    TooLarge,
    #[error("connection closed while the field section was blocked")]
    Closed,
}

impl DecodeError {
    /// The HTTP/3 connection error code for this failure.
    pub fn code(&self) -> u64 {
        match self {
            Self::EncoderStream(_) => 0x201,
            _ => 0x200,
        }
    }
}

#[derive(Default)]
struct Table {
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: u64,
    capacity: u64,
    inserted: u64,
}

impl Table {
    fn get(&self, abs: u64) -> Option<&(Vec<u8>, Vec<u8>)> {
        let dropped = self.inserted - self.entries.len() as u64;
        if abs < dropped || abs >= self.inserted {
            return None;
        }
        self.entries.get((abs - dropped) as usize)
    }

    fn evict_to(&mut self, limit: u64) {
        while self.size > limit {
            let Some((n, v)) = self.entries.pop_front() else {
                break;
            };
            self.size -= entry_size(&n, &v);
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) -> Result<(), DecodeError> {
        let size = entry_size(&name, &value);
        if size > self.capacity {
            return Err(DecodeError::EncoderStream("entry larger than the table"));
        }
        self.evict_to(self.capacity - size);
        self.size += size;
        self.entries.push_back((name, value));
        self.inserted += 1;
        Ok(())
    }
}

fn entry_size(name: &[u8], value: &[u8]) -> u64 {
    (name.len() + value.len() + 32) as u64
}

#[derive(Default)]
struct State {
    table: Table,
    blocked: u64,
    /// Insert count the peer's encoder knows we received.
    acked: u64,
    out: Vec<u8>,
    enc_buf: Vec<u8>,
    closed: bool,
}

/// See the module docs. Shared by every stream of one connection.
pub struct Decoder {
    state: Mutex<State>,
    inserted: Notify,
    output: Notify,
    max_capacity: u64,
    max_blocked: u64,
    max_field_section: u64,
}

enum Parse<T> {
    Done(T),
    Need,
    Bad(&'static str),
}

fn int(buf: &[u8], pos: &mut usize, prefix: u8) -> Parse<u64> {
    match super::take_int_res(buf, pos, prefix) {
        Ok(v) => Parse::Done(v),
        Err(super::IntError::NeedMore) => Parse::Need,
        Err(super::IntError::Overflow) => Parse::Bad("integer overflow"),
    }
}

fn string(buf: &[u8], pos: &mut usize, prefix: u8) -> Parse<(Vec<u8>, bool)> {
    let Some(first) = buf.get(*pos) else {
        return Parse::Need;
    };
    let h = first & (1 << prefix) != 0;
    let len = match super::take_int_res(buf, pos, prefix) {
        Ok(v) => v,
        Err(super::IntError::NeedMore) => return Parse::Need,
        Err(super::IntError::Overflow) => return Parse::Bad("string length overflow"),
    };
    let Ok(len) = usize::try_from(len) else {
        return Parse::Bad("string length");
    };
    let Some(raw) = pos.checked_add(len).and_then(|end| buf.get(*pos..end)) else {
        return Parse::Need;
    };
    *pos += len;
    if h {
        match huffman::decode(raw) {
            Some(v) => Parse::Done((v, true)),
            None => Parse::Bad("invalid huffman string"),
        }
    } else {
        Parse::Done((raw.to_vec(), false))
    }
}

macro_rules! need {
    ($e:expr) => {
        match $e {
            Parse::Done(v) => v,
            Parse::Need => return Ok(None),
            Parse::Bad(why) => return Err(DecodeError::EncoderStream(why)),
        }
    };
}

macro_rules! field {
    ($e:expr) => {
        match $e {
            Parse::Done(v) => v,
            Parse::Need => return Err(DecodeError::Decompression("truncated field line")),
            Parse::Bad(why) => return Err(DecodeError::Decompression(why)),
        }
    };
}

impl Decoder {
    /// `max_capacity` and `max_blocked` are what we advertised (`SETTINGS_QPACK_*`);
    /// `max_field_section` is our `SETTINGS_MAX_FIELD_SECTION_SIZE` (64 KiB when unset).
    pub fn new(max_capacity: u64, max_blocked: u64, max_field_section: Option<u64>) -> Self {
        Self {
            state: Mutex::new(State::default()),
            inserted: Notify::new(),
            output: Notify::new(),
            max_capacity,
            max_blocked,
            max_field_section: max_field_section.unwrap_or(64 * 1024),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .expect("decoder state is only mutated by non-panicking code")
    }

    /// Fails every blocked and future decode (the connection is gone).
    pub fn close(&self) {
        self.lock().closed = true;
        self.inserted.notify_waiters();
    }

    /// Queues a QPACK Stream Cancellation instruction (RFC 9204 §4.4.2) so the peer encoder
    /// releases dynamic-table references and blocked-stream slots held by `stream_id`.
    pub fn cancel_stream(&self, stream_id: u64) {
        let mut st = self.lock();
        if st.closed {
            return;
        }
        super::put_int(&mut st.out, 0x40, 6, stream_id);
        self.output.notify_one();
    }

    /// Applies bytes from the peer's encoder stream; partial instructions are kept for later.
    pub fn feed_encoder(&self, data: &[u8]) -> Result<(), DecodeError> {
        let mut st = self.lock();
        st.enc_buf.extend_from_slice(data);
        let buf = std::mem::take(&mut st.enc_buf);
        let mut pos = 0;
        let before = st.table.inserted;
        let res = loop {
            let start = pos;
            match self.instruction(&mut st, &buf, &mut pos) {
                Ok(Some(())) => {}
                Ok(None) => {
                    pos = start;
                    break Ok(());
                }
                Err(e) => break Err(e),
            }
        };
        st.enc_buf = buf[pos..].to_vec();
        if st.enc_buf.len() > 64 * 1024 {
            return Err(DecodeError::EncoderStream("instruction too long"));
        }
        if st.table.inserted > before {
            let inc = st.table.inserted - st.acked;
            if inc > 0 {
                let mut out = std::mem::take(&mut st.out);
                super::put_int(&mut out, 0x00, 6, inc);
                st.out = out;
                st.acked = st.table.inserted;
                self.output.notify_one();
            }
            drop(st);
            self.inserted.notify_waiters();
        }
        res
    }

    fn instruction(
        &self,
        st: &mut State,
        buf: &[u8],
        pos: &mut usize,
    ) -> Result<Option<()>, DecodeError> {
        let Some(&first) = buf.get(*pos) else {
            return Ok(None);
        };
        if first & 0x80 != 0 {
            // Insert with name reference.
            let is_static = first & 0x40 != 0;
            let idx = need!(int(buf, pos, 6));
            let (value, _) = need!(string(buf, pos, 7));
            let name = if is_static {
                static_table::STATIC_TABLE
                    .get(idx as usize)
                    .ok_or(DecodeError::EncoderStream("static index out of range"))?
                    .0
                    .to_vec()
            } else {
                let abs = st
                    .table
                    .inserted
                    .checked_sub(1 + idx)
                    .ok_or(DecodeError::EncoderStream("relative index out of range"))?;
                st.table
                    .get(abs)
                    .ok_or(DecodeError::EncoderStream("evicted entry"))?
                    .0
                    .clone()
            };
            st.table.insert(name, value)?;
        } else if first & 0x40 != 0 {
            // Insert with literal name.
            let (name, _) = need!(string(buf, pos, 5));
            let (value, _) = need!(string(buf, pos, 7));
            st.table.insert(name, value)?;
        } else if first & 0x20 != 0 {
            let cap = need!(int(buf, pos, 5));
            if cap > self.max_capacity {
                return Err(DecodeError::EncoderStream(
                    "capacity above the advertised maximum",
                ));
            }
            st.table.capacity = cap;
            st.table.evict_to(cap);
        } else {
            let idx = need!(int(buf, pos, 5));
            let abs = st
                .table
                .inserted
                .checked_sub(1 + idx)
                .ok_or(DecodeError::EncoderStream("duplicate index out of range"))?;
            let (n, v) = st
                .table
                .get(abs)
                .ok_or(DecodeError::EncoderStream("evicted entry"))?
                .clone();
            st.table.insert(n, v)?;
        }
        Ok(Some(()))
    }

    /// Decoder-stream bytes queued since the last call.
    pub fn take_output(&self) -> Vec<u8> {
        std::mem::take(&mut self.lock().out)
    }

    /// Resolves once output may be queued (a permit is stored when nobody waits).
    pub async fn output_ready(&self) {
        self.output.notified().await;
    }

    /// Decodes the field section of request/response stream `stream_id`, waiting while it
    /// references entries not inserted yet.
    pub async fn decode(
        &self,
        stream_id: u64,
        block: &[u8],
    ) -> Result<DecodedSection, DecodeError> {
        let mut pos = 0;
        let enc_ric =
            take_int(block, &mut pos, 8).ok_or(DecodeError::Decompression("truncated prefix"))?;
        let sign = *block
            .get(pos)
            .ok_or(DecodeError::Decompression("truncated prefix"))?
            & 0x80
            != 0;
        let delta =
            take_int(block, &mut pos, 7).ok_or(DecodeError::Decompression("truncated prefix"))?;
        let ric = {
            let st = self.lock();
            self.required_insert_count(enc_ric, st.table.inserted)?
        };
        let base = if sign {
            ric.checked_sub(delta + 1)
                .ok_or(DecodeError::Decompression("negative base"))?
        } else {
            ric.checked_add(delta)
                .ok_or(DecodeError::Decompression("base overflow"))?
        };
        struct CancelGuard<'a> {
            decoder: &'a Decoder,
            stream_id: u64,
            armed: bool,
        }
        impl Drop for CancelGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.decoder.cancel_stream(self.stream_id);
                }
            }
        }
        let mut cancel = CancelGuard {
            decoder: self,
            stream_id,
            armed: ric > 0,
        };
        if let Err(e) = self.wait_for(ric).await {
            cancel.armed = false;
            return Err(e);
        }
        let section = {
            let st = self.lock();
            self.lines(&st.table, block, pos, ric, base)
        };
        let section = match section {
            Ok(s) => s,
            Err(DecodeError::TooLarge) => return Err(DecodeError::TooLarge),
            Err(e) => {
                cancel.armed = false;
                return Err(e);
            }
        };
        cancel.armed = false;
        if ric > 0 {
            let mut st = self.lock();
            super::put_int(&mut st.out, 0x80, 7, stream_id);
            st.acked = st.acked.max(ric);
            self.output.notify_one();
        }
        Ok(section)
    }

    fn required_insert_count(&self, enc: u64, total_inserts: u64) -> Result<u64, DecodeError> {
        if enc == 0 {
            return Ok(0);
        }
        let max_entries = self.max_capacity / 32;
        let full_range = 2 * max_entries;
        if enc > full_range {
            return Err(DecodeError::Decompression(
                "required insert count out of range",
            ));
        }
        let max_value = total_inserts + max_entries;
        let max_wrapped = (max_value / full_range) * full_range;
        let mut ric = max_wrapped + enc - 1;
        if ric > max_value {
            if ric <= full_range {
                return Err(DecodeError::Decompression(
                    "required insert count out of range",
                ));
            }
            ric -= full_range;
        }
        if ric == 0 {
            return Err(DecodeError::Decompression("zero required insert count"));
        }
        Ok(ric)
    }

    async fn wait_for(&self, ric: u64) -> Result<(), DecodeError> {
        struct BlockedGuard<'a>(&'a Decoder);
        impl Drop for BlockedGuard<'_> {
            fn drop(&mut self) {
                let mut st = self.0.lock();
                st.blocked = st.blocked.saturating_sub(1);
            }
        }
        {
            let mut st = self.lock();
            if st.closed {
                return Err(DecodeError::Closed);
            }
            if st.table.inserted >= ric {
                return Ok(());
            }
            if st.blocked >= self.max_blocked {
                return Err(DecodeError::Decompression("too many blocked streams"));
            }
            st.blocked += 1;
        }
        let _guard = BlockedGuard(self);
        loop {
            let notified = self.inserted.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let st = self.lock();
                if st.closed {
                    return Err(DecodeError::Closed);
                }
                if st.table.inserted >= ric {
                    return Ok(());
                }
            }
            notified.await;
        }
    }

    fn lines(
        &self,
        table: &Table,
        block: &[u8],
        mut pos: usize,
        ric: u64,
        base: u64,
    ) -> Result<DecodedSection, DecodeError> {
        let mut out = DecodedSection::default();
        let mut size = 0u64;
        let dynamic = |abs: Option<u64>| -> Result<&(Vec<u8>, Vec<u8>), DecodeError> {
            let abs = abs
                .filter(|a| *a < ric)
                .ok_or(DecodeError::Decompression("dynamic index out of range"))?;
            table
                .get(abs)
                .ok_or(DecodeError::Decompression("evicted dynamic entry"))
        };
        let stat = |idx: u64| -> Result<&(&[u8], &[u8]), DecodeError> {
            static_table::STATIC_TABLE
                .get(idx as usize)
                .ok_or(DecodeError::Decompression("static index out of range"))
        };
        while pos < block.len() {
            let first = block[pos];
            let (name, value) = if first & 0x80 != 0 {
                let is_static = first & 0x40 != 0;
                let idx = field!(int(block, &mut pos, 6));
                if is_static {
                    let (n, v) = stat(idx)?;
                    (n.to_vec(), v.to_vec())
                } else {
                    dynamic(base.checked_sub(idx + 1))?.clone()
                }
            } else if first & 0x40 != 0 {
                let is_static = first & 0x10 != 0;
                let idx = field!(int(block, &mut pos, 4));
                let (value, h) = field!(string(block, &mut pos, 7));
                out.huffman |= h;
                let name = if is_static {
                    stat(idx)?.0.to_vec()
                } else {
                    dynamic(base.checked_sub(idx + 1))?.0.clone()
                };
                (name, value)
            } else if first & 0x20 != 0 {
                let (name, hn) = field!(string(block, &mut pos, 3));
                let (value, hv) = field!(string(block, &mut pos, 7));
                out.huffman |= hn || hv;
                (name, value)
            } else if first & 0x10 != 0 {
                let idx = field!(int(block, &mut pos, 4));
                dynamic(base.checked_add(idx))?.clone()
            } else {
                let idx = field!(int(block, &mut pos, 3));
                let (value, h) = field!(string(block, &mut pos, 7));
                out.huffman |= h;
                (dynamic(base.checked_add(idx))?.0.clone(), value)
            };
            size += entry_size(&name, &value);
            if size > self.max_field_section {
                return Err(DecodeError::TooLarge);
            }
            out.fields.push((name, value));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).expect("test hex")
    }

    fn pairs(s: &DecodedSection) -> Vec<(String, String)> {
        s.fields
            .iter()
            .map(|(n, v)| {
                (
                    String::from_utf8_lossy(n).into_owned(),
                    String::from_utf8_lossy(v).into_owned(),
                )
            })
            .collect()
    }

    fn p(n: &str, v: &str) -> (String, String) {
        (n.into(), v.into())
    }

    #[tokio::test]
    async fn rfc9204_appendix_b() {
        let d = Decoder::new(220, 100, None);
        // B.1: literal with static name reference, no dynamic table.
        let s = d
            .decode(0, &h("0000 510b 2f69 6e64 6578 2e68 746d 6c"))
            .await
            .expect("B.1");
        assert_eq!(pairs(&s), [p(":path", "/index.html")]);
        assert!(d.take_output().is_empty());

        // B.2: dynamic table inserts, post-base references.
        d.feed_encoder(&h(
            "3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d c1 0c2f 7361 6d70 6c65 2f70 6174 68",
        ))
        .expect("B.2 encoder");
        let s = d.decode(4, &h("0381 10 11")).await.expect("B.2 section");
        assert_eq!(
            pairs(&s),
            [
                p(":authority", "www.example.com"),
                p(":path", "/sample/path")
            ]
        );
        assert_eq!(d.take_output(), h("02 84"));

        // B.3: speculative insert.
        d.feed_encoder(&h(
            "4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565",
        ))
        .expect("B.3");
        assert_eq!(d.take_output(), h("01"));

        // B.4: duplicate, then a section mixing dynamic and static references.
        d.feed_encoder(&h("02")).expect("B.4 encoder");
        let s = d.decode(8, &h("0500 80 c1 81")).await.expect("B.4 section");
        assert_eq!(
            pairs(&s),
            [
                p(":authority", "www.example.com"),
                p(":path", "/"),
                p("custom-key", "custom-value")
            ]
        );
        assert_eq!(d.take_output(), h("01 88"));

        // B.5: insert with dynamic name reference evicts the oldest entry.
        d.feed_encoder(&h("810d 6375 7374 6f6d 2d76 616c 7565 32"))
            .expect("B.5");
        assert_eq!(d.take_output(), h("01"));
        let st = d.lock();
        assert_eq!(st.table.inserted, 5);
        assert_eq!(st.table.entries.len(), 4);
        assert_eq!(st.table.size, 215);
    }

    #[tokio::test]
    async fn blocked_section_waits_for_insert() {
        let d = std::sync::Arc::new(Decoder::new(220, 1, None));
        d.feed_encoder(&h("3fbd01")).expect("capacity");
        let d2 = d.clone();
        let waiter = tokio::spawn(async move { d2.decode(0, &h("0200 80")).await });
        tokio::task::yield_now().await;
        // A second blocked stream exceeds max_blocked = 1.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(
            d.decode(4, &h("0200 80")).await,
            Err(DecodeError::Decompression("too many blocked streams"))
        );
        d.feed_encoder(&h("c00f 7777 772e 6578 616d 706c 652e 636f 6d"))
            .expect("insert");
        let s = waiter.await.expect("join").expect("unblocked");
        assert_eq!(pairs(&s), [p(":authority", "www.example.com")]);
        // Closing fails blocked decodes.
        let d3 = d.clone();
        let w = tokio::spawn(async move { d3.decode(8, &h("0300 80")).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        d.close();
        assert_eq!(w.await.expect("join"), Err(DecodeError::Closed));
    }

    #[tokio::test]
    async fn cancelling_wait_for_releases_blocked_slot() {
        let d = std::sync::Arc::new(Decoder::new(220, 1, None));
        d.feed_encoder(&h("3fbd01")).expect("capacity");
        // Drop a blocked decode future before the encoder insert arrives.
        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            d.decode(0, &h("0200 80")),
        )
        .await;
        assert!(timed_out.is_err());
        // The single blocked slot must be freed so another decode can wait and succeed.
        let d2 = d.clone();
        let waiter = tokio::spawn(async move { d2.decode(4, &h("0200 80")).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        d.feed_encoder(&h("c00f 7777 772e 6578 616d 706c 652e 636f 6d"))
            .expect("insert");
        let s = waiter.await.expect("join").expect("unblocked after cancel");
        assert_eq!(pairs(&s), [p(":authority", "www.example.com")]);
    }

    #[tokio::test]
    async fn cancel_stream_encodes_and_notifies_and_skips_when_closed() {
        let d = Decoder::new(220, 10, None);
        d.cancel_stream(0);
        d.cancel_stream(4);
        d.cancel_stream(62);
        d.cancel_stream(63);
        d.cancel_stream(64);
        // 6-bit prefix with flags 0x40: 0->0x40, 4->0x44, 62->0x7e, 63->[0x7f,0x00], 64->[0x7f,0x01]
        assert_eq!(
            d.take_output(),
            vec![0x40, 0x44, 0x7e, 0x7f, 0x00, 0x7f, 0x01]
        );

        let d2 = std::sync::Arc::new(Decoder::new(220, 10, None));
        let waiter = tokio::spawn({
            let d2 = d2.clone();
            async move {
                d2.output_ready().await;
                d2.take_output()
            }
        });
        tokio::task::yield_now().await;
        d2.cancel_stream(8);
        assert_eq!(waiter.await.expect("join"), vec![0x48]);

        d2.close();
        d2.cancel_stream(12);
        assert!(d2.take_output().is_empty());
    }

    #[tokio::test]
    async fn decode_cancel_while_blocked_emits_stream_cancellation() {
        let d = Decoder::new(220, 1, None);
        d.feed_encoder(&h("3fbd01")).expect("capacity");
        let _ = d.take_output();
        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            d.decode(4, &h("0200 80")),
        )
        .await;
        assert!(timed_out.is_err());
        assert_eq!(d.take_output(), h("44"));
    }

    #[tokio::test]
    async fn decode_too_large_emits_stream_cancellation_when_ric_nonzero() {
        // Entry `:authority: www.example.com` has size 10 + 15 + 32 = 57 > max_field_section (40).
        let d = Decoder::new(220, 10, Some(40));
        d.feed_encoder(&h("3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d"))
            .expect("insert");
        let _ = d.take_output(); // drain Insert Count Increment

        assert_eq!(d.decode(4, &h("0200 80")).await, Err(DecodeError::TooLarge));
        // Must emit Stream Cancellation (0x44), NOT Section Ack (0x84).
        assert_eq!(d.take_output(), h("44"));

        // With ric == 0 (static-only section), TooLarge does not emit Stream Cancellation.
        assert_eq!(
            d.decode(8, &h("0000 510b 2f69 6e64 6578 2e68 746d 6c"))
                .await,
            Err(DecodeError::TooLarge)
        );
        assert!(d.take_output().is_empty());
    }

    #[tokio::test]
    async fn decode_connection_errors_and_ack_do_not_emit_stream_cancellation() {
        let d = std::sync::Arc::new(Decoder::new(220, 1, None));
        d.feed_encoder(&h("3fbd01")).expect("capacity");
        let _ = d.take_output();

        // Fill the single blocked slot on stream 0.
        let d2 = d.clone();
        let waiter = tokio::spawn(async move { d2.decode(0, &h("0200 80")).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Second blocked stream hits connection-level Decompression error -> no cancellation.
        assert_eq!(
            d.decode(4, &h("0200 80")).await,
            Err(DecodeError::Decompression("too many blocked streams"))
        );
        assert!(d.take_output().is_empty());

        // Insert entry -> stream 0 succeeds with Section Ack (0x80) and no Stream Cancellation.
        d.feed_encoder(&h("c00f 7777 772e 6578 616d 706c 652e 636f 6d"))
            .expect("insert");
        waiter.await.expect("join").expect("decoded");
        assert_eq!(d.take_output(), h("01 80"));

        // Invalid dynamic index (ric=1, base=1, idx=1 -> abs underflow) -> connection error, no cancel.
        assert!(matches!(
            d.decode(8, &h("0200 81")).await,
            Err(DecodeError::Decompression(_))
        ));
        assert!(d.take_output().is_empty());

        // Closed while blocked -> no Stream Cancellation.
        let d3 = d.clone();
        let blocked = tokio::spawn(async move { d3.decode(12, &h("0300 80")).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        d.close();
        assert_eq!(blocked.await.expect("join"), Err(DecodeError::Closed));
        assert!(d.take_output().is_empty());
    }
}
