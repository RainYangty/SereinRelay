//! Zero-dependency AMF0 (Action Message Format 0) value model and codec.
//!
//! AMF0 is the serialization format used by RTMP command messages
//! (`connect`, `publish`, `onStatus`, ...) and stream metadata
//! (`@setDataFrame` / `onMetaData`).

use bytes::{BufMut, Bytes, BytesMut};

/// Maximum nesting depth accepted by the decoder. Prevents stack overflow on
/// maliciously crafted payloads.
pub const MAX_AMF0_DEPTH: usize = 32;

/// Errors produced while decoding AMF0 data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Amf0Error {
    /// Input ended unexpectedly.
    #[error("unexpected end of AMF0 input")]
    UnexpectedEof,
    /// Unknown/unsupported type marker was encountered.
    #[error("unsupported AMF0 marker 0x{0:02X}")]
    UnsupportedMarker(u8),
    /// Nesting depth exceeded [`MAX_AMF0_DEPTH`].
    #[error("AMF0 nesting depth exceeds maximum of {0}")]
    MaxDepthExceeded(usize),
    /// A string was not valid UTF-8.
    #[error("invalid UTF-8 in AMF0 string")]
    InvalidUtf8,
    /// An object-end marker appeared outside an object.
    #[error("unexpected AMF0 object-end marker")]
    UnexpectedObjectEnd,
}

/// An AMF0 value.
#[derive(Debug, Clone, PartialEq)]
pub enum Amf0Value {
    Number(f64),
    Boolean(bool),
    String(String),
    Object(Vec<(String, Amf0Value)>),
    Null,
    Undefined,
    EcmaArray(Vec<(String, Amf0Value)>),
    StrictArray(Vec<Amf0Value>),
}

impl Amf0Value {
    /// Return the number value if this is [`Amf0Value::Number`].
    pub fn as_number(&self) -> Option<f64> {
        match self {
            Amf0Value::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// Return the string slice if this is [`Amf0Value::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Amf0Value::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Return the boolean value if this is [`Amf0Value::Boolean`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Amf0Value::Boolean(b) => Some(*b),
            _ => None,
        }
    }

    /// Return the property list if this is an [`Amf0Value::Object`] or
    /// [`Amf0Value::EcmaArray`].
    pub fn as_object(&self) -> Option<&[(String, Amf0Value)]> {
        match self {
            Amf0Value::Object(props) | Amf0Value::EcmaArray(props) => Some(props.as_slice()),
            _ => None,
        }
    }

    /// Look up a property by key on an [`Amf0Value::Object`] or
    /// [`Amf0Value::EcmaArray`].
    pub fn get_prop(&self, key: &str) -> Option<&Amf0Value> {
        self.as_object()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

/// Encode a slice of AMF0 values into a single buffer.
pub fn encode_amf0(values: &[Amf0Value]) -> Bytes {
    let mut buf = BytesMut::new();
    for value in values {
        encode_value(&mut buf, value);
    }
    buf.freeze()
}

/// Encode one AMF0 value, appending its wire representation to `buf`.
pub fn encode_value(buf: &mut BytesMut, val: &Amf0Value) {
    match val {
        Amf0Value::Number(n) => {
            buf.put_u8(0x00);
            buf.put_f64(*n);
        }
        Amf0Value::Boolean(b) => {
            buf.put_u8(0x01);
            buf.put_u8(u8::from(*b));
        }
        Amf0Value::String(s) => {
            let bytes = s.as_bytes();
            if bytes.len() <= u16::MAX as usize {
                buf.put_u8(0x02);
                buf.put_u16(bytes.len() as u16);
            } else {
                buf.put_u8(0x0C);
                buf.put_u32(bytes.len() as u32);
            }
            buf.put_slice(bytes);
        }
        Amf0Value::Object(props) => {
            buf.put_u8(0x03);
            encode_properties(buf, props);
        }
        Amf0Value::Null => buf.put_u8(0x05),
        Amf0Value::Undefined => buf.put_u8(0x06),
        Amf0Value::EcmaArray(props) => {
            buf.put_u8(0x08);
            buf.put_u32(props.len() as u32);
            encode_properties(buf, props);
        }
        Amf0Value::StrictArray(items) => {
            buf.put_u8(0x0A);
            buf.put_u32(items.len() as u32);
            for item in items {
                encode_value(buf, item);
            }
        }
    }
}

fn encode_properties(buf: &mut BytesMut, props: &[(String, Amf0Value)]) {
    for (key, value) in props {
        let key_bytes = key.as_bytes();
        let key_len = key_bytes.len().min(u16::MAX as usize);
        buf.put_u16(key_len as u16);
        buf.put_slice(&key_bytes[..key_len]);
        encode_value(buf, value);
    }
    // Object end marker: empty key followed by the object-end type marker.
    buf.put_u16(0);
    buf.put_u8(0x09);
}

/// Decode all consecutive AMF0 values from `data`.
pub fn decode_amf0(data: &[u8]) -> Result<Vec<Amf0Value>, Amf0Error> {
    let mut decoder = Decoder { data, pos: 0 };
    let mut values = Vec::new();
    while decoder.pos < decoder.data.len() {
        values.push(decoder.read_value(0)?);
    }
    Ok(values)
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, Amf0Error> {
        if self.remaining() < 1 {
            return Err(Amf0Error::UnexpectedEof);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn peek_u8(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_u16_be(&mut self) -> Result<u16, Amf0Error> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32_be(&mut self) -> Result<u32, Amf0Error> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_f64_be(&mut self) -> Result<f64, Amf0Error> {
        let bytes = self.read_bytes(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        Ok(f64::from_be_bytes(arr))
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], Amf0Error> {
        if self.remaining() < n {
            return Err(Amf0Error::UnexpectedEof);
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_utf8(&mut self, len: usize) -> Result<String, Amf0Error> {
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(|s| s.to_string())
            .map_err(|_| Amf0Error::InvalidUtf8)
    }

    fn read_properties(&mut self, depth: usize) -> Result<Vec<(String, Amf0Value)>, Amf0Error> {
        let mut props = Vec::new();
        loop {
            let key_len = self.read_u16_be()? as usize;
            if key_len == 0 && self.peek_u8() == Some(0x09) {
                self.pos += 1;
                break;
            }
            let key = self.read_utf8(key_len)?;
            let value = self.read_value(depth + 1)?;
            props.push((key, value));
        }
        Ok(props)
    }

    fn read_value(&mut self, depth: usize) -> Result<Amf0Value, Amf0Error> {
        if depth > MAX_AMF0_DEPTH {
            return Err(Amf0Error::MaxDepthExceeded(MAX_AMF0_DEPTH));
        }
        let marker = self.read_u8()?;
        match marker {
            0x00 => Ok(Amf0Value::Number(self.read_f64_be()?)),
            0x01 => Ok(Amf0Value::Boolean(self.read_u8()? != 0)),
            0x02 => {
                let len = self.read_u16_be()? as usize;
                Ok(Amf0Value::String(self.read_utf8(len)?))
            }
            0x03 => Ok(Amf0Value::Object(self.read_properties(depth)?)),
            0x05 => Ok(Amf0Value::Null),
            0x06 => Ok(Amf0Value::Undefined),
            0x07 => {
                // Reference: 2-byte index into previously seen complex objects.
                let _index = self.read_u16_be()?;
                Ok(Amf0Value::Undefined)
            }
            0x08 => {
                // ECMA array: the 4-byte count is advisory; entries are
                // terminated by the standard object-end marker.
                let _count = self.read_u32_be()?;
                Ok(Amf0Value::EcmaArray(self.read_properties(depth)?))
            }
            0x09 => Err(Amf0Error::UnexpectedObjectEnd),
            0x0A => {
                let count = self.read_u32_be()? as usize;
                let mut items = Vec::with_capacity(count.min(1024));
                for _ in 0..count {
                    items.push(self.read_value(depth + 1)?);
                }
                Ok(Amf0Value::StrictArray(items))
            }
            0x0B => {
                // Date: 8-byte millisecond double + 2-byte timezone.
                let millis = self.read_f64_be()?;
                let _timezone = self.read_bytes(2)?;
                Ok(Amf0Value::Number(millis))
            }
            0x0C => {
                let len = self.read_u32_be()? as usize;
                Ok(Amf0Value::String(self.read_utf8(len)?))
            }
            0x0D => Ok(Amf0Value::Undefined),
            0x0F => {
                // XML document (treated as a string).
                let len = self.read_u32_be()? as usize;
                Ok(Amf0Value::String(self.read_utf8(len)?))
            }
            0x10 => {
                // Typed object: u16 class name followed by an object body.
                let class_len = self.read_u16_be()? as usize;
                let _class_name = self.read_utf8(class_len)?;
                Ok(Amf0Value::Object(self.read_properties(depth)?))
            }
            other => Err(Amf0Error::UnsupportedMarker(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Amf0Value {
        Amf0Value::String(v.to_string())
    }

    fn obj(props: Vec<(&str, Amf0Value)>) -> Amf0Value {
        Amf0Value::Object(
            props
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    fn ecma(props: Vec<(&str, Amf0Value)>) -> Amf0Value {
        Amf0Value::EcmaArray(
            props
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    #[test]
    fn round_trip_primitives_and_nested() {
        let values = vec![
            Amf0Value::Number(1.5),
            Amf0Value::Number(-42.0),
            Amf0Value::Boolean(true),
            Amf0Value::Boolean(false),
            s("hello"),
            Amf0Value::Null,
            Amf0Value::Undefined,
            Amf0Value::StrictArray(vec![
                Amf0Value::Number(1.0),
                s("two"),
                obj(vec![("k", Amf0Value::Boolean(true))]),
            ]),
            obj(vec![
                ("a", Amf0Value::Number(1.0)),
                ("b", ecma(vec![("x", s("y"))])),
            ]),
        ];
        let encoded = encode_amf0(&values);
        let decoded = decode_amf0(&encoded).unwrap();
        assert_eq!(values, decoded);
    }

    #[test]
    fn round_trip_connect_command() {
        let connect = vec![
            s("connect"),
            Amf0Value::Number(1.0),
            obj(vec![
                ("app", s("live")),
                ("type", s("nonprivate")),
                ("flashVer", s("FMLE/3.0 (compatible; FMSc/1.0)")),
                ("tcUrl", s("rtmp://127.0.0.1:1935/live")),
                ("fpad", Amf0Value::Boolean(false)),
                ("capabilities", Amf0Value::Number(15.0)),
                ("audioCodecs", Amf0Value::Number(3191.0)),
                ("videoCodecs", Amf0Value::Number(252.0)),
                ("videoFunction", Amf0Value::Number(1.0)),
                ("pageUrl", s("")),
                ("objectEncoding", Amf0Value::Number(0.0)),
            ]),
        ];
        let decoded = decode_amf0(&encode_amf0(&connect)).unwrap();
        assert_eq!(connect, decoded);
        assert_eq!(decoded[0].as_str(), Some("connect"));
        assert_eq!(decoded[1].as_number(), Some(1.0));
        let info = &decoded[2];
        assert_eq!(info.get_prop("app").and_then(Amf0Value::as_str), Some("live"));
        assert_eq!(
            info.get_prop("tcUrl").and_then(Amf0Value::as_str),
            Some("rtmp://127.0.0.1:1935/live")
        );
        assert_eq!(
            info.get_prop("fpad").and_then(Amf0Value::as_bool),
            Some(false)
        );
    }

    #[test]
    fn round_trip_obs_publish_sequence() {
        // releaseStream / FCPublish
        for name in ["releaseStream", "FCPublish"] {
            let msg = vec![s(name), Amf0Value::Null, s("stream-key-123")];
            let decoded = decode_amf0(&encode_amf0(&msg)).unwrap();
            assert_eq!(msg, decoded);
        }
        // createStream
        let create = vec![s("createStream"), Amf0Value::Number(2.0), Amf0Value::Null];
        assert_eq!(create, decode_amf0(&encode_amf0(&create)).unwrap());
        // publish
        let publish = vec![s("publish"), Amf0Value::Number(3.0), Amf0Value::Null, s("stream-key"), s("live")];
        let decoded = decode_amf0(&encode_amf0(&publish)).unwrap();
        assert_eq!(publish, decoded);
        assert_eq!(decoded[3].as_str(), Some("stream-key"));
        assert_eq!(decoded[4].as_str(), Some("live"));
        // onStatus
        let on_status = vec![
            s("onStatus"),
            Amf0Value::Number(0.0),
            Amf0Value::Null,
            obj(vec![
                ("level", s("status")),
                ("code", s("NetStream.Publish.Start")),
                ("description", s("Start publishing")),
            ]),
        ];
        let decoded = decode_amf0(&encode_amf0(&on_status)).unwrap();
        assert_eq!(on_status, decoded);
        assert_eq!(
            decoded[3].get_prop("code").and_then(Amf0Value::as_str),
            Some("NetStream.Publish.Start")
        );
    }

    #[test]
    fn round_trip_set_data_frame_metadata_ecma_array() {
        let metadata = vec![
            s("@setDataFrame"),
            s("onMetaData"),
            ecma(vec![
                ("width", Amf0Value::Number(1920.0)),
                ("height", Amf0Value::Number(1080.0)),
                ("videocodecid", Amf0Value::Number(7.0)),
                ("audiocodecid", Amf0Value::Number(10.0)),
                ("framerate", Amf0Value::Number(30.0)),
                ("encoder", s("OBS Studio")),
            ]),
        ];
        let encoded = encode_amf0(&metadata);
        let decoded = decode_amf0(&encoded).unwrap();
        assert_eq!(metadata, decoded);
        let ecma_val = &decoded[2];
        assert!(matches!(ecma_val, Amf0Value::EcmaArray(_)));
        assert_eq!(
            ecma_val.get_prop("width").and_then(Amf0Value::as_number),
            Some(1920.0)
        );
        assert_eq!(
            ecma_val.get_prop("encoder").and_then(Amf0Value::as_str),
            Some("OBS Studio")
        );
        assert!(ecma_val.as_object().is_some());
    }

    #[test]
    fn decodes_long_string_unsupported_date_and_reference() {
        // LongString (0x0C): u32 length + UTF-8 bytes.
        let mut data = vec![0x0C, 0, 0, 0, 5];
        data.extend_from_slice(b"hello");
        let decoded = decode_amf0(&data).unwrap();
        assert_eq!(decoded, vec![s("hello")]);

        // Unsupported marker (0x0D) -> Undefined.
        let decoded = decode_amf0(&[0x0D]).unwrap();
        assert_eq!(decoded, vec![Amf0Value::Undefined]);

        // Date (0x0B): 8-byte f64 + 2-byte timezone.
        let mut data = vec![0x0B];
        data.extend_from_slice(&1234.5f64.to_be_bytes());
        data.extend_from_slice(&[0xFF, 0x00]);
        let decoded = decode_amf0(&data).unwrap();
        assert_eq!(decoded, vec![Amf0Value::Number(1234.5)]);

        // Reference (0x07): u16 index.
        let decoded = decode_amf0(&[0x07, 0x00, 0x01]).unwrap();
        assert_eq!(decoded, vec![Amf0Value::Undefined]);

        // XMLDocument (0x0F) and TypedObject (0x10).
        let mut xml = vec![0x0F, 0, 0, 0, 2];
        xml.extend_from_slice(b"<a");
        assert_eq!(decode_amf0(&xml).unwrap(), vec![s("<a")]);

        let mut typed = vec![0x10, 0, 3];
        typed.extend_from_slice(b"Cls");
        typed.extend_from_slice(&[0, 1, b'k', 0x01, 0x01, 0, 0, 0x09]);
        let decoded = decode_amf0(&typed).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(
            decoded[0].get_prop("k").and_then(Amf0Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn encode_long_string_round_trip() {
        let text = "a".repeat(70_000);
        let values = vec![Amf0Value::String(text.clone())];
        let encoded = encode_amf0(&values);
        assert_eq!(encoded[0], 0x0C);
        let decoded = decode_amf0(&encoded).unwrap();
        assert_eq!(decoded[0].as_str(), Some(text.as_str()));
    }

    #[test]
    fn depth_limit_is_enforced() {
        // 40 nested strict arrays of length 1, terminated by Null.
        let mut data = Vec::new();
        for _ in 0..40 {
            data.extend_from_slice(&[0x0A, 0, 0, 0, 1]);
        }
        data.push(0x05);
        let err = decode_amf0(&data).unwrap_err();
        assert_eq!(err, Amf0Error::MaxDepthExceeded(MAX_AMF0_DEPTH));
    }

    #[test]
    fn decoder_errors_on_truncated_and_bad_markers() {
        assert_eq!(decode_amf0(&[]).unwrap(), Vec::<Amf0Value>::new());
        assert_eq!(decode_amf0(&[0x00, 0x00]).unwrap_err(), Amf0Error::UnexpectedEof);
        assert_eq!(
            decode_amf0(&[0x02, 0x00, 0x05, b'a']).unwrap_err(),
            Amf0Error::UnexpectedEof
        );
        assert_eq!(
            decode_amf0(&[0x02, 0x00, 0x01, 0xFF]).unwrap_err(),
            Amf0Error::InvalidUtf8
        );
        assert_eq!(
            decode_amf0(&[0x09]).unwrap_err(),
            Amf0Error::UnexpectedObjectEnd
        );
        assert_eq!(
            decode_amf0(&[0x42]).unwrap_err(),
            Amf0Error::UnsupportedMarker(0x42)
        );
        // Unterminated object.
        assert_eq!(
            decode_amf0(&[0x03, 0x00, 0x01, b'k', 0x05]).unwrap_err(),
            Amf0Error::UnexpectedEof
        );
    }
}
