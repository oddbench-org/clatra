//! Canonical CBOR: every structure is an array with a fixed field order, so
//! there is exactly one valid encoding. Reading rejects any other one.
//!
//! Only what the format uses: unsigned integers, byte strings, text, arrays,
//! booleans and null.

use crate::types::FormatError;

const UINT: u8 = 0;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;

const FALSE: u8 = 0xf4;
const TRUE: u8 = 0xf5;
const NULL: u8 = 0xf6;

/// Reads the expected items one after the other and stops at the first byte
/// that does not fit. Strings are borrowed and nothing is reserved, so a
/// length is only believed as far as there are bytes behind it.
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { rest: bytes }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], FormatError> {
        let (taken, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or(FormatError::Malformed)?;
        self.rest = rest;
        Ok(taken)
    }

    /// The number at the start of an item of the kind `major`, in its shortest
    /// form.
    fn head(&mut self, major: u8) -> Result<u64, FormatError> {
        let first = self.take(1)?[0];
        if first >> 5 != major {
            return Err(FormatError::Malformed);
        }
        let (len, least) = match first & 0x1f {
            small @ 0..24 => return Ok(small.into()),
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            _ => return Err(FormatError::Malformed),
        };
        let number = self.take(len)?;
        let number = number.iter().fold(0, |n, b| n << 8 | u64::from(*b));
        if number < least {
            return Err(FormatError::Malformed);
        }
        Ok(number)
    }

    fn string(&mut self, major: u8) -> Result<&'a [u8], FormatError> {
        let len = self.head(major)?;
        self.take(len.try_into().map_err(|_| FormatError::Malformed)?)
    }

    /// The number of items, which follow. Never more than there are bytes
    /// left. An item can take more memory than its bytes: check it before
    /// keeping it, and do not reserve room for all of them.
    pub(crate) fn array(&mut self) -> Result<usize, FormatError> {
        let len = self.head(ARRAY)?;
        let len = usize::try_from(len).map_err(|_| FormatError::Malformed)?;
        if len > self.rest.len() {
            return Err(FormatError::Malformed);
        }
        Ok(len)
    }

    pub(crate) fn array_of(&mut self, len: usize) -> Result<(), FormatError> {
        if self.array()? != len {
            return Err(FormatError::Malformed);
        }
        Ok(())
    }

    pub(crate) fn uint<T: TryFrom<u64>>(&mut self) -> Result<T, FormatError> {
        T::try_from(self.head(UINT)?).map_err(|_| FormatError::Malformed)
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], FormatError> {
        self.string(BYTES)
    }

    pub(crate) fn fixed<const N: usize>(&mut self) -> Result<&'a [u8; N], FormatError> {
        self.bytes()?.try_into().map_err(|_| FormatError::Malformed)
    }

    pub(crate) fn text(&mut self) -> Result<&'a str, FormatError> {
        std::str::from_utf8(self.string(TEXT)?).map_err(|_| FormatError::Malformed)
    }

    pub(crate) fn boolean(&mut self) -> Result<bool, FormatError> {
        match self.take(1)?[0] {
            FALSE => Ok(false),
            TRUE => Ok(true),
            _ => Err(FormatError::Malformed),
        }
    }

    /// `None` for null, otherwise what `read` returns.
    pub(crate) fn optional<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, FormatError>,
    ) -> Result<Option<T>, FormatError> {
        if self.rest.first() == Some(&NULL) {
            self.take(1)?;
            return Ok(None);
        }
        read(self).map(Some)
    }

    /// The number of bytes not read yet.
    pub(crate) fn left(&self) -> usize {
        self.rest.len()
    }

    /// Fails if anything is left unread.
    pub(crate) fn end(self) -> Result<(), FormatError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(FormatError::Malformed)
        }
    }
}

/// Writes items one after the other. Its buffer is not wiped, so secret keys and
/// passwords must never come here unless they are encrypted. The ids of
/// directories, which the provider must not learn, do come here in clear, for
/// the local state of the device.
#[derive(Debug, Default)]
pub(crate) struct Writer(Vec<u8>);

/// The length of the head of an array of `number` items, or of a string of
/// `number` bytes.
pub(crate) fn head_len(number: usize) -> usize {
    Writer::default().array(number).0.len()
}

impl Writer {
    /// Writes behind `text`, as signatures need it with their label.
    pub(crate) fn after(text: &str) -> Writer {
        Writer(text.into())
    }

    fn head(&mut self, major: u8, number: u64) -> &mut Self {
        let (code, len) = match number {
            0..24 => (number as u8, 0),
            24..=0xff => (24, 1),
            0x100..=0xffff => (25, 2),
            0x1_0000..=0xffff_ffff => (26, 4),
            _ => (27, 8),
        };
        self.0.push(major << 5 | code);
        self.0.extend(&number.to_be_bytes()[8 - len..]);
        self
    }

    /// `len` items have to follow.
    pub(crate) fn array(&mut self, len: usize) -> &mut Self {
        self.head(ARRAY, len as u64)
    }

    /// An array of all `items`, each written by `write`.
    pub(crate) fn list<T>(
        &mut self,
        items: impl Iterator<Item = T>,
        write: impl Fn(&mut Self, T) -> &mut Self,
    ) -> &mut Self {
        // Counted first, and a filter must not run twice for that.
        let items: Vec<T> = items.collect();
        self.array(items.len());
        for item in items {
            write(self, item);
        }
        self
    }

    pub(crate) fn uint(&mut self, number: impl Into<u64>) -> &mut Self {
        self.head(UINT, number.into())
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.head(BYTES, bytes.len() as u64).0.extend(bytes);
        self
    }

    pub(crate) fn text(&mut self, text: &str) -> &mut Self {
        self.head(TEXT, text.len() as u64).0.extend(text.as_bytes());
        self
    }

    pub(crate) fn boolean(&mut self, value: bool) -> &mut Self {
        self.0.push(if value { TRUE } else { FALSE });
        self
    }

    pub(crate) fn null(&mut self) -> &mut Self {
        self.0.push(NULL);
        self
    }

    /// Null for `None`.
    pub(crate) fn optional<T>(
        &mut self,
        value: Option<T>,
        write: impl FnOnce(&mut Self, T) -> &mut Self,
    ) -> &mut Self {
        match value {
            Some(value) => write(self, value),
            None => self.null(),
        }
    }

    pub(crate) fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

#[cfg(test)]
mod tests {
    use ciborium::Value;
    use proptest::{prelude::*, sample::Index};

    use super::*;

    const MALFORMED: FormatError = FormatError::Malformed;

    fn write(w: &mut Writer, value: &Value) {
        match value {
            Value::Integer(n) => w.uint(u64::try_from(*n).unwrap()),
            Value::Bytes(b) => w.bytes(b),
            Value::Text(t) => w.text(t),
            Value::Bool(b) => w.boolean(*b),
            Value::Null => w.null(),
            Value::Array(items) => {
                w.array(items.len());
                items.iter().for_each(|item| write(w, item));
                w
            }
            _ => unreachable!("not used by the format"),
        };
    }

    /// Reads whatever comes, as no decoder does.
    fn read(r: &mut Reader) -> Result<Value, FormatError> {
        let first = *r.rest.first().ok_or(MALFORMED)?;
        match first >> 5 {
            UINT => r.uint::<u64>().map(Value::from),
            BYTES => r.bytes().map(|b| Value::Bytes(b.to_vec())),
            TEXT => r.text().map(|t| Value::Text(t.into())),
            ARRAY => {
                let len = r.array()?;
                (0..len)
                    .map(|_| read(r))
                    .collect::<Result<_, _>>()
                    .map(Value::Array)
            }
            _ => Ok(r
                .optional(Reader::boolean)?
                .map_or(Value::Null, Value::Bool)),
        }
    }

    fn read_all(bytes: &[u8]) -> Result<Value, FormatError> {
        let mut r = Reader::new(bytes);
        let value = read(&mut r)?;
        r.end()?;
        Ok(value)
    }

    fn by_ciborium(value: &Value) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes).unwrap();
        bytes
    }

    /// How decoding worked with `ciborium`: what is encoded again must give
    /// the same bytes. It takes more kinds than the format has.
    fn read_by_ciborium(bytes: &[u8]) -> Result<Value, FormatError> {
        fn is_used(value: &Value) -> bool {
            match value {
                Value::Integer(n) => u64::try_from(*n).is_ok(),
                Value::Bytes(_) | Value::Text(_) | Value::Bool(_) | Value::Null => true,
                Value::Array(items) => items.iter().all(is_used),
                _ => false,
            }
        }
        let value: Value = ciborium::from_reader(bytes).map_err(|_| MALFORMED)?;
        if by_ciborium(&value) != bytes || !is_used(&value) {
            return Err(MALFORMED);
        }
        Ok(value)
    }

    fn numbers() -> impl Strategy<Value = u64> {
        // As many short ones as long ones.
        (any::<u64>(), 0u32..64).prop_map(|(n, shift)| n >> shift)
    }

    fn values() -> impl Strategy<Value = Value> {
        let bytes = prop_oneof![
            9 => prop::collection::vec(any::<u8>(), 0..300),
            1 => prop::collection::vec(any::<u8>(), 65_530..65_540),
        ];
        let item = prop_oneof![
            numbers().prop_map(Value::from),
            bytes.prop_map(Value::Bytes),
            ".{0,80}".prop_map(Value::Text),
            any::<bool>().prop_map(Value::Bool),
            Just(Value::Null),
        ];
        item.prop_recursive(4, 60, 30, |item| {
            prop::collection::vec(item, 0..30).prop_map(Value::Array)
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn same_as_ciborium(value in values()) {
            let mut w = Writer::default();
            write(&mut w, &value);
            let bytes = w.finish();
            prop_assert_eq!(&bytes, &by_ciborium(&value));
            prop_assert_eq!(ciborium::from_reader::<Value, _>(&bytes[..]).unwrap(), value.clone());
            prop_assert_eq!(read_all(&bytes), Ok(value));
        }

        #[test]
        fn damaged_bytes_are_judged_as_by_ciborium(
            value in values(),
            changes in prop::collection::vec((any::<Index>(), 0u8..4, any::<u8>()), 1..4),
        ) {
            let mut bytes = by_ciborium(&value);
            for (at, kind, byte) in changes {
                if bytes.is_empty() {
                    break;
                }
                let at = at.index(bytes.len().min(40));
                match kind {
                    0 => bytes[at] = byte,
                    1 => bytes.truncate(at),
                    2 => bytes.insert(at, byte),
                    _ => drop(bytes.remove(at)),
                }
            }
            prop_assert_eq!(read_all(&bytes), read_by_ciborium(&bytes));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        #[test]
        fn any_bytes_are_judged_as_by_ciborium(bytes in prop::collection::vec(any::<u8>(), 0..12)) {
            prop_assert_eq!(read_all(&bytes), read_by_ciborium(&bytes));
        }
    }

    /// All beginnings of up to three bytes, followed by zeros or not.
    #[test]
    fn every_beginning_is_judged_as_by_ciborium() {
        let judge = |bytes: &[u8]| {
            assert_eq!(read_all(bytes), read_by_ciborium(bytes), "{bytes:02x?}");
        };
        for first in 0..=255 {
            judge(&[first]);
            for second in 0..=255 {
                judge(&[first, second]);
                for third in [0, 1, 0x17, 0x18, 0x80, 0xf4, 0xff] {
                    judge(&[first, second, third]);
                    judge(&[&[first, second, third][..], &[0; 6]].concat());
                }
            }
        }
    }

    #[test]
    fn longer_forms_are_malformed() {
        for number in [
            0,
            23,
            24,
            0xff,
            0x100,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            1 << 32,
        ] {
            for major in [UINT, BYTES, TEXT, ARRAY] {
                let mut w = Writer::default();
                let shortest = w.head(major, number).finish();
                assert_eq!(Reader::new(&shortest).head(major), Ok(number));
                for (code, len) in [(24, 1), (25, 2), (26, 4), (27, 8)] {
                    if len + 1 > shortest.len() {
                        let mut bytes = vec![major << 5 | code];
                        bytes.extend(&number.to_be_bytes()[8 - len..]);
                        assert_eq!(Reader::new(&bytes).head(major), Err(MALFORMED));
                    }
                }
            }
        }
    }

    /// What every function that reads one item says about `bytes`.
    fn refused_by_all(bytes: &[u8]) {
        let r = || Reader::new(bytes);
        assert_eq!(r().array(), Err(MALFORMED), "{bytes:02x?}");
        assert_eq!(r().uint::<u64>(), Err(MALFORMED), "{bytes:02x?}");
        assert_eq!(r().bytes(), Err(MALFORMED), "{bytes:02x?}");
        assert_eq!(r().text(), Err(MALFORMED), "{bytes:02x?}");
        assert_eq!(r().boolean(), Err(MALFORMED), "{bytes:02x?}");
        assert_eq!(r().optional(Reader::bytes), Err(MALFORMED), "{bytes:02x?}");
    }

    #[test]
    fn what_the_format_does_not_use_is_malformed() {
        refused_by_all(&[]);
        // Indefinite lengths, with their end.
        refused_by_all(&[0x5f, 0x41, 0, 0xff]);
        refused_by_all(&[0x7f, 0x61, b'a', 0xff]);
        refused_by_all(&[0x9f, 0, 0xff]);
        refused_by_all(&[0xff]);
        // Reserved lengths.
        for major in 0..8 {
            for code in 28..31 {
                refused_by_all(&[&[major << 5 | code][..], &[0; 40]].concat());
            }
        }
        // A negative number, a map, tags (a date, a large number), floats of
        // three lengths, undefined, other simple values, `true` in two bytes.
        refused_by_all(&[0x20]);
        refused_by_all(&[0xa1, 0, 0]);
        refused_by_all(&[0xc1, 0]);
        refused_by_all(&[0xc2, 0x41, 1]);
        refused_by_all(&[0xf9, 0x3c, 0]);
        refused_by_all(&[0xfa, 0x3f, 0x80, 0, 0]);
        refused_by_all(&[0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0]);
        refused_by_all(&[0xf7]);
        refused_by_all(&[0xe0]);
        refused_by_all(&[0xf8, 0x15]);
        refused_by_all(&[0xf8, 0xff]);
    }

    #[test]
    fn lengths_are_not_believed() {
        for head in [
            &[0x1a, 0xff, 0xff, 0xff, 0xff][..],
            &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0],
            &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ] {
            for major in [BYTES, TEXT, ARRAY] {
                let mut bytes = [head, &[0; 91]].concat();
                bytes[0] |= major << 5;
                refused_by_all(&bytes);
            }
        }
        // One more than there is.
        refused_by_all(&[0x43, 1, 2]);
        refused_by_all(&[0x63, b'a', b'b']);
        refused_by_all(&[0x83, 1, 2]);
        assert_eq!(Reader::new(&[0x82, 1, 2]).array(), Ok(2));
    }

    #[test]
    fn deep_arrays_are_malformed() {
        let mut r = Reader::new(&[0x81; 10_000]);
        for _ in 1..10_000 {
            assert_eq!(r.array_of(1), Ok(()));
        }
        // The last one has nothing in it.
        assert_eq!(r.array_of(1), Err(MALFORMED));
    }

    #[test]
    fn trailing_bytes_missing_items_and_wrong_sizes_are_malformed() {
        let mut r = Reader::new(&[0x81, 0x01, 0x00]);
        assert_eq!(r.array_of(1), Ok(()));
        assert_eq!(r.uint(), Ok(1u8));
        assert_eq!(r.end(), Err(MALFORMED));

        let mut r = Reader::new(&[0x81, 0x01]);
        assert_eq!(r.array_of(1), Ok(()));
        assert_eq!(r.uint(), Ok(1u8));
        assert_eq!(r.uint::<u8>(), Err(MALFORMED));
        assert_eq!(r.end(), Ok(()));

        assert_eq!(Reader::new(&[0x82, 1, 1]).array_of(1), Err(MALFORMED));
        assert_eq!(Reader::new(&[0x19, 1, 0]).uint::<u8>(), Err(MALFORMED));
        assert_eq!(Reader::new(&[0x42, 1, 2]).fixed(), Ok(&[1, 2]));
        assert_eq!(Reader::new(&[0x42, 1, 2]).fixed::<3>(), Err(MALFORMED));
        assert_eq!(Reader::new(&[0x62, 0xc3, 0x28]).text(), Err(MALFORMED));
    }
}
