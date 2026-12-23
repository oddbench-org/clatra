//! Canonical CBOR: every structure is an array with a fixed field order, so
//! there is exactly one valid encoding. Decoding rejects any other one.

use ciborium::Value;

use crate::types::FormatError;

pub(crate) fn encode(fields: Vec<Value>) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Array(fields), &mut out).expect("writing to memory");
    out
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Fields, FormatError> {
    let value: Value = ciborium::from_reader(bytes).map_err(|_| FormatError::Malformed)?;
    let fields = value.into_array().map_err(|_| FormatError::Malformed)?;
    if encode(fields.clone()) != bytes {
        return Err(FormatError::Malformed);
    }
    Ok(Fields(fields.into_iter()))
}

pub(crate) fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// A list of hashes is one byte string. The caller has them in order.
pub(crate) fn hashes(list: &[[u8; 32]]) -> Value {
    Value::Bytes(list.concat())
}

/// In ascending order, none twice.
fn split_hashes(bytes: &[u8]) -> Result<Vec<[u8; 32]>, FormatError> {
    let (list, rest) = bytes.as_chunks::<32>();
    if !rest.is_empty() || !list.is_sorted_by(|a, b| a < b) {
        return Err(FormatError::Malformed);
    }
    Ok(list.to_vec())
}

/// Reads array items in order.
#[derive(Debug)]
pub(crate) struct Fields(std::vec::IntoIter<Value>);

impl Fields {
    fn next(&mut self) -> Result<Value, FormatError> {
        self.0.next().ok_or(FormatError::Malformed)
    }

    pub(crate) fn int<T: TryFrom<i128>>(&mut self) -> Result<T, FormatError> {
        let value = self.next()?.into_integer();
        let value = i128::from(value.map_err(|_| FormatError::Malformed)?);
        T::try_from(value).map_err(|_| FormatError::Malformed)
    }

    pub(crate) fn bool(&mut self) -> Result<bool, FormatError> {
        self.next()?.into_bool().map_err(|_| FormatError::Malformed)
    }

    pub(crate) fn bytes(&mut self) -> Result<Vec<u8>, FormatError> {
        self.next()?
            .into_bytes()
            .map_err(|_| FormatError::Malformed)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        self.bytes()?.try_into().map_err(|_| FormatError::Malformed)
    }

    pub(crate) fn optional_bytes(&mut self) -> Result<Option<Vec<u8>>, FormatError> {
        match self.next()? {
            Value::Null => Ok(None),
            Value::Bytes(b) => Ok(Some(b)),
            _ => Err(FormatError::Malformed),
        }
    }

    pub(crate) fn optional_text(&mut self) -> Result<Option<String>, FormatError> {
        match self.next()? {
            Value::Null => Ok(None),
            Value::Text(text) => Ok(Some(text)),
            _ => Err(FormatError::Malformed),
        }
    }

    pub(crate) fn optional_array<const N: usize>(
        &mut self,
    ) -> Result<Option<[u8; N]>, FormatError> {
        match self.next()? {
            Value::Null => Ok(None),
            Value::Bytes(b) => b.try_into().map(Some).map_err(|_| FormatError::Malformed),
            _ => Err(FormatError::Malformed),
        }
    }

    pub(crate) fn optional_bool(&mut self) -> Result<Option<bool>, FormatError> {
        match self.next()? {
            Value::Null => Ok(None),
            Value::Bool(b) => Ok(Some(b)),
            _ => Err(FormatError::Malformed),
        }
    }

    pub(crate) fn hashes(&mut self) -> Result<Vec<[u8; 32]>, FormatError> {
        split_hashes(&self.bytes()?)
    }

    pub(crate) fn optional_hashes(&mut self) -> Result<Option<Vec<[u8; 32]>>, FormatError> {
        let bytes = self.optional_bytes()?;
        bytes.map(|bytes| split_hashes(&bytes)).transpose()
    }

    pub(crate) fn nested(&mut self) -> Result<Fields, FormatError> {
        let items = self.next()?.into_array();
        Ok(Fields(
            items.map_err(|_| FormatError::Malformed)?.into_iter(),
        ))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    /// Fails if any field is left unread.
    pub(crate) fn finish(self) -> Result<(), FormatError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(FormatError::Malformed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_canonical_and_trailing_bytes() {
        assert!(decode(&[0x81, 0x01]).is_ok());
        // Integer 1 encoded in two bytes.
        assert_eq!(
            decode(&[0x81, 0x18, 0x01]).err(),
            Some(FormatError::Malformed)
        );
        assert_eq!(
            decode(&[0x81, 0x01, 0x00]).err(),
            Some(FormatError::Malformed)
        );
        assert_eq!(decode(&[]).err(), Some(FormatError::Malformed));
    }

    #[test]
    fn lists_of_hashes_are_in_order_and_whole() {
        let (a, b) = ([1; 32], [2; 32]);
        assert_eq!(split_hashes(&[]), Ok(vec![]));
        assert_eq!(split_hashes(&[a, b].concat()), Ok(vec![a, b]));
        for bad in [&[b, a].concat()[..], &[a, a].concat(), &[1; 31], &[1; 33]] {
            assert_eq!(split_hashes(bad), Err(FormatError::Malformed));
        }
    }
}
