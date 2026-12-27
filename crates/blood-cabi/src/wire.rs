//! The field encoding of `mp_open_config`, `mp_call` and event payloads.
//!
//! Integers are little endian. A string or byte string is a `u32` length and
//! its bytes; a list is a `u32` count and its items; an optional field is a
//! `u8`, 0 or 1, and the value when it is 1.

/// Input that ends early, is not UTF-8, or has bytes left over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Malformed;

/// Reads fields off the front of a caller's buffer.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.rest)
    }

    /// Refuses leftover bytes. Call it before acting on what was read.
    pub fn end(&self) -> Result<(), Malformed> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        let (head, rest) = self.rest.split_at_checked(len).ok_or(Malformed)?;
        self.rest = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let (head, rest) = self.rest.split_first_chunk().ok_or(Malformed)?;
        self.rest = rest;
        Ok(*head)
    }

    pub fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    pub fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// A `u8` that has to be 0 or 1.
    pub fn bool(&mut self) -> Result<bool, Malformed> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed),
        }
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], Malformed> {
        let len = usize::try_from(self.u32()?).map_err(|_too_long| Malformed)?;
        self.take(len)
    }

    pub fn str(&mut self) -> Result<&'a str, Malformed> {
        core::str::from_utf8(self.bytes()?).map_err(|_error| Malformed)
    }

    /// A list, reading each item with `item`.
    pub fn list<T, E: From<Malformed>>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, E>,
    ) -> Result<Vec<T>, E> {
        let count = self.u32()?;
        (0..count).map(|_| item(self)).collect()
    }
}

/// Collects the fields of a result or an event payload.
#[derive(Debug, Default)]
pub struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.bytes
    }

    /// Appends bytes as they are, without a length.
    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.raw(&[value])
    }

    pub fn bool(&mut self, value: bool) -> &mut Self {
        self.u8(value.into())
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.raw(&value.to_le_bytes())
    }

    pub fn u64(&mut self, value: u64) -> &mut Self {
        self.raw(&value.to_le_bytes())
    }

    fn count(&mut self, count: usize) -> &mut Self {
        self.u32(u32::try_from(count).expect("no field has 2^32 items"))
    }

    pub fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.count(bytes.len()).raw(bytes)
    }

    pub fn str(&mut self, text: &str) -> &mut Self {
        self.bytes(text.as_bytes())
    }

    /// A list, writing each item with `item`.
    pub fn list<T>(
        &mut self,
        items: impl IntoIterator<Item = T, IntoIter: ExactSizeIterator>,
        mut item: impl FnMut(&mut Self, T),
    ) -> &mut Self {
        let items = items.into_iter();
        self.count(items.len());
        for value in items {
            item(self, value);
        }
        self
    }

    pub fn option<T>(&mut self, value: Option<T>, some: impl FnOnce(&mut Self, T)) -> &mut Self {
        self.bool(value.is_some());
        if let Some(value) = value {
            some(self, value);
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_come_back_as_written_and_every_truncation_is_malformed() {
        let mut out = Encoder::default();
        out.u8(7)
            .bool(true)
            .u32(8)
            .u64(9)
            .str("é")
            .list(["a", "bc"], |out, text| {
                out.str(text);
            })
            .option(None::<u8>, |out, value| {
                out.u8(value);
            });
        let read = |bytes| {
            let mut reader = Reader::new(bytes);
            let fields = (
                reader.u8()?,
                reader.bool()?,
                reader.u32()?,
                reader.u64()?,
                reader.str()?.to_owned(),
                reader.list(|item| item.str().map(str::to_owned))?,
                reader.bool()?,
            );
            reader.end().map(|()| fields)
        };
        let bytes = out.into_vec();
        let items = vec!["a".to_owned(), "bc".to_owned()];
        assert_eq!(
            read(&bytes),
            Ok((7, true, 8, 9, "é".to_owned(), items, false))
        );
        for cut in 0..bytes.len() {
            assert_eq!(read(&bytes[..cut]), Err(Malformed));
        }
        assert_eq!(read(&[bytes.as_slice(), &[0]].concat()), Err(Malformed));
    }

    #[test]
    fn a_huge_list_count_fails_without_allocating_for_it() {
        let mut reader = Reader::new(&[0xff; 4]);
        assert_eq!(reader.list(Reader::u8), Err(Malformed));
        assert_eq!(Reader::new(&[2]).bool(), Err(Malformed));
    }
}
