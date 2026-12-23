//! The strings and numbers of the SSH protocols, RFC 4251.

/// Append a string with its length.
pub fn put(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

/// Several strings after each other.
pub fn strings(values: &[&[u8]]) -> Vec<u8> {
    let mut output = Vec::with_capacity(values.iter().map(|value| value.len() + 4).sum());
    for value in values {
        put(&mut output, value);
    }
    output
}

/// The bytes of a big-endian number without leading zeros, and with one when the number would look negative.
/// Zero has no bytes.
pub fn put_number(output: &mut Vec<u8>, value: &[u8]) {
    let start = value.iter().position(|b| *b != 0).unwrap_or(value.len());
    let value = &value[start..];
    let sign = value.first().is_some_and(|b| *b > 0x7f);
    output.extend_from_slice(&((value.len() + usize::from(sign)) as u32).to_be_bytes());
    if sign {
        output.push(0);
    }
    output.extend_from_slice(value);
}

/// Reads a message from its start. `None` when the message is too short.
#[derive(Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn number(&mut self) -> Option<u32> {
        let (value, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*value))
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let mut rest = *self;
        let length = usize::try_from(rest.number()?).ok()?;
        let (value, rest) = rest.0.split_at_checked(length)?;
        self.0 = rest;
        Some(value)
    }

    /// A number that is not negative, as its big-endian bytes.
    pub fn big_number(&mut self) -> Option<&'a [u8]> {
        self.string().filter(|value| value.first().is_none_or(|b| *b <= 0x7f))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
