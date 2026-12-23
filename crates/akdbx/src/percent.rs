//! Percent-encoded text of addresses and forms.

/// Decode `%XX` groups, and `+` as a space. Other characters and broken groups stay. Bytes that are not UTF-8
/// become the replacement character.
pub fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let digit = |at: usize| bytes.get(at).and_then(|byte| (*byte as char).to_digit(16));
    let mut data = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match (bytes[at], digit(at + 1), digit(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                data.push((high * 16 + low) as u8);
                at += 2;
            }
            (b'+', ..) => data.push(b' '),
            (byte, ..) => data.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&data).into_owned()
}

/// The names and values of a query, in their order. `None` when a part has no `=`. An empty query has none.
pub fn decode_query(query: &str) -> Option<Vec<(String, String)>> {
    if query.is_empty() {
        return Some(Vec::new());
    }
    query
        .split('&')
        .map(|part| part.split_once('=').map(|(name, value)| (decode(name), decode(value))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_and_spaces_are_decoded() {
        for (text, decoded) in [
            ("a+b", "a b"),
            ("%41%2b", "A+"),
            ("%", "%"),
            ("%4", "%4"),
            ("%zz%41", "%zzA"),
            ("é%C3%A9", "éé"),
            ("%ff", "\u{fffd}"),
        ] {
            assert_eq!(decode(text), decoded);
        }
    }

    #[test]
    fn a_query_needs_a_value_for_each_name() {
        let pairs = |query| {
            decode_query(query).map(|pairs| {
                pairs.into_iter().map(|(name, value)| format!("{name}:{value}")).collect::<Vec<_>>().join(" ")
            })
        };
        assert_eq!(pairs("").as_deref(), Some(""));
        assert_eq!(pairs("t%6Fken=a%3Db&x=").as_deref(), Some("token:a=b x:"));
        for query in ["token", "token=a&", "&token=a"] {
            assert_eq!(pairs(query), None);
        }
    }
}
