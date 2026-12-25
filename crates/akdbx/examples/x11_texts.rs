//! Read JSON lines of a cookie file or a display name, and print what each means.

#[cfg(target_os = "linux")]
fn main() {
    use akdbx::json::{Value, json, spaced};
    use akdbx::target::x11::{DisplayName, find_cookie};
    use std::io::{BufRead, stdin};

    fn bytes(value: &Value) -> Vec<u8> {
        value.as_array().expect("bytes").iter().map(|byte| byte.as_u64().expect("a byte") as u8).collect()
    }

    for line in stdin().lock().lines() {
        let value: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let answer = if let Some(name) = value.as_str() {
            DisplayName::parse(name)
                .map_or(Value::Null, |name| json!([name.protocol, name.host, name.number, name.screen]))
        } else {
            let number = |place: usize| value[place].as_u64().expect("a number") as u32;
            let (family, address) = (number(1) as u16, bytes(&value[2]));
            let cookie = find_cookie(&bytes(&value[0]), family, &address, number(3));
            json!(cookie.map(|cookie| cookie.to_vec()))
        };
        println!("{}", spaced(&answer));
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {}
