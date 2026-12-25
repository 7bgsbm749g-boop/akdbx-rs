//! Read HTTP replies as JSON strings with one character per byte, one per line. Print the request that is sent
//! and the number of domains in the reply, or why it has none.

use akdbx::json::{Value, json, spaced};
use akdbx::namecheap::exchange;
use std::io::{self, BufRead, Cursor, Read, Write, stdin};

struct Server {
    sent: Vec<u8>,
    reply: Cursor<Vec<u8>>,
}

impl Read for &mut Server {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reply.read(buffer)
    }
}

impl Write for &mut Server {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.sent.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn main() {
    for line in stdin().lock().lines() {
        let reply: String = serde_json::from_str(&line.expect("a line")).expect("a string");
        let reply = reply.chars().map(|c| u8::try_from(c).expect("a byte")).collect();
        let mut server = Server { sent: Vec::new(), reply: Cursor::new(reply) };
        let total = exchange(&mut server, "ApiUser=a&PageSize=10");
        let sent: Value = String::from_utf8(server.sent).expect("a text").into();
        let answer = total.map_or_else(|failure| Value::Object(failure.fields()), Value::from);
        println!("{}", spaced(&json!([sent, answer])));
    }
}
