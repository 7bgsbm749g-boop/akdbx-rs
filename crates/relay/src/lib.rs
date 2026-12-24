//! The akdbx relay: it forwards encrypted TLS connections to brokers without decrypting them.
//!
//! `relay` has the listeners, the limits and the streams, `api` what brokers ask of the relay, `issuer` and
//! `control_tls` the certificates, and `store` the state. The other modules are the protocols below them.

mod acme;
mod api;
mod app;
mod cloudflare;
mod config;
mod control_tls;
mod csr;
mod files;
mod handshake;
mod hello;
mod http;
mod https;
mod issuer;
mod json;
mod limits;
mod log;
mod names;
mod relay;
mod splice;
mod store;
#[cfg(test)]
mod tests;
mod text;
mod tls;
mod websocket;

pub use app::run;
