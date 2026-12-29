//! Acceptance tests of IGW-006: the real binary, real sockets and a recording upstream.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic,
    reason = "test code: a panic is a failed test"
)]

mod certificates;
mod client;
mod connections;
mod failures;
mod gateway;
mod http2;
mod routing;
mod source;
mod start;
mod tls;
mod upstream;
