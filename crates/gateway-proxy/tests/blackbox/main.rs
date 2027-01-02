//! QA black-box tests of the running binary, with their own raw client and upstream.
//! The expected results come from the backlog and the design documents.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic,
    reason = "test code: a panic is a failed test"
)]

mod bodies;
mod closing;
mod connections;
mod headers;
mod http2;
mod load;
mod process;
mod routing;
mod snapshot;
mod start;
mod support;
mod upstreams;
