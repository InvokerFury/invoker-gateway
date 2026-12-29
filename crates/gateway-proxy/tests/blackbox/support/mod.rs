//! Shared parts: the gateway process, sockets, a recording upstream and certificates.
pub mod certificates;
pub mod gateway;
pub mod h2;
pub mod upstream;
pub mod wire;

pub use gateway::{Gateway, config};
pub use upstream::{Request, Upstream};
pub use wire::{End, Wire};
