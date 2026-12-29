//! Pure building blocks shared by the gateway: no I/O and no runtime dependencies.

mod host;
mod path;
mod pattern;

pub use host::{CanonicalHost, HostRejection};
pub use path::{CanonicalPath, MAX_PATH_LEN, PathRejection, split_target};
pub use pattern::{MatchKind, PathPattern, PatternError};
