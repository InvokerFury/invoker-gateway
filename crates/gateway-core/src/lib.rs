//! Pure building blocks shared by the gateway: no I/O and no runtime dependencies.

mod path;

pub use path::{CanonicalPath, MAX_PATH_LEN, PathRejection, split_target};
