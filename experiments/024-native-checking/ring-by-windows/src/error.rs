//! ring's two errors, which say as little as ring's do.

use std::fmt;

/// Something was not as it should be; which thing is not said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unspecified;

impl fmt::Display for Unspecified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ring::error::Unspecified")
    }
}

impl std::error::Error for Unspecified {}

/// A key was refused. Here that is every private key: nothing signs.
#[derive(Clone, Copy, Debug)]
pub struct KeyRejected(pub(crate) &'static str);

impl KeyRejected {
    pub(crate) fn nothing_signs() -> Self {
        Self("this build checks signatures and makes none")
    }
}

impl fmt::Display for KeyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for KeyRejected {}

impl From<KeyRejected> for Unspecified {
    fn from(_: KeyRejected) -> Self {
        Self
    }
}
