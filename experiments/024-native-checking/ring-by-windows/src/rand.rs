//! `ring::rand`: named by hickory's signing code only, and nothing
//! here signs, so nothing is ever asked of it.

/// Something that could give random bytes. Nothing here asks for any.
pub trait SecureRandom {}

#[derive(Clone, Debug, Default)]
pub struct SystemRandom(());

impl SystemRandom {
    pub fn new() -> Self {
        Self(())
    }
}

impl SecureRandom for SystemRandom {}
