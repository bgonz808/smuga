//! See Cargo.toml: the validator over an asking that answers nothing,
//! so that cackle has the same crates to look at as the real program.

#[path = "../../harness/src/validate.rs"]
mod validate;
#[allow(dead_code)]
#[path = "../../harness/src/wire.rs"]
mod wire;

mod ask {
    use crate::wire::{self, Kind, Question};

    pub(crate) struct Core;
    pub(crate) struct Outcome {
        pub(crate) how: &'static str,
        pub(crate) kind: Kind,
        pub(crate) reply: Vec<u8>,
    }

    impl Core {
        pub(crate) fn resolve(&self, asked: &[u8], q: &Question) -> Outcome {
            Outcome { how: "stand-in", kind: Kind::Failed, reply: wire::failed(asked, q) }
        }
    }
}

fn main() {
    let (verdict, why) = validate::check(&std::sync::Arc::new(ask::Core), "example.com", wire::A);
    println!("{verdict:?}: {why}");
}
