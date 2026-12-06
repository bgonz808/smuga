//! What the random tests share: a repeatable source of numbers and the
//! ways of damaging a line of JSON. Test builds only.

/// xorshift64: small, repeatable, good enough to scatter mutations.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

pub(crate) fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Pieces worth dropping into a line: JSON structure, numbers at and past
/// the limits, escapes, bytes that are not text, hidden characters.
const PIECES: [&[u8]; 24] = [
    b"{",
    b"}",
    b"[",
    b"]",
    b"\"",
    b":",
    b",",
    b"\\",
    b"null",
    b"true",
    b"-1",
    b"18446744073709551615",
    b"18446744073709551616",
    b"1e999",
    b"0.5",
    b"\\u202e",
    b"\\ud800",
    b"\\u0000",
    b"\n",
    b"\0",
    b"\xff\xfe",
    "\u{202e}\u{200b}".as_bytes(),
    b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
    b"{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":",
];

/// One random change to a line. `valid` is where whole pieces of other
/// valid lines are taken from.
pub(crate) fn mutate(rng: &mut Rng, line: &mut Vec<u8>, valid: &[&str]) {
    let at = rng.below(line.len() + 1);
    let within = at % line.len().max(1);
    match rng.below(9) {
        0 if !line.is_empty() => line[within] ^= 1 << rng.below(8),
        1 if !line.is_empty() => line[within] = rng.next() as u8,
        2 => {
            let piece = PIECES[rng.below(PIECES.len())];
            line.splice(at..at, piece.iter().copied());
        }
        3 if !line.is_empty() => {
            let end = (at + 1 + rng.below(8)).min(line.len());
            line.drain(at.min(end)..end);
        }
        4 => {
            let end = (at + rng.below(24)).min(line.len());
            let copy = line[at..end].to_vec();
            line.splice(at..at, copy);
        }
        5 => line.truncate(at),
        6 => {
            let other = valid[rng.below(valid.len())].as_bytes();
            let from = rng.below(other.len());
            line.splice(at..at, other[from..].iter().copied());
        }
        // Long runs, to cross the length limit and the nesting limit.
        7 => {
            let piece = PIECES[rng.below(PIECES.len())];
            for _ in 0..rng.below(200) {
                line.extend_from_slice(piece);
            }
        }
        _ => {
            let byte = rng.next() as u8;
            let count = rng.below(1400);
            line.splice(at..at, std::iter::repeat(byte).take(count));
        }
    }
}

