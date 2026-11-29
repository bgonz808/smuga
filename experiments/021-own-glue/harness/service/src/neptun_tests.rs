//! The cipher under the key exchange, after ring was taken out of NepTUN.
//!
//! NepTUN (Nord's WireGuard in Rust) carries the handshake under which
//! the post-quantum key is fetched. It encrypted with `ring`; rules.toml
//! ("neptun-cipher-*") gives it the same five names over the RustCrypto
//! cipher instead. Two questions, two tests:
//!
//!   - is it still ChaCha20-Poly1305 as published? The test vector of
//!     RFC 8439 (section 2.8.2), through the very functions NepTUN now
//!     calls, in both directions, and with one bit of the tag, the text
//!     and the extra data changed.
//!   - does NepTUN still work with them? A handshake and packets between
//!     two tunnels.
//!
//! Not shown here: that a real WireGuard server accepts it. Both ends
//! of the second test are this code. The RFC vector is what speaks for
//! the other end; a connection to Nord is the proof.

use neptun::noise::plain_cipher::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use neptun::noise::{Tunn, TunnResult};
use neptun::x25519::{PublicKey, StaticSecret};

fn bytes(hex: &str) -> Vec<u8> {
    let hex: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect()
}

const TEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const ENCRYPTED: &str = "
    d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6
    3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36
    92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc
    3ff4def08e4b7a9de576d26586cec64b 6116";
const TAG: &str = "1ae10b594f09e26a7e902ecbd0600691";

fn key() -> LessSafeKey {
    let key = bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).ok().unwrap())
}
fn nonce() -> Nonce {
    Nonce::assume_unique_for_key(bytes("070000004041424344454647").try_into().unwrap())
}

#[test]
fn the_cipher_gives_the_published_values() {
    let aad = &bytes("50515253c0c1c2c3c4c5c6c7");

    let mut text = TEXT.to_vec();
    let tag = key().seal_in_place_separate_tag(nonce(), Aad::from(aad), &mut text).ok().unwrap();
    assert_eq!(text, bytes(ENCRYPTED));
    assert_eq!(tag.as_ref(), bytes(TAG));

    let sealed = [bytes(ENCRYPTED), bytes(TAG)].concat();
    let mut buffer = sealed.clone();
    assert_eq!(key().open_in_place(nonce(), Aad::from(aad), &mut buffer).ok().unwrap(), TEXT);

    // One bit wrong anywhere, and nothing is given back.
    for at in [0, 50, sealed.len() - 16, sealed.len() - 1] {
        let mut buffer = sealed.clone();
        buffer[at] ^= 1;
        assert!(key().open_in_place(nonce(), Aad::from(aad), &mut buffer).is_err(), "byte {at}");
    }
    let mut other = aad.clone();
    other[0] ^= 1;
    assert!(key().open_in_place(nonce(), Aad::from(&other), &mut sealed.clone()).is_err());
    // Shorter than a tag.
    assert!(key().open_in_place(nonce(), Aad::from(aad), &mut [0u8; 15]).is_err());
    // A key that is not 32 bytes.
    assert!(UnboundKey::new(&CHACHA20_POLY1305, &[0u8; 31]).is_err());
}

fn sent<'a>(result: TunnResult<'a>) -> Vec<u8> {
    match result {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        TunnResult::Done => panic!("nothing to send"),
        TunnResult::Err(e) => panic!("{e:?}"),
        TunnResult::WriteToTunnel(..) => panic!("a packet for the tunnel, not the network"),
    }
}

#[test]
fn two_tunnels_shake_hands_and_exchange_packets() {
    let (ours, theirs) = (StaticSecret::from([0x11; 32]), StaticSecret::from([0x22; 32]));
    let (our_public, their_public) = (PublicKey::from(&ours), PublicKey::from(&theirs));
    let mut a = Tunn::new(ours, their_public, Some([0x33; 32]), None, 1, None).unwrap();
    let mut b = Tunn::new(theirs, our_public, Some([0x33; 32]), None, 2, None).unwrap();
    let (mut one, mut two) = (vec![0u8; 2048], vec![0u8; 2048]);

    let initiation = sent(a.format_handshake_initiation(&mut one, false));
    let response = sent(b.decapsulate(None, &initiation, &mut two));
    let keepalive = sent(a.decapsulate(None, &response, &mut one));
    assert!(matches!(b.decapsulate(None, &keepalive, &mut two), TunnResult::Done));

    // The smallest thing NepTUN will hand to a tunnel: an IPv4 header
    // (20 bytes, its length field saying 28) and 8 bytes.
    let mut packet = [0u8; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[12..16].copy_from_slice(&[198, 18, 0, 1]);
    packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
    packet[20..].copy_from_slice(b"smuga...");

    for turn in 0..2 {
        let (from, to) = if turn == 0 { (&mut a, &mut b) } else { (&mut b, &mut a) };
        let wire = sent(from.encapsulate(&packet, &mut one));
        assert_eq!(wire.len(), 16 + packet.len() + 16);
        assert!(!wire.windows(8).any(|w| w == b"smuga..."), "sent in the clear");
        // Damaged on the way: refused.
        let mut damaged = wire.clone();
        damaged[20] ^= 1;
        assert!(matches!(to.decapsulate(None, &damaged, &mut two), TunnResult::Err(_)));
        match to.decapsulate(None, &wire, &mut two) {
            TunnResult::WriteToTunnel(got, _) => assert_eq!(got, packet),
            _ => panic!("the packet did not come out"),
        }
        // The same packet again is a replay.
        assert!(matches!(to.decapsulate(None, &wire, &mut two), TunnResult::Err(_)));
    }
}

/// The same, started the way libtelio's key exchange starts it: it never
/// asks for a handshake, it hands NepTUN a packet to send, and NepTUN
/// answers with the handshake's first message and keeps the packet for
/// after. (telio-pq uses `Tunn::new`, `encapsulate` and `decapsulate`
/// and nothing else of NepTUN.)
#[test]
fn a_packet_handed_over_first_starts_the_handshake_and_arrives() {
    let (ours, theirs) = (StaticSecret::from([0x44; 32]), StaticSecret::from([0x55; 32]));
    let (our_public, their_public) = (PublicKey::from(&ours), PublicKey::from(&theirs));
    let mut a = Tunn::new(ours, their_public, None, None, 3, None).unwrap();
    let mut b = Tunn::new(theirs, our_public, None, None, 4, None).unwrap();
    let (mut one, mut two) = (vec![0u8; 2048], vec![0u8; 2048]);

    let mut packet = [0u8; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[12..16].copy_from_slice(&[198, 18, 0, 1]);
    packet[16..20].copy_from_slice(&[198, 18, 0, 2]);
    packet[20..].copy_from_slice(b"exchange");

    let initiation = sent(a.encapsulate(&packet, &mut one));
    assert_eq!(initiation.len(), 148, "a handshake initiation, not the packet");
    let response = sent(b.decapsulate(None, &initiation, &mut two));
    // What `a` sends once it has the response: the packet it kept, and
    // anything more it has queued (asked for with an empty datagram).
    let mut from_a = vec![sent(a.decapsulate(None, &response, &mut one))];
    while let TunnResult::WriteToNetwork(more) = a.decapsulate(None, &[], &mut one) {
        from_a.push(more.to_vec());
    }
    let mut arrived = 0;
    for wire in &from_a {
        if let TunnResult::WriteToTunnel(got, _) = b.decapsulate(None, wire, &mut two) {
            assert_eq!(got, packet);
            arrived += 1;
        }
    }
    assert_eq!(arrived, 1, "the packet handed over before the handshake, once ({} sent)", from_a.len());
}
