# Every RFC about the DNS, and where this resolver stands

Written by `scripts/rfc_ledger.py`; change that file, not this one.

The owner (2026-12-01): "we must ensure we are not a broken proxy nor
broken resolver, I think we'd need to field ALL RFCs relating to DNS
and the like? Also any RFCs relating to how DNS is transported or any
of the other lower layers that can impact it."

The RFC Editor's index (read 2026-12-03 (UTC)) has 453 RFCs about the DNS and
names; 84 have been replaced by later ones, leaving 369. Each of those
is in exactly one place below. The script stops if one is not.

- **92 bind a resolver of our kind** (it takes questions from this
  computer, asks public resolvers over HTTPS, keeps answers, and can
  check signatures). Each has a standing and how it is known:
  31 kept, 32 partly, 0 not kept, 1 otherwise, 6 not examined, 22 not used.
- **277 do not**, sorted by why not.
- **24 more** are about what the DNS is carried by.

"Kept" means a test or a run shows it. "Not examined" means nobody
has read the RFC against the code: it is the honest standing of most
of what a library does for us, and it is the list of work.

## What binds us and is not done


## The protocol, and being a proxy for it

| RFC | Title | Standing | What is known |
|---|---|---|---|
| 1034 | Domain names - concepts and facilities (standard, 1987; errata reported) | partly | A forwarder: it reads the header and the question and passes the rest as bytes. Not read against the code line by line. |
| 1035 | Domain names - implementation and specification (standard, 1987; errata reported) | partly | As 1034. 200,000 damaged messages do no harm to anything that reads or writes one (`wire.rs`, `damaged_messages_are_harmless`). An operation that is not a question is answered 'not implemented' and a question that cannot be read 'format error', at once (`serve.rs`, `rfc5625_6_3...`); an answer sent to us is never answered. Not read against the code line by line. |
| 2181 | Clarifications to the DNS Specification (proposed standard, 1997) | partly | Clarifications. Section 8: a time with its highest bit set is no time (`wire.rs`, `a_time_with_its_highest_bit_set...`); section 9: an answer cut short is not kept (`serve.rs`, `rfc5625_4_4_an_answer_that_arrives_cut_short...`). The rest (which answer to believe over which) does not arise for whole messages kept by their least time, and has not been gone through. |
| 3425 | Obsoleting IQUERY (proposed standard, 2002) | kept | Inverse queries are obsolete: answered 'not implemented' (`serve.rs`, `rfc5625_6_3...`). |
| 3597 | Handling of Unknown DNS Resource Record (RR) Types (proposed standard, 2003; errata reported) | kept | Records of kinds we do not know are passed on as bytes: 28 kinds in 9 classes through the listener, and an answer with unknown records and no compression comes back byte for byte (`serve.rs`, `rfc5625_4_2...`). Thirteen kinds through Windows' DNS Client in the virtual machine (README, run 3). |
| 4343 | Domain Name System (DNS) Case Insensitivity Clarification (proposed standard, 2006; errata reported) | kept | Names are compared without regard to case: lowered for the memory's key, and an answer's question compared ignoring case. The asker's own spelling comes back in its answer, byte for byte (`ask.rs`, `forty_at_once...`). |
| 5625 | DNS Proxy Implementation Guidelines (best practice, 2009) | partly | **The one written for us.** Gone through point by point on 2026-12-01, a test for each in `serve.rs` (`rfc5625_...`): 4.1 flags, 4.2 compression, 4.3 any kind and class, 4.4 truncation and the mark for it, 4.4.1 TCP, 4.4.2 EDNS, 4.4.3 4,096 bytes by UDP, 4.5 signed messages passed on as they came (`ask.rs`), 6.1 each asker its own answer, 6.2 this computer's own address only, 6.3 an error answer in place of silence. Not done, on purpose: section 3 asks a proxy to be transparent, and this one keeps answers, asks several resolvers, answers local names itself and writes the question afresh; 4.4.1 asks that a question by TCP go on by TCP, and ours go on by HTTPS; section 5 is about DHCP, which this does not serve. |
| 6891 | Extension Mechanisms for DNS (EDNS(0)) (standard, 2013; errata reported) | kept | EDNS, as a hop of its own: a version other than 0 is answered 'bad version'; two records are a format error; a question with a record is answered with one, and one without, without; the asker's options stay here and ours go up; the size each side says it takes is honoured; an answer's code is read in full (`serve.rs`, `rfc5625_4_4_2...`; `wire.rs`, `an_answers_code_is_read_in_full`). |
| 7766 | DNS Transport over TCP - Implementation Requirements (proposed standard, 2016) | partly | TCP as well as UDP: several questions down one connection, each answered (`serve.rs`, `rfc7766_and_rfc9210...`). One at a time, in the order asked: the RFC's words are that a server 'SHOULD process TCP queries concurrently'. |
| 9210 | DNS Transport over TCP - Operational Requirements (best practice, 2022) | partly | TCP in operation: at most so many connections, an idle one closed after a time, one past the limit closed at once (`serve.rs`, `rfc7766_and_rfc9210...`). The limits are fixed in the program, not settings; the idle time is not told to the asker (RFC 7828). |
| 8482 | Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY (proposed standard, 2019) | kept | Questions for 'any' kind. Read 2026-12-01: it is about how the one who holds the records may answer (with some, or with a made-up record that says 'ask for what you want'). Without checking of signatures ours passes the question on and the answer back, and keeps that answer for that question alone, never to answer a question for one kind from it (`serve.rs`, kind 255 among those in `rfc5625_4_2_and_4_3...`). With checking it declines here ('not implemented', reason 'not supported'), as 4.1 allows ('MAY decline to provide a conventional ANY response'): no answer to 'any' can be held to a signature as the answer to it, and until 2026-12-01 ours called such answers wrongly signed (found beside Unbound; `what_is_no_kind_of_record...` in `validate.rs`). |
| 9619 | In the DNS, QDCOUNT Is (Usually) One (proposed standard, 2024; errata reported) | kept | One question to a message: none, two or 65,535 are a format error (`serve.rs`, `rfc5625_6_3...`). |
| 6604 | xNAME RCODE and Status Bits Clarification (proposed standard, 2012) | kept | The result code of an answer reached through an alias is about the last name in the chain: 'no such name' with an alias in it is kept for the question asked, not for the name whatever is asked of it (`ask.rs`, `an_alias_to_a_name_that_is_not_there...`). And (3) the proof that follows an alias is for the chain's last name: hickory checked it for the name asked and refused every such answer from another zone as wrongly signed, until 2026-12-02 (experiment 023's rules.toml; recordings `alias-nodata-*`; found by `scripts/disagree.py`). |
| 8945 | Secret Key Transaction Authentication for DNS (TSIG) (standard, 2020; errata reported) | kept | Signatures over whole messages (TSIG). We neither sign nor check; what RFC 5625 asks of a proxy is that such a message go on as it came, and its answer back likewise, and nothing of it be kept (`ask.rs`, `a_message_with_a_signature_over_it...`). |
| 9267 | Common Implementation Anti-Patterns Related to Domain Name System (DNS) Resource Record (RR) Processing (informational, 2022) | partly | Known ways of getting record parsing wrong (pointers that loop, lengths that lie). Ours reads little and survives 200,000 damaged messages in every function that reads or writes one. hickory reads everything: it has been fed every recorded answer with each signed bit changed in turn (`validate.rs`) and never came to harm, which is damage of one kind only, in the records' data and not in their framing. |
| 1536 | Common DNS Implementation Errors and Suggested Fixes (informational, 1993) | not examined | Old list of common errors: retrying without end, answers believed from anywhere. |
| 4697 | Observed DNS Resolution Misbehavior (best practice, 2006) | not used | Misbehaviour seen in resolvers. Read 2026-12-01: its recommendations are for resolvers that walk the tree of names themselves (which servers to stop asking, and when). The one that reaches us, not asking again and again for what failed, is RFC 9520's, and is kept. |
| 8906 | A Common Operational Problem in DNS Servers: Failure to Communicate (best practice, 2020; errata reported) | kept | How a server must answer what it does not understand. Sections 3 and 4 read on 2026-12-01 and each point that applies to something answering questions tested (`serve.rs`, `rfc8906_...`, `rfc5625_...`): unknown kinds, classes, flags and operations are answered; a flag not understood is not copied to the answer; 'bad version' is an answer; EDNS options and flags not understood are ignored and not sent back; an answer cut short still carries an EDNS record and is no longer than the asker takes; an EDNS question always gets an EDNS answer, 'signatures wanted' as the asker set it; TCP is not held to the UDP size. |
| 5452 | Measures for Making DNS More Resilient against Forged Answers (proposed standard, 2009) | partly | Forged answers: towards the resolvers we speak HTTPS, where this does not arise. Towards the asker we listen on this computer alone, and each asker gets the answer to its own question under its own number (`serve.rs`, `rfc5625_6_1...`). Not examined beyond that. |
| 5358 | Preventing Use of Recursive Nameservers in Reflector Attacks (best practice, 2008) | kept | Not to be usable for attacking others: it refuses to listen anywhere but on a loopback address (`serve.rs`, `rfc5625_6_2...`), and never answers an answer. |

## What is remembered

| RFC | Title | Standing | What is known |
|---|---|---|---|
| 2308 | Negative Caching of DNS Queries (DNS NCACHE) (proposed standard, 1998; errata reported) | kept | 'No such name' and 'nothing of that kind' are kept, for the zone's own time and at most five minutes; 'no such name' for the whole name (`cache.rs` tests). |
| 8767 | Serving Stale Data to Improve DNS Resiliency (proposed standard, 2020) | partly | Answers past their time. Kept: one given past its time says thirty seconds (the RFC's MUST is 'more than nothing', thirty its recommendation), and is marked stale for an asker that can read the mark (`ask.rs` tests). Otherwise than the RFC's own example: that waits for a fresh answer first (1.8 seconds) and falls back to the old one; ours, within an hour past the time, gives the old one at once and asks behind, as the owner chose on 2026-11-30 ('serve stale while re-asking i like'). Beyond an hour it is as the RFC's example, to a day. The times are fixed in the program; the RFC would have the longest of them a setting. |
| 9520 | Negative Caching of DNS Resolution Failures (proposed standard, 2023; errata reported) | kept | Failures are remembered: five seconds, doubling to five minutes, when a resolver says it cannot say; one second, doubling to thirty, when nobody answers; never in place of an answer that can still be given; forgotten when the caller says the connection changed (`cache.rs`, `a_failure_is_kept_briefly...`; `ask.rs`, `when_nobody_answers...`, `a_resolver_saying_it_cannot_say...`). The times are fixed in the program, where the RFC would have the least of them a setting. A signature that fails is remembered by the validator for a minute (hickory's). |
| 8020 | NXDOMAIN: There Really Is Nothing Underneath (proposed standard, 2016; errata reported) | not used | 'No such name' means nothing beneath it either. We keep it for the name asked, not for names under it. |
| 8198 | Aggressive Use of DNSSEC-Validated Cache (proposed standard, 2017) | not used | Answering 'no such name' from proofs already held. Needs the proofs understood; the validator has them and the memory does not. |
| 9077 | NSEC and NSEC3: TTLs and Aggressive Use (proposed standard, 2021) | not used | How long a proof of 'not there' lives. Read 2026-12-01: for those who sign zones, and for resolvers that answer new questions out of proofs they hold (RFC 8198), which ours does not. |

## Transport, and what it gives away

| RFC | Title | Standing | What is known |
|---|---|---|---|
| 8484 | DNS Queries over HTTPS (DoH) (proposed standard, 2018; errata reported) | partly | DNS over HTTPS: POST of `application/dns-message`, question number 0 as it asks, and the same question from any asker the same bytes. What it says about HTTP's own caching is not examined. |
| 7830 | The EDNS(0) Padding Option (proposed standard, 2016) | kept | Padding of questions (`wire.rs`, `outgoing`). |
| 8467 | Padding Policies for Extension Mechanisms for DNS (EDNS(0)) (experimental, 2018) | partly | How much to pad: questions to 128 bytes as it recommends. Its advice for answers is the resolvers' to follow; theirs arrive padded to 468 and the padding is taken off. |
| 9715 | IP Fragmentation Avoidance in DNS over UDP (informational, 2025) | partly | Keeping answers out of fragmented packets: answers by UDP are cut to what the asker said it takes, with 'ask again by TCP' (`serve.rs`, `rfc5625_4_4...`). No ceiling of our own (1,232 bytes is the usual advice); on this computer's own address nothing is fragmented. |
| 10001 | Operational Guidelines for DNS Transport in Mixed IPv4/IPv6 Environments (best practice, 2026) | partly | Read 2026-12-01: for those who run resolvers where IPv4 and IPv6 are mixed. Its one rule with MUST NOT, not forwarding in a circle, cannot arise here. The point that touches us: ours reaches its resolvers by IPv4 addresses written into the program, so on a network with IPv6 alone it reaches nobody. Not handled. |
| 7858 | Specification for DNS over Transport Layer Security (TLS) (proposed standard, 2016; errata reported) | not used | DNS over TLS. |
| 9250 | DNS over Dedicated QUIC Connections (proposed standard, 2022; errata reported) | not used | DNS over QUIC. |
| 8310 | Usage Profiles for DNS over TLS and DNS over DTLS (proposed standard, 2018) | partly | How strictly an encrypted resolver must be known to be the right one. Read 2026-12-01: ours is its 'strict' way: each resolver's name is written into the program, its certificate must be for that name (Windows checks), and there is no falling back to asking unencrypted. That a wrong certificate is in fact refused is Windows' doing and is not tested here. |
| 9230 | Oblivious DNS over HTTPS (experimental, 2022) | not used | Oblivious DoH: a relay between us and the resolver, so that no one party sees both who asks and what. Would answer 'the resolver knows what we ask'. |
| 7871 | Client Subnet in DNS Queries (informational, 2016; errata reported) | kept | Client subnet: none is added, and one sent by the asker does not go up: the question for a resolver is written afresh with no option but padding (`ask.rs`, `what_goes_to_a_resolver...`; `serve.rs`, `rfc5625_4_4_2...`). |
| 9156 | DNS Query Name Minimisation to Improve Privacy (proposed standard, 2021) | not used | Asking each server only for as much of the name as it needs: for resolvers that walk the tree themselves. Ours hands the whole name to a resolver that does. |
| 9076 | DNS Privacy Considerations (informational, 2021) | not examined | What the DNS gives away, and to whom. The README's notes on what each resolver learns are ours, not checked against this. |
| 7873 | Domain Name System (DNS) Cookies (proposed standard, 2016) | not used | Cookies against forged packets: for UDP. Not offered to the asker, and an asker's cookie is not sent on (tested). |
| 9018 | Interoperable Domain Name System (DNS) Server Cookies (proposed standard, 2021) | not used | How servers make those cookies so that several machines agree. |
| 7828 | The edns-tcp-keepalive EDNS0 Option (proposed standard, 2016) | not used | Keeping a TCP connection open by agreement. |
| 5001 | DNS Name Server Identifier (NSID) Option (proposed standard, 2007) | not used | Asking a server which of its machines answered. |

## Names that are not asked for like other names

| RFC | Title | Standing | What is known |
|---|---|---|---|
| 6761 | Special-Use Domain Names (proposed standard, 2013; errata reported) | kept | `localhost` is answered with the loopback address, and with nothing for any other kind; `invalid` and `test` with 'no such name'; none of them leaves (`wire.rs`, `names_that_stay_here`; `validate.rs`, `what_is_local...`). In the RFC's words, read 2026-12-01. It also asks for a setting to let `test` names and the private reverse names go upstream on networks that serve them: there is none. `example` names are asked for like any name, as it says. |
| 6762 | Multicast DNS (proposed standard, 2013; errata reported) | kept | `local` never leaves, answered 'no such name' at once, as the RFC asks of a caching resolver; such names have their own way of being asked, which is Windows' to do. |
| 7686 | The ".onion" Special-Use Domain Name (proposed standard, 2015; errata reported) | kept | `onion` never leaves: 'no such name' (the RFC's word for a caching resolver is MUST). |
| 8375 | Special-Use Domain 'home.arpa.' (proposed standard, 2018) | partly | `home.arpa` never leaves, answered 'no such name' here, as the RFC asks of a proxy by default (it points to RFC 6303). It also asks that this can be set to go to a server on the home network instead: there is no such setting. |
| 6303 | Locally Served DNS Zones (best practice, 2011) | partly | The names by which private addresses are looked up backwards never leave (`validate.rs`, `what_is_local...`). The RFC asks for an empty zone of each, which is 'no such name' with the zone's SOA record so that the asker knows how long to remember it: ours carries no such record. And it asks for a way to switch this off, zone by zone, for networks that do serve these names: there is none. |
| 7793 | Adding 100.64.0.0/10 Prefixes to the IPv4 Locally-Served DNS Zones Registry (best practice, 2016) | kept | The same for a carrier's shared range. |
| 9476 | The .alt Special-Use Top-Level Domain (proposed standard, 2023) | otherwise | `alt` is for names that are not the DNS's at all. **The RFC says a caching resolver should treat them like any other name** (3.2, point 4), which is to ask the root and be told there is no such name. Ours answers that itself and asks nobody: the answer is the same, and a name somebody typed into another naming system is not sent to three resolvers. (First written here as what the RFC asks. It is not; read on 2026-12-01.) |
| 9462 | Discovery of Designated Resolvers (proposed standard, 2023; errata reported) | kept | `resolver.arpa` never leaves, and is answered 'there, with nothing of that kind', which is what the RFC asks of a resolver that has no encrypted way of its own to offer; its words for a forwarder are that it 'SHOULD NOT forward queries for resolver.arpa (or any subdomains) upstream' (`wire.rs`, `names_that_stay_here`). Before 2026-12-01 the question was passed on and a public resolver answered with a description of itself. |
| 9606 | DNS Resolver Information (proposed standard, 2024) | not used | A record by which a resolver tells its askers what it does (encrypts, minimises, explains errors). Asked for under `resolver.arpa`, which stays here: we say nothing. |
| 9461 | Service Binding Mapping for DNS Servers (proposed standard, 2023) | not used | How a resolver describes its encrypted ways. We describe none: the asker is this computer. |
| 9463 | DHCP and Router Advertisement Options for the Discovery of Network-designated Resolvers (DNR) (proposed standard, 2023; errata reported) | not examined | Resolvers named by the network (DHCP, router advertisements). Windows' to act on; whether it then goes round us is not examined. |
| 8880 | Special Use Domain Name 'ipv4only.arpa' (proposed standard, 2020) | not used | `ipv4only.arpa`, by which a computer finds out whether its network translates IPv6 to IPv4. Read 2026-12-01: it binds the asker's side (the question must go to the resolver the network itself named, round any other) and resolvers that do DNS64, which ours does not. Passed on like any name; the answer then describes the resolver's network, which through a tunnel is the right one. |
| 6147 | DNS64: DNS Extensions for Network Address Translation from IPv6 Clients to IPv4 Servers (proposed standard, 2011; errata reported) | not examined | DNS64. Not done here; on a network that depends on it, names with no IPv6 address of their own would not resolve to one. |
| 2606 | Reserved Top Level DNS Names (best practice, 1999; errata reported) | partly | Reserved names: `test`, `invalid`, `localhost` stay here; `example` is asked for like any name. |
| 4795 | Link-local Multicast Name Resolution (LLMNR) (informational, 2007; errata reported) | not used | LLMNR, Windows' older way of asking the local network. Not ours to answer. |

## Checking signatures

| RFC | Title | Standing | What is known |
|---|---|---|---|
| 4033 | DNS Security Introduction and Requirements (proposed standard, 2005; errata reported) | partly | DNSSEC, as hickory 0.26.4 does it, over our asking. 49 real zones judged as expected (experiment 024, `scripts/algorithms.sh`); eleven real chains recorded and checked again offline; and 249,283 changes of one signed bit, none of which was let through, with ring and with Windows' cryptography alike (`validate.rs`, `every_bit_of_everything_signed`). Not read against the RFC. |
| 4034 | Resource Records for the DNS Security Extensions (proposed standard, 2005; errata reported) | partly | As 4033. A signer's name is the same name in any capitals (6.2), which the tampering test had to learn. |
| 4035 | Protocol Modifications for the DNS Security Extensions (proposed standard, 2005; errata reported) | partly | As 4033, and for what is ours: an answer goes to the asker only if its signatures hold or it is proved unsigned, and it is the very message that was judged (`validate.rs`, `what_is_served_is_what_was_judged`, `the_answer_in_hand_is_the_one_that_is_judged`); signatures and proofs are taken out for an asker that did not ask for them (3.2.1); 'checking disabled' is copied back and such an asker's answer is not judged (3.2.2); 'authentic data' is set only when we checked and it holds (3.2.3) (`the_two_flags_of_checking_mean_what_they_say`). Signatures out of date and not yet in date are refused. |
| 3225 | Indicating Resolver Support of DNSSEC (proposed standard, 2001) | kept | The bit by which signatures are asked for: set on every question of our own, kept apart in the memory, and copied to the answer for an asker that set it (`serve.rs`, `rfc8906...`). |
| 3226 | DNSSEC and IPv6 A6 aware server/resolver message size requirements (proposed standard, 2001; errata reported) | kept | Room for signed answers: the validator's answers are not cut to a packet. |
| 4509 | Use of SHA-256 in DNSSEC Delegation Signer (DS) Resource Records (RRs) (proposed standard, 2006; errata reported) | kept | SHA-256 in the parent's record of a child's key (seen). |
| 5155 | DNS Security (DNSSEC) Hashed Authenticated Denial of Existence (proposed standard, 2008; errata reported) | partly | Hashed proof that a name is not there. Checked and held for a name that is not there and for a name with nothing of the kind asked (recorded chains, replayed and tampered with in `validate.rs`); broken hash, broken chain, broken signature, wrong salt all refused (seen on the real test zones). 9.2 (no 'authentic data' when the next closer name is covered by an opt-out record): hickory called such a proof secure, so this resolver set the flag on every 'no such name' from most top zones; kept since 2026-12-02 (rules.toml; recording `opt-out-no-name`; found by `scripts/disagree.py`, where no public resolver set it). |
| 5702 | Use of SHA-2 Algorithms with RSA in DNSKEY and RRSIG Resource Records for DNSSEC (proposed standard, 2009; errata reported) | kept | RSA with SHA-256 and SHA-512 (seen). |
| 6605 | Elliptic Curve Digital Signature Algorithm (DSA) for DNSSEC (proposed standard, 2012) | kept | ECDSA P-256 and P-384 (seen). |
| 8080 | Edwards-Curve Digital Security Algorithm (EdDSA) for DNSSEC (proposed standard, 2017; errata reported) | partly | Ed25519 kept (seen). Ed448 not checked by either library: such zones are taken as unsigned. |
| 3110 | RSA/SHA-1 SIGs and RSA KEYs in the Domain Name System (DNS) (proposed standard, 2001; errata reported) | kept | RSA/SHA-1: still checked (see 9905). |
| 2536 | DSA KEYs and SIGs in the Domain Name System (DNS) (proposed standard, 1999) | kept | DSA: not supported; such a zone is taken as unsigned (seen). |
| 6840 | Clarifications and Implementation Notes for DNS Security (DNSSEC) (proposed standard, 2013; errata reported) | partly | Clarifications to DNSSEC. Read 2026-12-01 for what a validating resolver must do. Kept: failures are remembered (the 'BAD cache'); any one signature that holds is enough; 'authentic data' only to an asker that set that flag or asked for signatures (5.8); our own questions carry 'checking disabled' (5.9) and an asker's own is honoured. Not gone through: the rest of it, which is hickory's. 5.4 (any valid signature is enough) was not kept until 2026-12-02: a set with a spare signature was refused as unsettled (`validate.rs`, `check_for`; recording `two-signatures-no-name`). |
| 9364 | DNS Security Extensions (DNSSEC) (best practice, 2023) | partly | DNSSEC as current best practice: in substance a list of the RFCs that make it up. Each one it names that binds a validator is in this ledger (the two lists compared on 2026-12-01), and stands as its own entry says. |
| 9276 | Guidance for NSEC3 Parameter Settings (best practice, 2022; errata reported) | kept | Proofs made with too many rounds of hashing are not trusted: above 100 the answer is unsigned, above 500 refused (hickory's limits; 200 rounds seen as unsigned). |
| 9904 | DNSSEC Cryptographic Algorithm Recommendation Update Process (proposed standard, 2025) | partly | Read 2026-12-01: which algorithms to use and to implement is from now on said in IANA's registry and to be followed from there. Ours are whatever hickory's code lists; that list has not been held against the registry (and differs at least for SHA-1: see 9905). |
| 9905 | Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms (proposed standard, 2025) | partly | **SHA-1 is retired from DNSSEC.** Its words: a validator's code must still be able to check algorithms 5 and 7, and whoever runs it 'MUST treat DNSSEC signing algorithms RSASHA1 and RSASHA1-NSEC3-SHA1 as unsupported, rendering responses insecure if they cannot be validated by other supported signing algorithms'. Kept in the build of experiment 025, where one rule on hickory makes it a setting, off unless switched on (`scripts/sha1.sh` there: such zones unsigned, whether their signatures fit or not). Not kept in the builds of 023 and 024, which use hickory as published. Which becomes the product's is not decided. |
| 9906 | Deprecate Usage of ECC-GOST within DNSSEC (proposed standard, 2025) | kept | GOST signatures retired: never supported, such zones are unsigned. |
| 5011 | Automated Updates of DNS Security (DNSSEC) Trust Anchors (standard, 2007) | partly | **The root's key changes from time to time, and a validator is meant to learn the new one by itself.** Done 2026-12-02 (`roots.rs`; the owner: 'RFC 5011 as written'): the root's key set looked at as it passes to the validator and asked for when due (2.3, a day for the root's); a new key trusted when seen again in a checked set thirty days on (2.2, 2.4.1); a waiting key's wait ended by a checked set without it, or by the revoking of every key that vouched for it; a revoked key dropped at once and for good on its own signature (2.1); a trusted key no longer listed kept until revoked; what is held written to a file and read at start. Tests in `roots.rs` and `validate.rs` (a made-up root signed with Ed25519, its clock run forward; the real set recorded with `ietf-a`), seventeen entries in `each_fix_out.sh`. Not as written: section 5 (every key revoked: treat as unsigned). The owner chose instead to learn the keys anew from IANA's file (RFC 9718, built the same night); if that cannot be had, everything signed is refused. The product's file, writable by the system alone, not yet. |
| 9718 | DNSSEC Trust Anchor Publication for the Root Zone (informational, 2025) | kept | Where the root's keys are published: a file at data.iana.org of the digests of the root's keys, past, present and to come, with the dates each may be used between, and a detached CMS signature chaining to ICANN's own authority. Done 2026-12-02 (`iana.rs`; the owner's choice for when nothing held can check the root's key set): fetched once a day at most, its host's address asked without checking (iana.org is signed, and nothing signed can be checked then); believed only if its HTTPS certificate holds (Windows', a root added on this computer refused) and ICANN's signature holds (crypt32, trusting ICANN's two roots built in and nothing else; the roots fetched from IANA and found the same as Unbound's built-in copies); a digest used only between its dates (4.1.1) and only where a key given is the one digested (4.1.2); a key taken only if it signs the root's set itself. Tests in `iana.rs` and `validate.rs` (the file and signature as recorded 2026-12-02; the same verdicts as OpenSSL's on the file, one digit changed, and the wrong root); nine entries in `each_fix_out.sh`. Live: a copy holding only 20326 learnt 38696 over HTTPS and checked names as signed. Not looked at: whether ICANN's certificates are revoked. |
| 8145 | Signaling Trust Anchor Knowledge in DNS Security Extensions (DNSSEC) (proposed standard, 2017) | not used | Telling the root which keys we trust. |
| 8509 | A Root Key Trust Anchor Sentinel for DNSSEC (proposed standard, 2018) | not used | A test name by which a user can see which root key a resolver trusts. |
| 7646 | Definition and Use of DNSSEC Negative Trust Anchors (informational, 2015) | not used | A list of zones known to be broken, to be let through. No such list: a broken zone does not resolve. |
| 8027 | DNSSEC Roadblock Avoidance (best practice, 2016; errata reported) | not examined | What to do when the network in the way breaks DNSSEC (drops signatures, blocks TCP). Ours asks over HTTPS, which avoids most of it. |
| 8914 | Extended DNS Errors (proposed standard, 2020) | partly | Saying why. Given: 'signed and the signatures do not hold' (6), 'nobody answered' (23), 'this answer is past its time' (3, 19); a resolver's own reasons are passed on (`ask.rs` tests). Not given: which of the validator's findings it was (a signature out of date, a key missing). |
| 9567 | DNS Error Reporting (proposed standard, 2024) | not used | Reporting a zone's broken signatures to an address the zone names. Not done; it would tell that address what was asked for here. |
| 1982 | Serial Number Arithmetic (proposed standard, 1996) | partly | Arithmetic on numbers that wrap round: how a signature's dates are compared. hickory's. Recorded chains are refused forty days before and a year after they were signed (`validate.rs`, `recorded_chains_check_as_they_did`); the wrap itself (the year 2106) is not tested. |
| 9824 | Compact Denial of Existence in DNSSEC (proposed standard, 2025) | kept | A newer, shorter proof that a name is not there: 'the name is there, with nothing but a mark that it is not' (kind 128). ietf.org answers this way; its answer is checked and held (recorded: `harness/src/recorded/ietf-no-name.txt`, replayed by `validate.rs`). The asker is told 'nothing of that kind' as the resolver said it, not 'no such name'. |
| 4470 | Minimally Covering NSEC Records and DNSSEC On-line Signing (proposed standard, 2006; errata reported) | not examined | Proofs made on the fly, covering as little as possible. |
| 6975 | Signaling Cryptographic Algorithm Understanding in DNS Security Extensions (DNSSEC) (proposed standard, 2013) | not used | Telling servers which algorithms we understand. |
| 4592 | The Role of Wildcards in the Domain Name System (proposed standard, 2006; errata reported) | partly | Wildcards. Read 2026-12-02 with RFC 4035 5.3.4: an answer made from a wildcard needs proof that the name asked for, and any name between it and the wildcard's parent, do not exist. hickory called every such answer with NSEC bogus when the name was one label under the wildcard's parent, and did not check for a closer name; mended by rules.toml ("wildcard-answer"), also through an alias. Tests: `recorded_chains_check_as_they_did` (go-vip.net with NSEC, www.nasa.gov through an alias, forpsi.com with NSEC3, where the wildcard is an alias), `a_wildcard_answers_only_where_no_closer_name_exists` (the real answer replayed under a name that exists, refused), `an_alias_is_no_proof_about_its_target` (no data from a wildcard). Missing: an answer made from a wildcard with NSEC3 reached through an alias, never seen. |
| 6672 | DNAME Redirection in the DNS (proposed standard, 2012; errata reported) | partly | DNAME: a whole subtree renamed. Read 2026-12-02: the CNAME a server makes from a DNAME is never signed, and the DNAME's signature and that it makes the CNAME are proof enough (5.3.1). hickory has no DNAME and refused every name reached through a signed one; mended by rules.toml ("dname"): such a CNAME takes the DNAME's proof, and nothing is asked on the side. Tests: `recorded_chains_check_as_they_did` (www.lancaster.ac.uk), `a_cname_made_from_a_dname_is_believed_only_if_the_dname_makes_it` (another target, no DNAME, a second CNAME: each refused). Missing: a DNAME in an unsigned zone (to be unsigned, not wrong) not recorded; an answer with the DNAME and no CNAME is passed on as it came (this resolver makes no CNAME of its own). |

## Carried through, with a consequence

| RFC | Title | Standing | What is known |
|---|---|---|---|
| 9460 | Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records) (proposed standard, 2023) | partly | SVCB and HTTPS records: passed through as bytes. They can carry addresses ('hints'), which our look for private addresses in answers does not read. |
| 9848 | Bootstrapping TLS Encrypted ClientHello with DNS Service Bindings (proposed standard, 2026) | kept | Keys for Encrypted Client Hello travel in those records: passed through untouched. |
| 10029 | DNS Multiple QTYPEs (proposed standard, 2026) | not used | Several kinds asked for in one question, by an EDNS option. The asker's options stay here (RFC 6891: a hop of its own), so such a question is answered for its one kind as if the option were not there, which is how anything that does not know an option is to treat it (RFC 8906, 3.2.3). |

## To be looked at again: they update an RFC that binds us

From the index, not from judgement: each of these says of itself
that it changes an RFC in the tables above, and was sorted (by its
title) as not binding us. Most add a kind of record, which is passed
through as bytes. Any that changes how a question is answered
belongs above.

| RFC | Title | Updates | Sorted under |
|---|---|---|---|
| 1101 | DNS encoding of network names and other types | 1034, 1035 | Kinds of record and conventions for using them: passed through as bytes (RFC 3597) |
| 1183 | New DNS RR Definitions | 1034, 1035 | Kinds of record and conventions for using them: passed through as bytes (RFC 3597) |
| 1876 | A Means for Expressing Location Information in the Domain Name System | 1034, 1035 | Kinds of record and conventions for using them: passed through as bytes (RFC 3597) |
| 1995 | Incremental Zone Transfer in DNS | 1035 | Running servers that hold zones, and moving zones between them |
| 1996 | A Mechanism for Prompt Notification of Zone Changes (DNS NOTIFY) | 1035 | Running servers that hold zones, and moving zones between them |
| 2136 | Dynamic Updates in the Domain Name System (DNS UPDATE) | 1035 | Running servers that hold zones, and moving zones between them |
| 5890 | Internationalized Domain Names for Applications (IDNA): Definitions and Document Framework | 4343 | International names: done by the program that shows the name, before it reaches us as ASCII |
| 5936 | DNS Zone Transfer Protocol (AXFR) | 1034, 1035 | Running servers that hold zones, and moving zones between them |
| 6014 | Cryptographic Algorithm Identifier Allocation for DNSSEC | 4033, 4034, 4035 | How the name space is governed |
| 6895 | Domain Name System (DNS) IANA Considerations | 3597 | How the name space is governed |
| 8490 | DNS Stateful Operations | 1035, 7766 | Finding services on the local network (DNS-SD, multicast extensions) |
| 8553 | DNS Attrleaf Changes: Fixing Specifications That Use Underscored Node Names | 8145 | Kinds of record and conventions for using them: passed through as bytes (RFC 3597) |
| 8749 | Moving DNSSEC Lookaside Validation (DLV) to Historic Status | 6840 | History, measurement, formats and background reading |
| 9103 | DNS Zone Transfer over TLS | 7766 | Running servers that hold zones, and moving zones between them |
| 9157 | Revised IANA Considerations for DNSSEC | 5155 | How the name space is governed |
| 9471 | DNS Glue Requirements in Referral Responses | 1034 | For resolvers that walk the tree of names themselves: ours asks ones that do |
| 9499 | DNS Terminology | 2308 | History, measurement, formats and background reading |

## What the DNS is carried by

| RFC | Title | Standing | What is known |
|---|---|---|---|
| 9110 | HTTP Semantics | not examined | HTTP itself: done by Windows' HTTP client (WinHTTP), not by us. |
| 9111 | HTTP Caching | not examined | HTTP's caching. A DoH answer may be cached by HTTP for as long as its shortest TTL; whether WinHTTP ever serves ours from a cache of its own has not been looked at. |
| 9113 | HTTP/2 | not examined | HTTP/2: WinHTTP's. Many questions share one connection; how many at once it allows was not measured. |
| 9114 | HTTP/3 | not used | HTTP/3. |
| 9000 | QUIC: A UDP-Based Multiplexed and Secure Transport | not used | QUIC. |
| 9001 | Using TLS to Secure QUIC | not used | TLS inside QUIC: what DoH over HTTP/3 would use (WinHTTP's and Windows', as for HTTP/2's TLS). Added 2026-12-02 from the chain of RFC 9250. |
| 9846 | The Transport Layer Security (TLS) Protocol Version 1.3 | not examined | TLS 1.3 (replaces RFC 8446): Windows' (SChannel). Which version and ciphers are actually agreed with each resolver was not recorded. |
| 9325 | Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS) | not examined | Recommendations for using TLS safely: Windows' defaults, not checked against it. |
| 5652 | Cryptographic Message Syntax (CMS) | kept | CMS, the form of the signature beside IANA's file of the root's keys (RFC 9718): checked with Windows' own cryptography (`iana.rs`, `signed_by_icann`: CryptVerifyDetachedMessageSignature, then a chain engine whose only roots are ICANN's). Added 2026-12-02 from the chain of RFC 9718. |
| 5280 | Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile | kept | Certificates: checked by Windows, and experiment 021 pins which authorities may vouch for a pinned host. |
| 9525 | Service Identity in TLS | not examined | That the certificate is for the name asked for: Windows'. |
| 6960 | X.509 Internet Public Key Infrastructure Online Certificate Status Protocol - OCSP | not examined | Whether a certificate has been revoked: Windows' policy, not looked at. |
| 7301 | Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension | not examined | The TLS extension that says HTTP/2 is wanted: WinHTTP's. |
| 9293 | Transmission Control Protocol (TCP) | not examined | TCP: Windows'. Ours to get right is only what RFC 7766 and 9210 ask. |
| 768 | User Datagram Protocol | kept | UDP: one question in, one answer out, to the address it came from. |
| 8085 | UDP Usage Guidelines | not examined | How a program should use UDP (no bursts, no amplification). Ours answers only this computer. |
| 8900 | IP Fragmentation Considered Fragile | partly | Fragmented packets are fragile: see RFC 9715 in the list above. |
| 1123 | Requirements for Internet Hosts - Application and Support | not examined | What every host's resolver must do (section 6.1): try TCP after a cut answer, keep answers, time out. Written for the asker's side, which is Windows'. |
| 8305 | Happy Eyeballs Version 2: Better Connectivity Using Concurrency | not used | Trying IPv6 and IPv4 together and taking the first: the resolvers are reached by whatever WinHTTP picks. |
| 6724 | Default Address Selection for Internet Protocol Version 6 (IPv6) | not examined | Which of several addresses to use: Windows'. It decides whether an answer's IPv6 or IPv4 address is tried first, whatever order we give them in. |
| 6890 | Special-Purpose IP Address Registries | partly | The registries of addresses that are not public: the rebinding guard (`wire::not_public`, refusing them for public names since 2026-12-02) and its count know the private, shared, loopback, link-local and unique-local ranges; not checked against the whole registry. |
| 7050 | Discovery of the IPv6 Prefix Used for IPv6 Address Synthesis | not examined | Finding out that the network translates IPv6 to IPv4: see RFC 8880 above. |
| 4861 | Neighbor Discovery for IP version 6 (IPv6) | not examined | IPv6 neighbour discovery, by which a router can name a resolver: Windows'. See RFC 9463 above. |
| 2131 | Dynamic Host Configuration Protocol | not examined | DHCP, by which a network names its resolver: Windows'. The product's concern is that the name it gives does not replace ours while connected. |

## The rest, and why each does not bind us

**Not about the DNS (matched by a word in the title)** (28): 8, 46, 304, 316, 356, 377, 382, 384, 402, 569, 647, 823, 902, 2242, 2378, 2776, 3927, 4438, 4936, 6154, 6529, 6557, 7808, 8099, 8457, 8579, 9636, 9844.

**Other signature algorithms: not supported, so such zones are unsigned to us** (3): 5933, 9558, 9563.

**For resolvers that walk the tree of names themselves: ours asks ones that do** (5): 7901, 8806, 9471, 9539, 9609.

**Telephone numbers in the DNS (ENUM)** (30): 3403, 3405, 3482, 3762, 3764, 3953, 3958, 4002, 4114, 4355, 4414, 4415, 4725, 4769, 4969, 4979, 5028, 5067, 5076, 5105, 5278, 5333, 5346, 5483, 5526, 5527, 6116, 6117, 6118, 6315.

**Registries and registrars (EPP, RDAP, registration)** (11): 3743, 4290, 4713, 5731, 5910, 5992, 6927, 9022, 9095, 9803, 10037.

**International names: done by the program that shows the name, before it reaches us as ASCII** (15): 2825, 3492, 4185, 4690, 5890, 5891, 5892, 5893, 5894, 5895, 6055, 6452, 6912, 8753, 9233.

**Finding services on the local network (DNS-SD, multicast extensions)** (16): 3832, 6763, 6804, 7216, 7558, 8222, 8490, 8764, 8765, 8766, 8777, 8801, 8882, 9540, 9664, 9665.

**How a network tells a computer its resolver, or registers the computer's name (DHCP, PPP, IKE, router advertisements)** (14): 1877, 3646, 4339, 4701, 4702, 4703, 4704, 6440, 6731, 7393, 8106, 8598, 9464, 9704.

**Running servers that hold zones, and moving zones between them** (21): 1794, 1995, 1996, 2136, 2182, 3007, 3258, 4892, 5936, 6168, 7314, 7534, 7535, 7720, 8483, 8976, 9103, 9199, 9432, 9660, 9859.

**Running signed zones: keys, rollovers, parent and child** (12): 4471, 4956, 6781, 6841, 7344, 7477, 7583, 8078, 8901, 9615, 9975, 10026.

**Signing messages between servers (TSIG, SIG(0), TKEY)** (3): 2930, 2931, 3645.

**Kinds of record and conventions for using them: passed through as bytes (RFC 3597)** (59): 1101, 1183, 1464, 1706, 1712, 1876, 2163, 2219, 2230, 2345, 2352, 2517, 2539, 2540, 2782, 2874, 3123, 3596, 4018, 4025, 4027, 4255, 4398, 4501, 5509, 5679, 5782, 5864, 6394, 6471, 6594, 6641, 6698, 6742, 7043, 7218, 7479, 7505, 7553, 7671, 7672, 7673, 7712, 7929, 8000, 8005, 8162, 8552, 8553, 8567, 8659, 8904, 8958, 9102, 9108, 9799, 9849, 9886, 10023.

**Looking addresses up backwards, and the `arpa` zones** (10): 2317, 3172, 3681, 4183, 5158, 5855, 7745, 8501, 9120, 9965.

**How the name space is governed** (11): 1591, 2146, 2826, 3071, 4955, 6014, 6725, 6895, 7085, 8128, 9157.

**Other encrypted or unusual transports, not used** (2): 8094, 9953.

**History, measurement, formats and background reading** (37): 756, 881, 897, 921, 953, 1383, 1401, 1535, 1611, 1612, 1713, 1912, 2694, 3130, 3197, 3363, 3364, 3467, 3833, 4074, 4367, 4431, 4472, 4986, 5074, 5507, 6305, 6950, 7129, 8244, 8324, 8427, 8618, 8749, 8932, 9499, 9726.

Sorting these was by their titles, by rule (`SORTED_BY_TITLE`), and a
title can mislead. "Passed through as bytes" is a claim about us that
one test stands behind (thirteen kinds of record in the virtual
machine), not one test for each kind.
