"""Write RFCS.md: every RFC about the DNS, and where this resolver stands on it.

    python -I -B scripts/rfc_ledger.py            write RFCS.md
    python -I -B scripts/rfc_ledger.py --check    fail if RFCS.md is not what this would write

The list of RFCs is not from memory. `rfcs/index.tsv` is cut from the
RFC Editor's own index (https://www.rfc-editor.org/rfc-index.xml) by
`scripts/rfc_ingest.py`: every entry whose working group is one of the
DNS ones or whose title names the DNS, with its status, what has
replaced it, what updates it and whether errata are reported.
`rfcs/below.tsv` is the same for RFCs about what the DNS is carried by,
chosen by hand (`BELOW`) and their titles taken from the same index.
`rfcs/source.txt` says when the index was read.

What is from judgement is in this file: which RFCs bind a resolver of
our kind (`OURS`, each with where we stand and how that is known), and
the rules that sort the rest (`SORTED_BY_TITLE`). Every RFC in the
index that has not been replaced is put in exactly one place; one that
no rule places stops the script, so that a new RFC cannot go unsorted.

Standing is one of:
  kept          done, and a test or a run named that shows it
  partly        some of it; the note says which part is missing
  not kept      it binds us and we do not do it
  otherwise     it binds us and we do otherwise, on purpose; the note says why
  not examined  it may bind us; nobody has read it against the code
  not used      a choice it offers that we have not taken
"""

import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent

# number: (standing, note). The notes say what is known and how.
OURS = {
    # --- the protocol, and being a proxy for it ---
    1034: ("partly", "A forwarder: it reads the header and the question and passes the rest as bytes. Not read against the code line by line."),
    1035: ("partly", "As 1034. 200,000 damaged messages do no harm to anything that reads or writes one (`wire.rs`, `damaged_messages_are_harmless`). An operation that is not a question is answered 'not implemented' and a question that cannot be read 'format error', at once (`serve.rs`, `rfc5625_6_3...`); an answer sent to us is never answered. Not read against the code line by line."),
    2181: ("partly", "Clarifications. Section 8: a time with its highest bit set is no time (`wire.rs`, `a_time_with_its_highest_bit_set...`); section 9: an answer cut short is not kept (`serve.rs`, `rfc5625_4_4_an_answer_that_arrives_cut_short...`). The rest (which answer to believe over which) does not arise for whole messages kept by their least time, and has not been gone through."),
    3425: ("kept", "Inverse queries are obsolete: answered 'not implemented' (`serve.rs`, `rfc5625_6_3...`)."),
    3597: ("kept", "Records of kinds we do not know are passed on as bytes: 28 kinds in 9 classes through the listener, and an answer with unknown records and no compression comes back byte for byte (`serve.rs`, `rfc5625_4_2...`). Thirteen kinds through Windows' DNS Client in the virtual machine (README, run 3)."),
    4343: ("kept", "Names are compared without regard to case: lowered for the memory's key, and an answer's question compared ignoring case. The asker's own spelling comes back in its answer, byte for byte (`ask.rs`, `forty_at_once...`)."),
    5625: ("partly", "**The one written for us.** Gone through point by point on 2026-12-01, a test for each in `serve.rs` (`rfc5625_...`): 4.1 flags, 4.2 compression, 4.3 any kind and class, 4.4 truncation and the mark for it, 4.4.1 TCP, 4.4.2 EDNS, 4.4.3 4,096 bytes by UDP, 4.5 signed messages passed on as they came (`ask.rs`), 6.1 each asker its own answer, 6.2 this computer's own address only, 6.3 an error answer in place of silence. Not done, on purpose: section 3 asks a proxy to be transparent, and this one keeps answers, asks several resolvers, answers local names itself and writes the question afresh; 4.4.1 asks that a question by TCP go on by TCP, and ours go on by HTTPS; section 5 is about DHCP, which this does not serve."),
    6891: ("kept", "EDNS, as a hop of its own: a version other than 0 is answered 'bad version'; two records are a format error; a question with a record is answered with one, and one without, without; the asker's options stay here and ours go up; the size each side says it takes is honoured; an answer's code is read in full (`serve.rs`, `rfc5625_4_4_2...`; `wire.rs`, `an_answers_code_is_read_in_full`)."),
    7766: ("partly", "TCP as well as UDP: several questions down one connection, each answered (`serve.rs`, `rfc7766_and_rfc9210...`). One at a time, in the order asked: the RFC's words are that a server 'SHOULD process TCP queries concurrently'."),
    9210: ("partly", "TCP in operation: at most so many connections, an idle one closed after a time, one past the limit closed at once (`serve.rs`, `rfc7766_and_rfc9210...`). The limits are fixed in the program, not settings; the idle time is not told to the asker (RFC 7828)."),
    8482: ("kept", "Questions for 'any' kind. Read 2026-12-01: it is about how the one who holds the records may answer (with some, or with a made-up record that says 'ask for what you want'). Without checking of signatures ours passes the question on and the answer back, and keeps that answer for that question alone, never to answer a question for one kind from it (`serve.rs`, kind 255 among those in `rfc5625_4_2_and_4_3...`). With checking it declines here ('not implemented', reason 'not supported'), as 4.1 allows ('MAY decline to provide a conventional ANY response'): no answer to 'any' can be held to a signature as the answer to it, and until 2026-12-01 ours called such answers wrongly signed (found beside Unbound; `what_is_no_kind_of_record...` in `validate.rs`)."),
    9619: ("kept", "One question to a message: none, two or 65,535 are a format error (`serve.rs`, `rfc5625_6_3...`)."),
    6604: ("kept", "The result code of an answer reached through an alias is about the last name in the chain: 'no such name' with an alias in it is kept for the question asked, not for the name whatever is asked of it (`ask.rs`, `an_alias_to_a_name_that_is_not_there...`). And (3) the proof that follows an alias is for the chain's last name: hickory checked it for the name asked and refused every such answer from another zone as wrongly signed, until 2026-12-02 (experiment 023's rules.toml; recordings `alias-nodata-*`; found by `scripts/disagree.py`)."),
    8945: ("kept", "Signatures over whole messages (TSIG). We neither sign nor check; what RFC 5625 asks of a proxy is that such a message go on as it came, and its answer back likewise, and nothing of it be kept (`ask.rs`, `a_message_with_a_signature_over_it...`)."),
    9267: ("partly", "Known ways of getting record parsing wrong (pointers that loop, lengths that lie). Ours reads little and survives 200,000 damaged messages in every function that reads or writes one. hickory reads everything: it has been fed every recorded answer with each signed bit changed in turn (`validate.rs`) and never came to harm, which is damage of one kind only, in the records' data and not in their framing."),
    1536: ("not examined", "Old list of common errors: retrying without end, answers believed from anywhere."),
    4697: ("not used", "Misbehaviour seen in resolvers. Read 2026-12-01: its recommendations are for resolvers that walk the tree of names themselves (which servers to stop asking, and when). The one that reaches us, not asking again and again for what failed, is RFC 9520's, and is kept."),
    8906: ("kept", "How a server must answer what it does not understand. Sections 3 and 4 read on 2026-12-01 and each point that applies to something answering questions tested (`serve.rs`, `rfc8906_...`, `rfc5625_...`): unknown kinds, classes, flags and operations are answered; a flag not understood is not copied to the answer; 'bad version' is an answer; EDNS options and flags not understood are ignored and not sent back; an answer cut short still carries an EDNS record and is no longer than the asker takes; an EDNS question always gets an EDNS answer, 'signatures wanted' as the asker set it; TCP is not held to the UDP size."),
    5452: ("partly", "Forged answers: towards the resolvers we speak HTTPS, where this does not arise. Towards the asker we listen on this computer alone, and each asker gets the answer to its own question under its own number (`serve.rs`, `rfc5625_6_1...`). Not examined beyond that."),
    5358: ("kept", "Not to be usable for attacking others: it refuses to listen anywhere but on a loopback address (`serve.rs`, `rfc5625_6_2...`), and never answers an answer."),
    # --- what is remembered ---
    2308: ("kept", "'No such name' and 'nothing of that kind' are kept, for the zone's own time and at most five minutes; 'no such name' for the whole name (`cache.rs` tests)."),
    8767: ("partly", "Answers past their time. Kept: one given past its time says thirty seconds (the RFC's MUST is 'more than nothing', thirty its recommendation), and is marked stale for an asker that can read the mark (`ask.rs` tests). Otherwise than the RFC's own example: that waits for a fresh answer first (1.8 seconds) and falls back to the old one; ours, within an hour past the time, gives the old one at once and asks behind, as the owner chose on 2026-11-30 ('serve stale while re-asking i like'). Beyond an hour it is as the RFC's example, to a day. The times are fixed in the program; the RFC would have the longest of them a setting."),
    9520: ("kept", "Failures are remembered: five seconds, doubling to five minutes, when a resolver says it cannot say; one second, doubling to thirty, when nobody answers; never in place of an answer that can still be given; forgotten when the caller says the connection changed (`cache.rs`, `a_failure_is_kept_briefly...`; `ask.rs`, `when_nobody_answers...`, `a_resolver_saying_it_cannot_say...`). The times are fixed in the program, where the RFC would have the least of them a setting. A signature that fails is remembered by the validator for a minute (hickory's)."),
    8020: ("not used", "'No such name' means nothing beneath it either. We keep it for the name asked, not for names under it."),
    8198: ("not used", "Answering 'no such name' from proofs already held. Needs the proofs understood; the validator has them and the memory does not."),
    9077: ("not used", "How long a proof of 'not there' lives. Read 2026-12-01: for those who sign zones, and for resolvers that answer new questions out of proofs they hold (RFC 8198), which ours does not."),
    # --- transport, and what it gives away ---
    8484: ("partly", "DNS over HTTPS: POST of `application/dns-message`, question number 0 as it asks, and the same question from any asker the same bytes. What it says about HTTP's own caching is not examined."),
    7830: ("kept", "Padding of questions (`wire.rs`, `outgoing`)."),
    8467: ("partly", "How much to pad: questions to 128 bytes as it recommends. Its advice for answers is the resolvers' to follow; theirs arrive padded to 468 and the padding is taken off."),
    7858: ("not used", "DNS over TLS."),
    9250: ("not used", "DNS over QUIC."),
    8310: ("partly", "How strictly an encrypted resolver must be known to be the right one. Read 2026-12-01: ours is its 'strict' way: each resolver's name is written into the program, its certificate must be for that name (Windows checks), and there is no falling back to asking unencrypted. That a wrong certificate is in fact refused is Windows' doing and is not tested here."),
    9230: ("not used", "Oblivious DoH: a relay between us and the resolver, so that no one party sees both who asks and what. Would answer 'the resolver knows what we ask'."),
    7871: ("kept", "Client subnet: none is added, and one sent by the asker does not go up: the question for a resolver is written afresh with no option but padding (`ask.rs`, `what_goes_to_a_resolver...`; `serve.rs`, `rfc5625_4_4_2...`)."),
    9156: ("not used", "Asking each server only for as much of the name as it needs: for resolvers that walk the tree themselves. Ours hands the whole name to a resolver that does."),
    9076: ("not examined", "What the DNS gives away, and to whom. The README's notes on what each resolver learns are ours, not checked against this."),
    7873: ("not used", "Cookies against forged packets: for UDP. Not offered to the asker, and an asker's cookie is not sent on (tested)."),
    9018: ("not used", "How servers make those cookies so that several machines agree."),
    7828: ("not used", "Keeping a TCP connection open by agreement."),
    5001: ("not used", "Asking a server which of its machines answered."),
    # --- names that are not asked for like other names ---
    6761: ("kept", "`localhost` is answered with the loopback address, and with nothing for any other kind; `invalid` and `test` with 'no such name'; none of them leaves (`wire.rs`, `names_that_stay_here`; `validate.rs`, `what_is_local...`). In the RFC's words, read 2026-12-01. It also asks for a setting to let `test` names and the private reverse names go upstream on networks that serve them: there is none. `example` names are asked for like any name, as it says."),
    6762: ("kept", "`local` never leaves, answered 'no such name' at once, as the RFC asks of a caching resolver; such names have their own way of being asked, which is Windows' to do."),
    7686: ("kept", "`onion` never leaves: 'no such name' (the RFC's word for a caching resolver is MUST)."),
    8375: ("partly", "`home.arpa` never leaves, answered 'no such name' here, as the RFC asks of a proxy by default (it points to RFC 6303). It also asks that this can be set to go to a server on the home network instead: there is no such setting."),
    6303: ("partly", "The names by which private addresses are looked up backwards never leave (`validate.rs`, `what_is_local...`). The RFC asks for an empty zone of each, which is 'no such name' with the zone's SOA record so that the asker knows how long to remember it: ours carries no such record. And it asks for a way to switch this off, zone by zone, for networks that do serve these names: there is none."),
    7793: ("kept", "The same for a carrier's shared range."),
    9476: ("otherwise", "`alt` is for names that are not the DNS's at all. **The RFC says a caching resolver should treat them like any other name** (3.2, point 4), which is to ask the root and be told there is no such name. Ours answers that itself and asks nobody: the answer is the same, and a name somebody typed into another naming system is not sent to three resolvers. (First written here as what the RFC asks. It is not; read on 2026-12-01.)"),
    9462: ("kept", "`resolver.arpa` never leaves, and is answered 'there, with nothing of that kind', which is what the RFC asks of a resolver that has no encrypted way of its own to offer; its words for a forwarder are that it 'SHOULD NOT forward queries for resolver.arpa (or any subdomains) upstream' (`wire.rs`, `names_that_stay_here`). Before 2026-12-01 the question was passed on and a public resolver answered with a description of itself."),
    9606: ("not used", "A record by which a resolver tells its askers what it does (encrypts, minimises, explains errors). Asked for under `resolver.arpa`, which stays here: we say nothing."),
    9461: ("not used", "How a resolver describes its encrypted ways. We describe none: the asker is this computer."),
    9463: ("not examined", "Resolvers named by the network (DHCP, router advertisements). Windows' to act on; whether it then goes round us is not examined."),
    8880: ("not used", "`ipv4only.arpa`, by which a computer finds out whether its network translates IPv6 to IPv4. Read 2026-12-01: it binds the asker's side (the question must go to the resolver the network itself named, round any other) and resolvers that do DNS64, which ours does not. Passed on like any name; the answer then describes the resolver's network, which through a tunnel is the right one."),
    6147: ("not examined", "DNS64. Not done here; on a network that depends on it, names with no IPv6 address of their own would not resolve to one."),
    2606: ("partly", "Reserved names: `test`, `invalid`, `localhost` stay here; `example` is asked for like any name."),
    4795: ("not used", "LLMNR, Windows' older way of asking the local network. Not ours to answer."),
    # --- checking signatures (hickory's validator, over our asking) ---
    4033: ("partly", "DNSSEC, as hickory 0.26.4 does it, over our asking. 49 real zones judged as expected (experiment 024, `scripts/algorithms.sh`); eleven real chains recorded and checked again offline; and 249,283 changes of one signed bit, none of which was let through, with ring and with Windows' cryptography alike (`validate.rs`, `every_bit_of_everything_signed`). Not read against the RFC."),
    4034: ("partly", "As 4033. A signer's name is the same name in any capitals (6.2), which the tampering test had to learn."),
    4035: ("partly", "As 4033, and for what is ours: an answer goes to the asker only if its signatures hold or it is proved unsigned, and it is the very message that was judged (`validate.rs`, `what_is_served_is_what_was_judged`, `the_answer_in_hand_is_the_one_that_is_judged`); signatures and proofs are taken out for an asker that did not ask for them (3.2.1); 'checking disabled' is copied back and such an asker's answer is not judged (3.2.2); 'authentic data' is set only when we checked and it holds (3.2.3) (`the_two_flags_of_checking_mean_what_they_say`). Signatures out of date and not yet in date are refused."),
    3225: ("kept", "The bit by which signatures are asked for: set on every question of our own, kept apart in the memory, and copied to the answer for an asker that set it (`serve.rs`, `rfc8906...`)."),
    3226: ("kept", "Room for signed answers: the validator's answers are not cut to a packet."),
    4509: ("kept", "SHA-256 in the parent's record of a child's key (seen)."),
    5155: ("partly", "Hashed proof that a name is not there. Checked and held for a name that is not there and for a name with nothing of the kind asked (recorded chains, replayed and tampered with in `validate.rs`); broken hash, broken chain, broken signature, wrong salt all refused (seen on the real test zones). 9.2 (no 'authentic data' when the next closer name is covered by an opt-out record): hickory called such a proof secure, so this resolver set the flag on every 'no such name' from most top zones; kept since 2026-12-02 (rules.toml; recording `opt-out-no-name`; found by `scripts/disagree.py`, where no public resolver set it)."),
    5702: ("kept", "RSA with SHA-256 and SHA-512 (seen)."),
    6605: ("kept", "ECDSA P-256 and P-384 (seen)."),
    8080: ("partly", "Ed25519 kept (seen). Ed448 not checked by either library: such zones are taken as unsigned."),
    6840: ("partly", "Clarifications to DNSSEC. Read 2026-12-01 for what a validating resolver must do. Kept: failures are remembered (the 'BAD cache'); any one signature that holds is enough; 'authentic data' only to an asker that set that flag or asked for signatures (5.8); our own questions carry 'checking disabled' (5.9) and an asker's own is honoured. Not gone through: the rest of it, which is hickory's. 5.4 (any valid signature is enough) was not kept until 2026-12-02: a set with a spare signature was refused as unsettled (`validate.rs`, `check_for`; recording `two-signatures-no-name`)."),
    9364: ("partly", "DNSSEC as current best practice: in substance a list of the RFCs that make it up. Each one it names that binds a validator is in this ledger (the two lists compared on 2026-12-01), and stands as its own entry says."),
    9276: ("kept", "Proofs made with too many rounds of hashing are not trusted: above 100 the answer is unsigned, above 500 refused (hickory's limits; 200 rounds seen as unsigned)."),
    9904: ("partly", "Read 2026-12-01: which algorithms to use and to implement is from now on said in IANA's registry and to be followed from there. Ours are whatever hickory's code lists; that list has not been held against the registry (and differs at least for SHA-1: see 9905)."),
    9905: ("partly", "**SHA-1 is retired from DNSSEC.** Its words: a validator's code must still be able to check algorithms 5 and 7, and whoever runs it 'MUST treat DNSSEC signing algorithms RSASHA1 and RSASHA1-NSEC3-SHA1 as unsupported, rendering responses insecure if they cannot be validated by other supported signing algorithms'. Kept in the build of experiment 025, where one rule on hickory makes it a setting, off unless switched on (`scripts/sha1.sh` there: such zones unsigned, whether their signatures fit or not). Not kept in the builds of 023 and 024, which use hickory as published. Which becomes the product's is not decided."),
    9906: ("kept", "GOST signatures retired: never supported, such zones are unsigned."),
    3110: ("kept", "RSA/SHA-1: still checked (see 9905)."),
    2536: ("kept", "DSA: not supported; such a zone is taken as unsigned (seen)."),
    5011: ("partly", "**The root's key changes from time to time, and a validator is meant to learn the new one by itself.** Done 2026-12-02 (`roots.rs`; the owner: 'RFC 5011 as written'): the root's key set looked at as it passes to the validator and asked for when due (2.3, a day for the root's); a new key trusted when seen again in a checked set thirty days on (2.2, 2.4.1); a waiting key's wait ended by a checked set without it, or by the revoking of every key that vouched for it; a revoked key dropped at once and for good on its own signature (2.1); a trusted key no longer listed kept until revoked; what is held written to a file and read at start. Tests in `roots.rs` and `validate.rs` (a made-up root signed with Ed25519, its clock run forward; the real set recorded with `ietf-a`), seventeen entries in `each_fix_out.sh`. Not as written: section 5 (every key revoked: treat as unsigned). The owner chose instead to learn the keys anew from IANA's file (RFC 9718, built the same night); if that cannot be had, everything signed is refused. The product's file, writable by the system alone, not yet."),
    9718: ("kept", "Where the root's keys are published: a file at data.iana.org of the digests of the root's keys, past, present and to come, with the dates each may be used between, and a detached CMS signature chaining to ICANN's own authority. Done 2026-12-02 (`iana.rs`; the owner's choice for when nothing held can check the root's key set): fetched once a day at most, its host's address asked without checking (iana.org is signed, and nothing signed can be checked then); believed only if its HTTPS certificate holds (Windows', a root added on this computer refused) and ICANN's signature holds (crypt32, trusting ICANN's two roots built in and nothing else; the roots fetched from IANA and found the same as Unbound's built-in copies); a digest used only between its dates (4.1.1) and only where a key given is the one digested (4.1.2); a key taken only if it signs the root's set itself. Tests in `iana.rs` and `validate.rs` (the file and signature as recorded 2026-12-02; the same verdicts as OpenSSL's on the file, one digit changed, and the wrong root); nine entries in `each_fix_out.sh`. Live: a copy holding only 20326 learnt 38696 over HTTPS and checked names as signed. Not looked at: whether ICANN's certificates are revoked."),
    8145: ("not used", "Telling the root which keys we trust."),
    8509: ("not used", "A test name by which a user can see which root key a resolver trusts."),
    7646: ("not used", "A list of zones known to be broken, to be let through. No such list: a broken zone does not resolve."),
    8027: ("not examined", "What to do when the network in the way breaks DNSSEC (drops signatures, blocks TCP). Ours asks over HTTPS, which avoids most of it."),
    9567: ("not used", "Reporting a zone's broken signatures to an address the zone names. Not done; it would tell that address what was asked for here."),
    1982: ("partly", "Arithmetic on numbers that wrap round: how a signature's dates are compared. hickory's. Recorded chains are refused forty days before and a year after they were signed (`validate.rs`, `recorded_chains_check_as_they_did`); the wrap itself (the year 2106) is not tested."),
    8914: ("partly", "Saying why. Given: 'signed and the signatures do not hold' (6), 'nobody answered' (23), 'this answer is past its time' (3, 19); a resolver's own reasons are passed on (`ask.rs` tests). Not given: which of the validator's findings it was (a signature out of date, a key missing)."),
    9824: ("kept", "A newer, shorter proof that a name is not there: 'the name is there, with nothing but a mark that it is not' (kind 128). ietf.org answers this way; its answer is checked and held (recorded: `harness/src/recorded/ietf-no-name.txt`, replayed by `validate.rs`). The asker is told 'nothing of that kind' as the resolver said it, not 'no such name'."),
    4470: ("not examined", "Proofs made on the fly, covering as little as possible."),
    6975: ("not used", "Telling servers which algorithms we understand."),
    4592: ("partly", "Wildcards. Read 2026-12-02 with RFC 4035 5.3.4: an answer made from a wildcard needs proof that the name asked for, and any name between it and the wildcard's parent, do not exist. hickory called every such answer with NSEC bogus when the name was one label under the wildcard's parent, and did not check for a closer name; mended by rules.toml (\"wildcard-answer\"), also through an alias. Tests: `recorded_chains_check_as_they_did` (go-vip.net with NSEC, www.nasa.gov through an alias, forpsi.com with NSEC3, where the wildcard is an alias), `a_wildcard_answers_only_where_no_closer_name_exists` (the real answer replayed under a name that exists, refused), `an_alias_is_no_proof_about_its_target` (no data from a wildcard). Missing: an answer made from a wildcard with NSEC3 reached through an alias, never seen."),
    6672: ("partly", "DNAME: a whole subtree renamed. Read 2026-12-02: the CNAME a server makes from a DNAME is never signed, and the DNAME's signature and that it makes the CNAME are proof enough (5.3.1). hickory has no DNAME and refused every name reached through a signed one; mended by rules.toml (\"dname\"): such a CNAME takes the DNAME's proof, and nothing is asked on the side. Tests: `recorded_chains_check_as_they_did` (www.lancaster.ac.uk), `a_cname_made_from_a_dname_is_believed_only_if_the_dname_makes_it` (another target, no DNAME, a second CNAME: each refused). Missing: a DNAME in an unsigned zone (to be unsigned, not wrong) not recorded; an answer with the DNAME and no CNAME is passed on as it came (this resolver makes no CNAME of its own)."),
    # --- carried, with a consequence worth a line ---
    9460: ("partly", "SVCB and HTTPS records: passed through as bytes. They can carry addresses ('hints'), which our look for private addresses in answers does not read."),
    9848: ("kept", "Keys for Encrypted Client Hello travel in those records: passed through untouched."),
    10029: ("not used", "Several kinds asked for in one question, by an EDNS option. The asker's options stay here (RFC 6891: a hop of its own), so such a question is answered for its one kind as if the option were not there, which is how anything that does not know an option is to treat it (RFC 8906, 3.2.3)."),
    10001: ("partly", "Read 2026-12-01: for those who run resolvers where IPv4 and IPv6 are mixed. Its one rule with MUST NOT, not forwarding in a circle, cannot arise here. The point that touches us: ours reaches its resolvers by IPv4 addresses written into the program, so on a network with IPv6 alone it reaches nobody. Not handled."),
    9715: ("partly", "Keeping answers out of fragmented packets: answers by UDP are cut to what the asker said it takes, with 'ask again by TCP' (`serve.rs`, `rfc5625_4_4...`). No ceiling of our own (1,232 bytes is the usual advice); on this computer's own address nothing is fragmented."),
}

# Sections of OURS, in the order shown.
SECTIONS = [
    ("The protocol, and being a proxy for it", [1034, 1035, 2181, 3425, 3597, 4343, 5625, 6891, 7766, 9210, 8482, 9619, 6604, 8945, 9267, 1536, 4697, 8906, 5452, 5358]),
    ("What is remembered", [2308, 8767, 9520, 8020, 8198, 9077]),
    ("Transport, and what it gives away", [8484, 7830, 8467, 9715, 10001, 7858, 9250, 8310, 9230, 7871, 9156, 9076, 7873, 9018, 7828, 5001]),
    ("Names that are not asked for like other names", [6761, 6762, 7686, 8375, 6303, 7793, 9476, 9462, 9606, 9461, 9463, 8880, 6147, 2606, 4795]),
    ("Checking signatures", [4033, 4034, 4035, 3225, 3226, 4509, 5155, 5702, 6605, 8080, 3110, 2536, 6840, 9364, 9276, 9904, 9905, 9906, 5011, 9718, 8145, 8509, 7646, 8027, 8914, 9567, 1982, 9824, 4470, 6975, 4592, 6672]),
    ("Carried through, with a consequence", [9460, 9848, 10029]),
]

# What the DNS is carried by: (number, standing, note). Titles from rfcs/below.tsv.
BELOW = [
    (8484, None, None),
    (9110, "not examined", "HTTP itself: done by Windows' HTTP client (WinHTTP), not by us."),
    (9111, "not examined", "HTTP's caching. A DoH answer may be cached by HTTP for as long as its shortest TTL; whether WinHTTP ever serves ours from a cache of its own has not been looked at."),
    (9113, "not examined", "HTTP/2: WinHTTP's. Many questions share one connection; how many at once it allows was not measured."),
    (9114, "not used", "HTTP/3."),
    (9000, "not used", "QUIC."),
    (9001, "not used", "TLS inside QUIC: what DoH over HTTP/3 would use (WinHTTP's and Windows', as for HTTP/2's TLS). Added 2026-12-02 from the chain of RFC 9250."),
    (9846, "not examined", "TLS 1.3 (replaces RFC 8446): Windows' (SChannel). Which version and ciphers are actually agreed with each resolver was not recorded."),
    (9325, "not examined", "Recommendations for using TLS safely: Windows' defaults, not checked against it."),
    (5652, "kept", "CMS, the form of the signature beside IANA's file of the root's keys (RFC 9718): checked with Windows' own cryptography (`iana.rs`, `signed_by_icann`: CryptVerifyDetachedMessageSignature, then a chain engine whose only roots are ICANN's). Added 2026-12-02 from the chain of RFC 9718."),
    (5280, "kept", "Certificates: checked by Windows, and experiment 021 pins which authorities may vouch for a pinned host."),
    (9525, "not examined", "That the certificate is for the name asked for: Windows'."),
    (6960, "not examined", "Whether a certificate has been revoked: Windows' policy, not looked at."),
    (7301, "not examined", "The TLS extension that says HTTP/2 is wanted: WinHTTP's."),
    (9293, "not examined", "TCP: Windows'. Ours to get right is only what RFC 7766 and 9210 ask."),
    (768, "kept", "UDP: one question in, one answer out, to the address it came from."),
    (8085, "not examined", "How a program should use UDP (no bursts, no amplification). Ours answers only this computer."),
    (8900, "partly", "Fragmented packets are fragile: see RFC 9715 in the list above."),
    (1123, "not examined", "What every host's resolver must do (section 6.1): try TCP after a cut answer, keep answers, time out. Written for the asker's side, which is Windows'."),
    (8305, "not used", "Trying IPv6 and IPv4 together and taking the first: the resolvers are reached by whatever WinHTTP picks."),
    (6724, "not examined", "Which of several addresses to use: Windows'. It decides whether an answer's IPv6 or IPv4 address is tried first, whatever order we give them in."),
    (6890, "partly", "The registries of addresses that are not public: the rebinding guard (`wire::not_public`, refusing them for public names since 2026-12-02) and its count know the private, shared, loopback, link-local and unique-local ranges; not checked against the whole registry."),
    (7050, "not examined", "Finding out that the network translates IPv6 to IPv4: see RFC 8880 above."),
    (4861, "not examined", "IPv6 neighbour discovery, by which a router can name a resolver: Windows'. See RFC 9463 above."),
    (2131, "not examined", "DHCP, by which a network names its resolver: Windows'. The product's concern is that the name it gives does not replace ours while connected."),
]

# The rest, sorted by what their titles say. First match wins.
SORTED_BY_TITLE = [
    ("Not about the DNS (matched by a word in the title)", r"ARPA Network|ARPA-like|ARPA Internet Protocol|DARPA Internet|NETED|Time Zone|Special-Use Mailbox|Special-Use Attribute|Topology-Transparent Zone|Fibre.Channel|Zone Announcement|NetWare|IPv4 Link-Local|IPv6 Zone Identifiers|CCSO|Multicast-Scope"),
    ("Other signature algorithms: not supported, so such zones are unsigned to us", r"GOST|SM2"),
    ("For resolvers that walk the tree of names themselves: ours asks ones that do", r"Root Server Local|Priming|Glue Requirements|Recursive-to-Authoritative|CHAIN Query"),
    ("Telephone numbers in the DNS (ENUM)", r"ENUM|Enumservice|E\.164|Number Portability|DDDS|Dynamic Delegation Discovery"),
    ("Registries and registrars (EPP, RDAP, registration)", r"Extensible Provisioning|\(EPP\)|RDAP|Registration Data|Registration and Administration|Registration of Internationalized|Guidelines for Internationalized Domain Names|Variants in Second-Level"),
    ("International names: done by the program that shows the name, before it reaches us as ASCII", r"Internationali[sz]ed|IDNA|Punycode|Unicode|I18N|National and Local Characters|Chinese Domain"),
    ("Finding services on the local network (DNS-SD, multicast extensions)", r"Service Discovery|DNS-SD|Multicast DNS|Discovery Proxy|Push Notifications|Long-Lived Queries|Service Registration Protocol|Stateful Operations|Leases on DNS Updates|DISCOVER"),
    ("How a network tells a computer its resolver, or registers the computer's name (DHCP, PPP, IKE, router advertisements)", r"DHCP|Dynamic Host Configuration|PPP|Router Advertisement|IKEv2|Internet Key Exchange|Provisioning Domain|Port Control Protocol|Host Configuration of DNS|Recursive DNS Server Selection|Local DNS Authority"),
    ("Running servers that hold zones, and moving zones between them", r"Zone Transfer|NOTIFY|Dynamic Update|DNS UPDATE|Secondary DNS|Catalog Zones|Message Digest for DNS Zones|Serial Number|Zone Version|Root Name Service|Large Authoritative|Shared Unicast|Nameserver Operations|AS112|Name Server Instance|Management of Name Servers|Generalized DNS Notifications|EXPIRE Option|Load Balancing|Yeti"),
    ("Running signed zones: keys, rollovers, parent and child", r"Operational Practices|Key Rollover|Trust Maintenance|\bCDS\b|Child-to-Parent|Multi-Signer|DNSSEC Policies|Bootstrapping Using|Delegation Signer \(DS\) Automation|On-line Signing|Opt-In|DNSSEC Experiments|Lookaside|Name Predecessor|Trust Anchor Rollover|Roadblock"),
    ("Signing messages between servers (TSIG, SIG(0), TKEY)", r"TSIG|Transaction Signatures|TKEY|Secret Key|\bGSS\b"),
    ("Kinds of record and conventions for using them: passed through as bytes (RFC 3597)", r"\bRR\b|Resource Record|\bSRV\b|TLSA|\bDANE\b|Authentication of Named Entities|Certificat|SSH|Underscored|Attrleaf|Null MX|\bURI\b|IPsec|Location|Geographical|EUI-|NSAP|String Attributes|Network Names|Diffie-Hellman|Key Exchange Delegation|Detached|\bAPL\b|IPv6 Address Aggregation|Support IP Version 6|Host Identity|Customer Management|Blacklists|DNSBL|Whitelist|DNS Aliases|Oblivious Services|Media Types|Uniform Resource Identifiers|DRIP|_for-sale|Automatic Multicast|MIXER|iSCSI|NFS|\bAFS\b|XMPP|Mobility Services|Location Information Server|Company Name|Legal Names|Directories from DNS|Encrypted Client Hello|ClientHello|S/MIME|OpenPGP|TLS DNSSEC Chain"),
    ("Looking addresses up backwards, and the `arpa` zones", r"IN-ADDR|Reverse DNS|Reverse Zones|Reverse Mapping|IP6\.ARPA|URI\.ARPA|\"arpa\"|Address and Routing Parameter|6to4|eap\.arpa|Networks and Gateways"),
    ("How the name space is governed", r"Structure and Delegation|Top.Level|Unique DNS Root|Categories of Domains|Government Internet Domain|Root Zone Evolution|Dotless|IANA Considerations|IANA Registry|Algorithm Identifier Allocation|Revised IANA|YANG"),
    ("Other encrypted or unusual transports, not used", r"DTLS|CoAP"),
    ("History, measurement, formats and background reading", r"\bMIB\b|debugging|Threat Analysis|State-Of-The-Technology|Role of the Domain Name System|Design Choices|Architectural Considerations|False Assumptions|Tangled Web|Terminology|Privacy Service Operators|Compacted-DNS|JSON|Authenticated Denial of Existence in the DNS|Problem Statement|Tradeoffs|Operational Considerations and Issues with IPv6|Representing Internet Protocol version 6|Common Misbehavior Against DNS Queries for IPv6|Internet of Things|PRISONER|\bIAB\b|Hostname Server|NIC name server|plan and schedule|implementation schedule|Security Problem and Proposed Correction|Operational and Configuration Errors|Resolver Information|Error Reporting|Split DNS|DNS Privacy, Authorization|IP Routing|Selecting Labels|Address Translators"),
]

# Where a title says too little for a rule: number -> the heading it goes under.
BY_HAND = {
    1535: "History, measurement, formats and background reading",
    2874: "Kinds of record and conventions for using them: passed through as bytes (RFC 3597)",
    4431: "History, measurement, formats and background reading",
    5074: "History, measurement, formats and background reading",
    8749: "History, measurement, formats and background reading",
    4955: "How the name space is governed",
    4986: "History, measurement, formats and background reading",
    6014: "How the name space is governed",
    6725: "How the name space is governed",
    6471: "Kinds of record and conventions for using them: passed through as bytes (RFC 3597)",
    6594: "Kinds of record and conventions for using them: passed through as bytes (RFC 3597)",
    2694: "History, measurement, formats and background reading",
    8094: "Other encrypted or unusual transports, not used",
    9102: "Kinds of record and conventions for using them: passed through as bytes (RFC 3597)",
}

SHORT = {"PROPOSED STANDARD": "proposed standard", "INTERNET STANDARD": "standard", "BEST CURRENT PRACTICE": "best practice", "INFORMATIONAL": "informational", "EXPERIMENTAL": "experimental", "HISTORIC": "historic", "DRAFT STANDARD": "draft standard", "UNKNOWN": "early"}


def rows(name: str, width: int) -> list[list[str]]:
    lines = (HERE / "rfcs" / name).read_text(encoding="utf-8").splitlines()
    return [line.split("\t", width - 1) for line in lines if line.strip()]


def ledger() -> str:
    index = {int(r[0]): r for r in rows("index.tsv", 8)}
    read = (HERE / "rfcs" / "source.txt").read_text(encoding="utf-8").splitlines()[1]
    below = {int(r[0]): r for r in rows("below.tsv", 5)}
    current = {n: r for n, r in index.items() if not r[4]}
    listed = [n for _, numbers in SECTIONS for n in numbers]
    assert sorted(listed) == sorted(OURS), "SECTIONS and OURS must name the same RFCs: " + str(set(listed) ^ set(OURS))
    for n in OURS:
        assert n in current, f"RFC {n} is not in the index, or has been replaced: {index.get(n)}"

    placed: dict[str, list[int]] = {title: [] for title, _ in SORTED_BY_TITLE}
    lost = []
    for n, r in sorted(current.items()):
        if n in OURS:
            continue
        if n in BY_HAND:
            assert BY_HAND[n] in placed, f"RFC {n} is sent by hand to a heading that is not there"
            placed[BY_HAND[n]].append(n)
            continue
        for title, pattern in SORTED_BY_TITLE:
            if re.search(pattern, r[7], re.I):
                placed[title].append(n)
                break
        else:
            lost.append(f"{n} {r[7]}")
    assert not lost, "no rule places:\n  " + "\n  ".join(lost)

    counts: dict[str, int] = {}
    for standing, _ in OURS.values():
        counts[standing] = counts.get(standing, 0) + 1
    order = ["kept", "partly", "not kept", "otherwise", "not examined", "not used"]
    out = [
        "# Every RFC about the DNS, and where this resolver stands",
        "",
        "Written by `scripts/rfc_ledger.py`; change that file, not this one.",
        "",
        "The owner (2026-12-01): \"we must ensure we are not a broken proxy nor",
        "broken resolver, I think we'd need to field ALL RFCs relating to DNS",
        "and the like? Also any RFCs relating to how DNS is transported or any",
        "of the other lower layers that can impact it.\"",
        "",
        f"The RFC Editor's index ({read}) has {len(index)} RFCs about the DNS and",
        f"names; {len(index) - len(current)} have been replaced by later ones, leaving {len(current)}. Each of those",
        "is in exactly one place below. The script stops if one is not.",
        "",
        f"- **{len(OURS)} bind a resolver of our kind** (it takes questions from this",
        "  computer, asks public resolvers over HTTPS, keeps answers, and can",
        "  check signatures). Each has a standing and how it is known:",
        "  " + ", ".join(f"{counts.get(s, 0)} {s}" for s in order) + ".",
        f"- **{sum(len(v) for v in placed.values())} do not**, sorted by why not.",
        f"- **{len(BELOW) - 1} more** are about what the DNS is carried by.",
        "",
        "\"Kept\" means a test or a run shows it. \"Not examined\" means nobody",
        "has read the RFC against the code: it is the honest standing of most",
        "of what a library does for us, and it is the list of work.",
        "",
        "## What binds us and is not done",
        "",
    ]
    for n in listed:
        standing, note = OURS[n]
        if standing == "not kept":
            out.append(f"- **RFC {n}**, {index[n][7]}. {note}")
    out.append("")
    for title, numbers in SECTIONS:
        out += [f"## {title}", "", "| RFC | Title | Standing | What is known |", "|---|---|---|---|"]
        for n in numbers:
            standing, note = OURS[n]
            r = index[n]
            errata = "; errata reported" if r[6] else ""
            out.append(f"| {n} | {r[7]} ({SHORT.get(r[1], r[1].lower())}, {r[2]}{errata}) | {standing} | {note} |")
        out.append("")

    # A check on the sorting, from the index itself: an RFC that updates
    # one that binds us, and is itself sorted as not binding.
    heading = {n: title for title, numbers in placed.items() for n in numbers}
    doubtful = []
    for n in listed:
        for updater in filter(None, index[n][5].split(",")):
            u = int(updater)
            if u in current and u not in OURS:
                doubtful.append((u, n))
    if doubtful:
        out += [
            "## To be looked at again: they update an RFC that binds us",
            "",
            "From the index, not from judgement: each of these says of itself",
            "that it changes an RFC in the tables above, and was sorted (by its",
            "title) as not binding us. Most add a kind of record, which is passed",
            "through as bytes. Any that changes how a question is answered",
            "belongs above.",
            "",
            "| RFC | Title | Updates | Sorted under |",
            "|---|---|---|---|",
        ]
        by_updater: dict[int, list[int]] = {}
        for u, n in doubtful:
            by_updater.setdefault(u, []).append(n)
        for u in sorted(by_updater):
            out.append(f"| {u} | {index[u][7]} | {', '.join(str(n) for n in sorted(set(by_updater[u])))} | {heading[u]} |")
        out.append("")

    out += ["## What the DNS is carried by", "", "| RFC | Title | Standing | What is known |", "|---|---|---|---|"]
    for n, standing, note in BELOW:
        if standing is None:
            continue
        r = below[n] if n in below else None
        assert r is not None or n == 9846, f"RFC {n} is not in rfcs/below.tsv"
        title = r[4] if r else "The Transport Layer Security (TLS) Protocol Version 1.3"
        if r:
            assert not r[3], f"RFC {n} has been replaced by {r[3]}"
        out.append(f"| {n} | {title} | {standing} | {note} |")
    out.append("")

    out += ["## The rest, and why each does not bind us", ""]
    for title, _ in SORTED_BY_TITLE:
        numbers = placed[title]
        if not numbers:
            continue
        out += [f"**{title}** ({len(numbers)}): " + ", ".join(str(n) for n in numbers) + ".", ""]
    out += [
        "Sorting these was by their titles, by rule (`SORTED_BY_TITLE`), and a",
        "title can mislead. \"Passed through as bytes\" is a claim about us that",
        "one test stands behind (thirteen kinds of record in the virtual",
        "machine), not one test for each kind.",
        "",
    ]
    return "\n".join(out)


def main() -> None:
    text = ledger()
    target = HERE / "RFCS.md"
    if "--check" in sys.argv:
        if not target.exists() or target.read_text(encoding="utf-8") != text:
            sys.exit("RFCS.md is not what scripts/rfc_ledger.py writes: run it")
        print("RFCS.md is as the script writes it")
        return
    target.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {target.name}: {len(text.splitlines())} lines")


if __name__ == "__main__":
    main()
