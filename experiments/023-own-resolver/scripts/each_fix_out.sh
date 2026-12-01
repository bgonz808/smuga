#!/usr/bin/env bash
# For each thing the resolver does on purpose, take it out and run the
# test that is there to notice. The test must fail. Then put it back.
#
#   scripts/each_fix_out.sh
#
# A test that passes says the code does what the test asks. It does not
# say the test would notice if the code stopped: for that the code has
# to be broken, once, on purpose. (The owner, 2026-12-01: "we need
# stronger testing by a lightyear". The first whole-path test written
# that day found 3,180 questions about private names reaching resolvers
# while every test of the rule that decides it passed.)
#
# Each line below: the file, the change (sed), the test that must then
# fail, and what was taken out. "NOT CAUGHT" is a hole in the tests.
# "NO CHANGE MADE" means the code has moved on and the line here has
# not: mend the line.
#
# Changes the sources while it runs and puts them back, also when
# interrupted. Do not build anything else at the same time.
set -uo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"
keep="$(mktemp)"
held=""
restore() { [ -n "$held" ] && cp "$keep" "$held"; rm -f "$keep"; }
trap restore EXIT
caught=0
missed=0
# First, as it stands: every test must pass, or "the test fails with the
# fix out" would mean nothing. (It did, once: a test that was failing
# for another reason was counted as catching.)
standing="$(./build.sh test 2>&1 | grep -E '^test result' | head -1)"
case "$standing" in
"test result: ok."*) echo "as it stands: $standing" ;;
*)
    echo "the tests do not pass as the code stands: $standing" >&2
    exit 2
    ;;
esac
out() {
    local file="harness/src/$1" change="$2" test="$3" what="$4" result
    held="$file"
    cp "$file" "$keep"
    sed -i "$change" "$file"
    if cmp -s "$file" "$keep"; then
        echo "NO CHANGE MADE | $what"
        missed=$((missed + 1))
        held=""
        return
    fi
    result="$(./build.sh test "$test" 2>&1 | grep -E '^test result|^error' | head -1)"
    cp "$keep" "$file"
    held=""
    case "$result" in
    *FAILED* | error*)
        echo "caught     | $what"
        caught=$((caught + 1))
        ;;
    *)
        echo "NOT CAUGHT | $what | $result"
        missed=$((missed + 1))
        ;;
    esac
}

# What is local never leaves (validate.rs, ask.rs).
out validate.rs 's/    if wire::kept_here(&name.to_ascii()/    if false \&\& wire::kept_here(\&name.to_ascii()/' what_is_local "a local name is not handed to the validator"
out ask.rs 's/if q.ours { q.kind } else { wire::A }/q.kind/' what_is_local "a name of one part asked about as a zone goes out only for our own validator"

# The listener (serve.rs; RFC 5625, 6891, 9210).
out serve.rs 's/let refused = |code| wire::refusal(packet, code).map_or(Taken::Nothing, Taken::Refused);/let refused = |_code: u8| Taken::Nothing;/' rfc5625_6_3 "an error answer in place of silence"
out serve.rs 's/Some(q) if q.version != 0 => Taken::Refused(wire::bad_version(packet, \&q)),/Some(q) if false \&\& q.version != 0 => Taken::Refused(wire::bad_version(packet, \&q)),/' rfc5625_4_4_2 "bad version"
out serve.rs 's/if !address.ip().is_loopback() {/if false \&\& !address.ip().is_loopback() {/' rfc5625_6_2 "this computer's own address and no other"
out serve.rs 's/            if now >= most {/            if false \&\& now >= most {/' past_its_limit "the limit on questions in hand"
out serve.rs 's/            if now >= most {/            if false \&\& now >= most {/' rfc7766_and_rfc9210 "the limit on connections"
out wire.rs 's/    if packet.len() < 12 || packet\[2\] \& 0x80 != 0 {/    if packet.len() < 12 {/' an_answer_is_never_answered "an answer is never answered"

# Asking (ask.rs; RFC 9520).
out ask.rs 's/        if !ordinary {$/        if true {/' forty_at_once "one asking shared by all who wait for it"
out ask.rs 's/self.cache.lock().unwrap().fail(key, \&s.reply, false, now);/let _ = self.cache.lock().unwrap().len();/' a_resolver_saying_it_cannot_say "a resolver's failure remembered"
out ask.rs 's/self.cache.lock().unwrap().fail(key, \&wire::failed_to_keep(asked, q, wire::NOBODY_ANSWERED), true, now);/let _ = self.cache.lock().unwrap().len();/' when_nobody_answers "silence remembered"

# Reading and writing messages (wire.rs).
out wire.rs 's/                code |= (ttl >> 24) as u16 \* 16;//' an_answers_code_is_read_in_full "an answer's code read in full"
out wire.rs 's/        out\[12..q.end\].copy_from_slice(\&asked\[12..q.end\]);//' forty_at_once "the asker's own question back, byte for byte"
out wire.rs 's/            if kind == OPT \&\& section == 2 {/            if kind == OPT {/' rfc5625_4_2_and_4_3 "a record of the EDNS kind among the answers left alone"
out wire.rs 's/    out.extend(m\[12..q.end - 4\].iter().map(u8::to_ascii_lowercase));/    out.extend(m[12..q.end].iter().map(u8::to_ascii_lowercase));/' what_goes_to_a_resolver "the kind of record not lowered with the name"

out wire.rs 's/        if record == OPT \&\& edns.is_some() {/        if false \&\& record == OPT \&\& edns.is_some() {/' rfc5625_6_3 "two EDNS records are a format error"

# RFC 8906, 2181 and 6604.
out wire.rs 's/        if q.edns.is_some() {$/        if false \&\& q.edns.is_some() {/' rfc8906_flags "an answer cut short still carries an EDNS record"
out wire.rs 's/            ours\[3..\].copy_from_slice(\&\[0, if q.wants_signatures { 0x80 } else { 0 }, 0\]);//' rfc8906_flags "a resolver's EDNS flags and version are not passed back"
out wire.rs 's/            let time = if ttl > i32::MAX as u32 { 0 } else { ttl };/            let time = ttl;/' a_time_with_its_highest_bit_set "a time with its highest bit set is no time"
out ask.rs 's/s.read.keep, now, s.read.through_an_alias);/s.read.keep, now, false);/' an_alias_to_a_name_that_is_not_there "no such name through an alias is kept for the question asked"

# Checking signatures (validate.rs).
out validate.rs 's/            Checked::Unsettled => Some(wire::NOT_SETTLED),/            Checked::Unsettled => None,/' only_what_is_signed "what cannot be settled is refused like what is wrong"
out validate.rs 's/            Checked::Wrong => Some(wire::WRONGLY_SIGNED),/            Checked::Wrong => None,/' only_what_is_signed "what is wrongly signed is refused"

echo "caught: $caught; not caught or not made: $missed"
[ "$missed" -eq 0 ]
