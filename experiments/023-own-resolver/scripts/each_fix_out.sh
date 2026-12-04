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
# (Which test, too: one failed here once, 2026-12-02, and twenty runs
# after did not show it again; a name would have.)
standing="$(./build.sh test 2>&1 | grep -E '^test result|^error|^test .* FAILED|panicked at')"
if [ -z "$standing" ] || echo "$standing" | grep -qv '^test result: ok\.'; then
    echo "the tests do not pass as the code stands:" >&2
    echo "$standing" >&2
    exit 2
fi
echo "as it stands:"
echo "$standing"
out() {
    local file="harness/src/$1" change="$2" test="$3" what="$4" result
    # EACH_FIX_ONLY: a pattern (grep -E) on the words of each entry; only
    # those that match are tried. For a quick look at new entries; the
    # whole run, with nothing set, is the one that counts.
    if [ -n "${EACH_FIX_ONLY:-}" ] && ! printf '%s' "$what" | grep -qE "$EACH_FIX_ONLY"; then
        return
    fi
    held="$file"
    cp "$file" "$keep"
    sed -i "$change" "$file"
    if cmp -s "$file" "$keep"; then
        echo "NO CHANGE MADE | $what"
        missed=$((missed + 1))
        held=""
        return
    fi
    # Five minutes at most: a change that leaves a test waiting for
    # ever has been noticed too, and must not hold up the rest. (One
    # did: with the check of the listening address out, the listener
    # could not be woken to stop.)
    result="$(timeout 300 ./build.sh test "$test" 2>&1 | grep -E '^test result|^error' | head -1)"
    [ -n "$result" ] || result="error: the test did not finish in five minutes"
    taskkill //F //IM 'resolvelab-*' >/dev/null 2>&1 || true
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
out serve.rs 's/    address.ip().is_loopback()$/    true/' rfc5625_6_2 "this computer's own address and no other"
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

# What is served is what was judged; the two flags; names answered here.
out validate.rs 's/            if let Some(mut answer) = in_hand {/            if let Some(mut answer) = in_hand.filter(|_| false) {/' the_answer_in_hand "the validator judges the answer in hand"
out serve.rs 's/    let judged = if to_check { crate::judged(core, asked, q) } else { None };/    let judged: Option<crate::validate::Judgement> = None;/' what_is_served "the asker is given the judged answer, not another"
out validate.rs 's/    if !q.wants_signatures {$/    if false {/' what_is_served "signatures and proofs are not sent to an asker that did not ask for them"
out serve.rs 's/        let told = if holds \&\& asked_to_be_told { 0x20 } else { 0 };/        let told = if asked_to_be_told { 0x20 } else { 0 };/' the_two_flags "checked is said only when it was checked and holds"
out serve.rs 's/    let to_check = check \&\& !q.unchecked \&\&/    let to_check = check \&\&/' the_two_flags "an asker that will check for itself is given the records unjudged"
out wire.rs 's/    if under("localhost") \&\& q.class == 1 {/    if false \&\& under("localhost") \&\& q.class == 1 {/' names_that_stay_here "localhost is the loopback address"
out wire.rs 's/    if under("resolver.arpa") || under("localhost") {/    if false {/' names_that_stay_here "resolver.arpa is there, with nothing"
out serve.rs 's/    if to_check \&\& wire::not_a_record(q.kind) {/    if false \&\& to_check \&\& wire::not_a_record(q.kind) {/' what_is_no_kind_of_record "a question for no kind of record is declined here, not asked and not called wrongly signed"
out validate.rs 's/^    if wire::kept_here(name, wire::A) {$/    if false \&\& wire::kept_here(name, wire::A) {/' the_chain_is "asking ahead for a name's chain of keys never asks about a name that stays here"
out threads.rs 's/        if waiting.jobs.len() > waiting.idle \&\& waiting.threads < self.most {/        if waiting.threads == 0 {/' threads_are_kept "questions that come together each get a thread at once, and none waits behind a slow one"
out validate.rs 's/    let seconds = by_the_validator.min(by_the_signatures).saturating_sub(1);/    let seconds = u32::MAX;/' a_verdict_is_kept "a kept verdict stands no longer than the signatures in the answer hold"
out cache.rs 's/            Some(kept) if !kept.is_failure \&\& kept.mark == mark => {/            Some(kept) if !kept.is_failure => {/' a_verdict_is_written "a verdict is written only against the answer that was judged"
out cache.rs 's/                let vouched = k.vouched.filter(|(_, until)| now < \*until).map(|(how, _)| how);/                let vouched = k.vouched.map(|(how, _)| how);/' a_verdict_is "a kept verdict is not given once its time has run out"
out cache.rs 's/        if kept.is_failure || now >= kept.until || now >= stands_until {/        if kept.is_failure || now >= kept.until {/' a_verdict_is_kept "the answer kept ready for askers is not given once its verdict has run out"
out ask.rs 's/            cache.vouch(\&key, mark, how, now + good_for);/            cache.vouch(\&key, mark, how, now + Duration::from_secs(86_400));/' a_verdict_is_kept "the answer kept ready carries its verdict for no longer than the verdict was given"
out cache.rs 's/filter(|(key, _)| key.top_of_a_chain() == top)/filter(|_| !top)/' the_top_of_every_chain "the top of every chain is the last thing put out to make room"
out validate.rs 's/            let proofs: Vec<Proof> = if of_the_records.is_empty() { said().map(|r| r.proof).collect() } else { of_the_records };/            let proofs: Vec<Proof> = said().map(|r| r.proof).collect();/' recorded_chains_check "a set of records with a spare signature is judged by the signature that holds"
out ask.rs 's/            self.askers\[who\].give(move || {/            std::thread::spawn(move || {/' no_more_are_asked "asking is done by a set of threads of a fixed size"
out cache.rs 's/            while others(self).iter().map(|(_, bytes, _)| bytes).sum::<usize>() + reply.len() > LONG_BYTES {/            while false {/' it_never_holds_more_bytes "long answers share a small room, and the soonest out of date goes for the newest"
out threads.rs 's/        if waiting.jobs.len() >= most_waiting {/        if false {/' the_line_of_things "the line of things waiting has an end for what may be left undone"
out threads.rs 's/            waiting.may_go = (idle - letting_go.kept).div_ceil(2);/            waiting.may_go = idle - letting_go.kept;/' after_a_burst "after a burst the threads go by halves, not all at once"
out serve.rs 's/    if !wire::kept_here(\&q.name, wire::A) \&\& !core.may_be_private(\&q.name) {/    if false {/' an_address_of_this_computer "no address of this computer or its network for a public name"
out wire.rs 's/ || o\[0\] == 10 || o\[0\] == 127 / || o[0] == 127 /' an_address_of_this_computer "a private network's addresses (10.0.0.0/8) are not public"
out wire.rs 's/            SVCB | HTTPS => hints(data)?,/            SVCB | HTTPS => Vec::new(),/' an_address_of_this_computer "an address given as a hint in an HTTPS record counts"
out wire.rs 's/ || a.to_ipv4_mapped().is_some_and(|v4| not_public(\&IpAddr::V4(v4)))$//' an_address_of_this_computer "a private IPv4 address written as IPv6 counts"
out wire.rs 's/^            _ if class != 1 => Vec::new(),$//' an_address_that_is_not_public "only records of the internet's class hold internet addresses"
out ../../rules.toml 's/^    if matches!(query.query_type(), RecordType::CNAME | RecordType::DS) {$/    if true {/' recorded_chains_check "a denial reached through an alias is checked for the alias's last name (hickory-net, rules.toml)"
out ../../rules.toml 's/^        (Some(_), Some((_, next_closer_nsec3)), Some(_)) if next_closer_nsec3.nsec3_data.opt_out() => cx.proof($/        (Some(_), Some((_, next_closer_nsec3)), Some(_)) if false => cx.proof(/' recorded_chains_check "a name not there, proved with an opt-out record, is not called checked (RFC 5155, 9.2; rules.toml)"
out ../../rules.toml 's/^                if through_an_alias.is_none()$/                if true/' an_alias_is_no_proof "an alias is no proof about its target: a denial through it needs a proof (hickory #4232; rules.toml)"
out validate.rs 's/            for said in \&outcome\.said {/            for said in outcome.said.iter().take(0) {/' when_the_first_answer "when the answer taken fails its check, the others that came are judged"
out validate.rs 's/            let verdict = if a_record_failed || words\.contains("Bogus")/            let verdict = if words.contains("Bogus")/' a_record_that_fails "a record that fails among those that prove a name is not there makes the answer wrong"
out wire.rs 's/    out.extend(m\[12..q.end - 4\].iter().map(u8::to_ascii_lowercase));/    out.extend_from_slice(\&m[12..q.end - 4]);/' one_askers_spelling "questions go out in lower case: one asker's spelling never reaches another"
out wire.rs 's/^    wipe(\&mut sent);$//' a_buffer_given_back "a buffer given back is wiped before it is used again"
out validate.rs 's/core\.keep_instead(\&asking, \&said\.reply);/core.keep_instead(\&asking, \&outcome.said[0].reply);/' when_the_first_answer "the answer kept after a second opinion is the one that was judged, not the first"
out cache.rs 's/ || c.held_with(reply.len(), name) > c.most_bytes;/;/' it_never_holds_more_bytes "the memory holds no more bytes than it may"
out cache.rs 's/        Kind::Found => LONGEST_UNCHECKED,/        Kind::Found => LONGEST,/' what_is_not_known_to_be_signed "an answer nobody has found signed is kept a quarter of an hour at most"
out cache.rs 's/^                    kept.until = kept.until.max(until.min(kept.signed_until));$//' what_is_not_known_to_be_signed "one found signed is kept for its TTL, up to the hour"
out cache.rs 's/^        self.wipe_if_last();$//' what_is_let_go_is_wiped "an answer let go is wiped by its last holder"
out cache.rs 's/^        crate::wire::wipe(unsafe { self.0.as_bytes_mut() });$//' what_is_let_go_is_wiped "a name let go is wiped"
out ask.rs 's/^        \*self.kept.lock().unwrap() = None;$//' forgetting_empties_both "forgetting replaces the validator, and what it has checked"
out power.rs 's/^        core.forget_everything();$//' the_computer_about_to_sleep "told the computer is about to sleep, both memories are emptied"
out cache.rs 's/^                self.sizing.ghost_hits += 1;$//' what_was_put_out_while_still_good "a question for what was put out while still good is counted"
out wire.rs 's/.saturating_sub(age.kept_for).min(most);/.saturating_sub(age.kept_for);/' no_asker_is_told "no asker is told to keep an answer longer than it is kept here"
out ../../rules.toml 's/^    if have_answer \&\& response_code == ResponseCode::NoError {$/    if false {/' recorded_chains_check "an answer made from a wildcard one label under its parent is proved, with NSEC (rules.toml)"
out ../../rules.toml 's/^            (Some(proven), Some(used)) if proven == used => nsec1_yield($/            (Some(_), Some(_)) => nsec1_yield(/' a_wildcard_answers_only "a wildcard answers only where no closer name exists: the closest encloser proved is its parent (RFC 4035 5.3.4; rules.toml)"
out ../../rules.toml 's/^            true => expanded_through_an_alias(\&query, \&message.answers),$/            true => None,/' recorded_chains_check "an answer made from a wildcard at the end of an alias is proved for the name the wildcard answered (rules.toml)"
out ../../rules.toml 's/^        let made_by_a_dname = made_by_a_dname(\&records, \&rrsigs);$/        let made_by_a_dname: Vec<(Name, Name)> = Vec::new();/' a_cname_made_from_a_dname "the CNAME made from a signed DNAME is believed (RFC 6672 5.3.1; rules.toml)"
out ../../rules.toml 's/^            .is_ok_and(|made| made == \*target)$/            .is_ok_and(|_| true)/' a_cname_made_from_a_dname "only the CNAME the DNAME makes is believed (RFC 6672 5.3.1; rules.toml)"
out ../../rules.toml 's/^                .all(|target| makes(owner, into, \&record.name, target))$/                .any(|target| makes(owner, into, \&record.name, target))/' a_cname_made_from_a_dname "every CNAME at the name must be the one the DNAME makes, or none rides on it (rules.toml)"
out validate.rs 's/^    asking.judging = true;$//' a_signed_answer_is_kept_its_hour "the validator is given the TTLs as they came, so that a signed answer is kept its hour"

out roots.rs 's/until: now + ADD_HOLD_DOWN.max(ttl), vouched/until: now, vouched/' a_new_root_key_is_trusted "a new root key waits thirty days, or the set's TTL if longer (RFC 5011 2.4.1)"
out roots.rs 's/State::Waiting { until, .. } if now >= \*until => h.state = State::Trusted,/State::Waiting { .. } => h.state = State::Trusted,/' a_new_root_key_is_trusted "a waiting root key is trusted only once its wait is over (RFC 5011 2.2)"
out roots.rs 's/^                    State::Waiting { .. } => false,$/                    State::Waiting { .. } => true,/' a_new_key_missing "a checked set without a waiting root key ends its wait (RFC 5011 2.2)"
out roots.rs 's/^                    h.state = State::Revoked;$//' a_revoked_root_key "a root key revoked by its own signature is dropped (RFC 5011 2.1)"
out roots.rs 's/^            if signs(k).is_some() {$/            if true {/' a_revoked_root_key "only the key's own signature revokes it (RFC 5011 2.1)"
out roots.rs 's/^        self.held.retain(|h| !matches!.*$//' a_revoked_root_key "a wait whose every voucher is revoked ends (RFC 5011 2.2)"
out roots.rs 's/^            .filter(|k| k.flags() \& REVOKE == 0 \&\& self.held.iter().any(|h| h.is(k) \&\& h.trusted()))$/            .filter(|k| k.flags() \& REVOKE == 0)/' a_set_no_trusted_key_signs "a root key set is believed only if a key held as trusted signs it"
out roots.rs 's/^                .filter(|s| s.input().sig_inception.get() as u64 <= now \&\& now <= s.input().sig_expiration.get() as u64)$//' a_set_no_trusted_key_signs "a root key set is believed only on a signature in date"
out roots.rs 's/matches!(self.state, State::Trusted | State::Missing)/matches!(self.state, State::Trusted)/' a_trusted_key_no_longer_listed "a trusted root key no longer listed stays trusted until revoked (RFC 5011 2.2)"
out validate.rs 's/DnssecDnsHandle::with_trust_anchor(Ours(Arc::downgrade(core)), Arc::new(with_roots(core, |roots| roots.keys.trusted())))/DnssecDnsHandle::new(Ours(Arc::downgrade(core)))/' the_validator_trusts_the_root_keys "the validator trusts the root keys held, and no others"
out validate.rs 's/^                looked_at_the_roots_keys(\&core, \&outcome.reply);$//' the_validator_trusts_the_root_keys "the root's key set is looked at on its way to the validator (RFC 5011)"
out validate.rs '/^    if seen.trusted_changed {$/,/^    }$/ s/^        core.forget_everything();$//' a_change_in_the_root_keys "a change in which root keys are trusted empties both memories"
out validate.rs 's/^            roots.write();$//' a_change_in_the_root_keys "what changes in the root keys held is written down"
out validate.rs 's/^    look_at_the_roots_keys_if_due(core);$//' the_validator_trusts_the_root_keys "the root's key set is asked for when due, whether or not the validator wants it (RFC 5011 2.3)"
out roots.rs 's/^            seen.look_again_in = HOUR.max((15 \* DAY).min(half_ttl).min(half_left));$/            seen.look_again_in = 15 * DAY;/' the_real_root_key_set "the root's key set is asked for again within half its TTL (RFC 5011 2.3)"
out validate.rs 's/^            roots.next_look = now + seen.look_again_in;$//' the_roots_key_set_is_asked "the next asking of the root's key set waits its query interval (RFC 5011 2.3)"
out validate.rs 's/^            roots.next_look = now + crate::roots::HOUR;$//' the_roots_key_set_is_asked "the root's key set is asked for again an hour after a failure, not at once (RFC 5011 2.3)"
out validate.rs 's/^    if let Err(why) = crate::iana::signed_by_icann(\&xml, \&p7s, \&crate::iana::ICANN_ROOTS) {$/    if let Err(why) = Ok::<(), String>(()) {/' a_copy_that_cannot_check_the_roots_set "IANA's file is believed only with ICANN's signature over it (RFC 9718 3.2; the owner's choice)"
out validate.rs 's/^        learn_from_iana_if_due(core, \&answer, now);$//' a_copy_that_cannot_check_the_roots_set "a root set nothing held can check sends for IANA's file (RFC 9718)"
out validate.rs 's/^            roots.next_iana = now + 86_400;$//' a_copy_that_cannot_check_the_roots_set "IANA's file is fetched once a day at most"
out validate.rs '/learnt anew from IANA/,/forget_everything/ s/^    core.forget_everything();$//' a_copy_that_cannot_check_the_roots_set "keys learnt from IANA's file let go the validator made with the old ones"
out iana.rs 's/^            d.valid_at(now)$/            true/' nothing_is_learnt_that_the_file "a key digest is used only between its dates (RFC 9718 4.1.1)"
out iana.rs 's/^        if !signs {$/        if false {/' a_copy_never_told_of_the_newer_key "a key from IANA's file is taken only if it signs the root's set"
out iana.rs 's/Some((flags, key)) => DNSKEY::with_flags/Some(_) if true => true, Some((flags, key)) => DNSKEY::with_flags/' nothing_is_learnt_that_the_file "a key given in IANA's file must be the one digested (RFC 9718 4.1.2)"
out iana.rs 's/^                \&\& k.to_digest(\&root, DigestType::SHA256).is_ok_and(|digest| digest.as_ref() == d.digest.as_slice())$//' nothing_is_learnt_that_the_file "a key is taken from IANA's file only if its digest is the one given"
out iana.rs 's/ || status.dwError != 0//; s/^        if !roots.contains(\&encoded) {$/        if false {/' ianas_file_holds_with_icanns "the signer's certificate must chain to ICANN's roots and no other (chain policy, and the root compared)"
out cache.rs 's/^        let full = |c: \&Self| c.kept.len() >= c.most || c.held_with(reply.len(), name) > c.most_bytes;$/        let full = |c: \&Self| c.kept.len() >= c.most || c.kept.values().map(|k| k.reply.len()).sum::<usize>() + reply.len() > c.most_bytes;/' everything_the_memory_holds "the memory's limit counts everything it holds, not its answers alone"
out cache.rs 's/^            self.kept.shrink_to(0);$//' everything_the_memory_holds "a table grown by the marks of what was put out is made its size again"
out cache.rs 's/^        let grown = slots_to_hold(self.kept.len() + 1).max(now);$/        let grown = now;/' everything_the_memory_holds "the table is counted at the size it grows to for one more"
out cache.rs 's/^pub(crate) const MOST: usize = 3584;$/pub(crate) const MOST: usize = 4096;/' the_slots_are_counted "a full table is 4,096 slots, not 8,192 (MOST 3,584)"
out ask.rs 's/^        if h.straight >= BENCH_AFTER \&\& h.until.is_none_or(|until| until <= now) {$/        if false \&\& h.until.is_none_or(|until| until <= now) {/' a_resolver_that_does_not_answer "a resolver that keeps failing is set aside, not waited for"
out ask.rs 's/^                            deadline = deadline.min((first \* AFTER_THE_FIRST).max(first + AFTER_THE_FIRST_LEAST));$//' a_resolver_that_does_not_answer "once one resolver has answered, the others are waited for a little only"
out ask.rs 's/^        let enough = if q.ours { 1 } else { ENOUGH.min(waiting_for) };$/        let enough = ENOUGH.min(waiting_for);/' the_validators_own_questions "the validator's own questions take the first usable answer"
out ask.rs 's/^        let mut waiting_for = aside.iter().filter(|\&\&a| !a).count();$/        let mut waiting_for = aside.len();/' a_resolver_that_does_not_answer "a resolver set aside is not counted among those that must agree"
out ask.rs 's/^            self.askers\[who\].give(move || {$/            self.askers[0].give(move || {/' a_silent_resolver_holds_up_only "each resolver is asked on threads of its own"
out ask.rs 's/^            if aside\[who\] \&\& self.probing\[who\].swap(true, std::sync::atomic::Ordering::AcqRel) {$/            if false \&\& self.probing[who].swap(true, std::sync::atomic::Ordering::AcqRel) {/' a_silent_resolver_holds_up_only "a resolver set aside is asked one question at a time"
echo "caught: $caught; not caught or not made: $missed"
[ "$missed" -eq 0 ]
