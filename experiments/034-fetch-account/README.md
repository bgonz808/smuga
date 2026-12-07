# Experiment 034: the requests to the internet, made by a lesser account

Asked 2026-12-06. Our service runs as LocalSystem because it makes the
adapter, sets addresses and routes, and writes the firewall's rules. In
the same process it also asks Nord's API and public resolvers, and reads
what they answer. Could that part be a second service, of an account
that can do none of the first?

Run in the test machine, 2026-12-06 and 2026-12-07. In short:

- **As a service account of its own, with one privilege, yes.** The
  product's requests went through, in HTTP/2 and in HTTP/3. The install
  folder, HKLM, the SYSTEM process, the firewall and a LocalService
  service's process were all refused it, and it could not act as a
  SYSTEM program that opened its pipe.
- **Such a service can take limits ours cannot.** With "Microsoft-signed
  libraries only", "no window-system calls" and every limit our service
  places on itself, the requests still went through.
- **QUIC and TLS of our own, compiled in, ran under "Microsoft-signed
  libraries only"**: the resolver asked by DoQ, checked DNSSEC and
  answered on 127.0.0.1 port 53.
- **UDP and port 53 need nothing.** Every account tried, down to one
  privilege and restricted, sent UDP and listened on 127.0.0.1 port 53.
- **As LocalService the requests work too, and one privilege is not
  enough there.** The service may change who may get into another
  LocalService service's process, and such a service, as Windows gives
  the account, holds the privilege this one gave up.
- **With the identity restricted, Windows' TLS fails, whichever the
  account.** Asked for a client's credentials it refuses (0x8009030E),
  so no HTTPS request is ever sent (error 12185; in HTTP/3, 12190). It
  is not that the service cannot write in its own profile. Why was not
  found. QUIC and TLS of our own went through restricted.

So the proposal as first put (LocalService, restricted, one privilege)
does not work with Windows' HTTP client. What did: an account of the
service's own, one privilege, not restricted, every limit set.

## What the accounts are, by Microsoft's pages (read 2026-12-06)

| | LocalSystem | LocalService | NetworkService |
|---|---|---|---|
| In Administrators | yes | no | no |
| `SeLoadDriverPrivilege` | yes | no | no |
| `SeImpersonatePrivilege` | yes | yes | yes |
| To other computers | the computer's credentials | anonymous | the computer's credentials |

- NetworkService differs from LocalService in one thing: it presents
  the computer's credentials to other computers. We have no use for
  that, so the choice is between the other two.
- `CreateUnicastIpAddressEntry` "can only be called by a user logged on
  as a member of the Administrators group".
- The firewall engine's default permissions name Administrators,
  Network Configuration Operators and five of Windows' own services;
  everyone else may open it and no more. What a LocalService process is
  told when it tries to add something is not on the page: tried here.
- A service can be given an identity of its own (`sc sidtype`), and that
  identity can be restricted: its token then carries a list of
  identities a write must also be allowed to.
- A service can be started with a list of the only privileges it is to
  have (`sc privs`).

Pages: `services/localsystem-account`, `services/localservice-account`,
`services/networkservice-account`, `fwp/access-control`,
`api/winsvc/ns-winsvc-service_sid_info`,
`api/netioapi/nf-netioapi-createunicastipaddressentry`, under
`learn.microsoft.com/en-us/windows/win32/`.

## What was built

- `harness/`: one test program, `fetchlab.exe`. It compiles the
  product's own `crates/shared/http.rs`, with that file's crates at the
  versions the product is locked to (`build.sh` compares the two lock
  files and stops if they differ). Run as a service it is one of:
  - **fetch**, the one under test. Says what its token is; asks Nord's
    API for one server (by address, the authority checked, as the
    product does) and public resolvers for one name; then tries what a
    lesser account is meant to be refused.
  - **up**, standing in for our service, as LocalSystem. Serves a pipe
    that only the fetch service's own identity may open, and one for
    SYSTEM alone. It also opens two pipes of the fetch service's as a
    client: once giving the matter no thought, once saying "you may see
    who I am, and not act as me".
  - **peer**, another LocalService service that does nothing.
- `scripts/vm-fetch-lab.ps1`: in the test virtual machine, the fetch
  service set up several ways in turn: these six on 2026-12-06, and
  twelve (these and six more, further down) on 2026-12-07.

The test service has since been given more to do, for experiment 035
(`launch`, `inside`, `sid`, and a few more things tried by `fetch`). As
built now it is not the file the results below were made with; their
SHA-256 is at the head of each results file.

| Run | Account | Own identity | Privileges |
|---|---|---|---|
| `system` | LocalSystem | none | as they come |
| `localservice` | LocalService | none | as they come |
| `sid` | LocalService | yes | as they come |
| `restricted-only` | LocalService | yes, restricted | as they come |
| `one-privilege` | LocalService | yes | `SeChangeNotifyPrivilege` |
| `restricted` | LocalService | yes, restricted | `SeChangeNotifyPrivilege` |

`system` is the control: there, what a lesser account is refused must be
seen to succeed, or the test cannot tell the two apart. `restricted` is
what is proposed.

## What each run tries

| Tried | Why |
|---|---|
| Nord's API, by the product's code | the request the split is for |
| A name, asked of public resolvers over HTTPS | the product's other request |
| A name, asked of Windows; TCP to port 443; an echo request | what else the product sends |
| Write: its own folder | it must be able to keep what it fetched |
| Write: a folder for LocalService, not for its identity | what restricting buys against its own account |
| Write: the install folder; the registry (HKLM) | must be refused |
| Open the SYSTEM service's process, to put code in it | must be refused |
| Open another LocalService service's process | one account, shared by many services |
| The pipe for its own identity | how it would hand over what it fetched |
| The pipe for SYSTEM alone | must be refused |
| Add a sublayer to the firewall (and take it back) | not on Microsoft's page |
| Act as a SYSTEM client that opened its pipe, unguarded and guarded | what `SeImpersonatePrivilege` is worth to it |

## Results of the first round, 2026-12-06

Whole output: `results/run-2026-12-06.txt`. Run again on 2026-12-07,
every row here came out the same.

| | `system` | `localservice` | `sid` | `restricted-only` | `one-privilege` | `restricted` |
|---|---|---|---|---|---|---|
| Privileges in its token | 28 | 11 | 11 | 11 | 1 | 1 |
| Has `SeImpersonatePrivilege` | yes | yes | yes | yes | no | no |
| Token restricted, for writing | no | no | no | yes | no | yes |
| Nord's API, by the product's code | ok | ok | ok | **failed, 12185** | ok | **failed, 12185** |
| A name, asked of public resolvers over HTTPS | ok | ok | ok | **no answer** | ok | **no answer** |
| A name, asked of Windows | ok | ok | ok | ok | ok | ok |
| TCP to port 443; an echo request | ok | ok | ok | ok | ok | ok |
| Write: its own folder | done | done | done | done | done | done |
| Write: a folder for LocalService only | done | done | done | refused | done | refused |
| Write: the install folder; HKLM | done | refused | refused | refused | refused | refused |
| Open the SYSTEM service's process | allowed | refused | refused | refused | refused | refused |
| Another LocalService service: put code in it | allowed | refused | refused | refused | refused | refused |
| Another LocalService service: change who may | allowed | **allowed** | **allowed** | refused | **allowed** | refused |
| The pipe for its own identity | opened | refused | opened | opened | opened | opened |
| The pipe for SYSTEM alone | opened | refused | refused | refused | refused | refused |
| Firewall: add a sublayer | added | refused | refused | refused | refused | refused |
| Act as a SYSTEM client that opened its pipe unguarded: write to HKLM | done | **done** | **done** | **done** | refused | refused |
| The same, the client guarded | refused | refused | refused | refused | refused | refused |

- **The control holds.** As SYSTEM, everything a lesser account is meant
  to be refused was done. So a "refused" in the other columns is the
  account's doing.
- **LocalService can make the product's requests.** Nord's API by
  address with the authority checked (3,978 bytes, HTTP/2, "Pinned"),
  and a name from public resolvers over HTTPS.
- **It cannot do the service's work.** The install folder, HKLM, the
  SYSTEM process and the pipe for SYSTEM alone were all refused. The
  firewall engine opened and then refused a transaction (error 5): what
  Microsoft's page leaves unsaid.
- **A pipe that names the service's own identity keeps the rest of
  LocalService out.** Refused without that identity in the token,
  opened with it.
- **`SeImpersonatePrivilege` is the way up.** As Windows gives the
  account, the test service wrote to HKLM in the name of a SYSTEM
  program that had merely opened its pipe. With the privilege removed
  (`sc privs`), it could see who the client was and no more. A client
  that guards itself is safe either way.
- **One account, many services.** Unrestricted, the test service was
  allowed to change who may open another LocalService service's
  process (both run as the one account). A neighbour, as Windows gives
  the account, still holds the privilege this one gave up. Restricted,
  that was refused.
- **Restricted, Windows' HTTP client fails.** `WinHttpSendRequest`
  returned 12185 (`ERROR_WINHTTP_CLIENT_CERT_NO_PRIVATE_KEY`) on every
  request, with eleven privileges and with one. Why was not found here.
- **LocalService runs at the same integrity level as SYSTEM**
  (S-1-16-16384). Nothing but permissions stands between them.

## The second round, 2026-12-07

The first round left three things to try: a service account of its own
(`NT SERVICE\<name>`, which Windows makes for a service that asks),
where the refusal of HTTPS comes from, and a TLS of our own. Six more
runs, and more tried in every run. The six of the first round were run
again with the rest.

| Run | Account | Own identity | Privileges |
|---|---|---|---|
| `own-account` | the service's own (`NT SERVICE\<name>`) | yes | as they come |
| `own-account-one-privilege` | the same | yes | `SeChangeNotifyPrivilege` |
| `own-account-restricted` | the same | yes, restricted | `SeChangeNotifyPrivilege` |
| `restricted-profile` | LocalService | yes, restricted | `SeChangeNotifyPrivilege` |
| `own-account-signed` | the service's own | yes | `SeChangeNotifyPrivilege` |
| `own-account-limits` | the service's own | yes | `SeChangeNotifyPrivilege` |

- Before `restricted-profile` the service's identity is given leave to
  write in the whole of LocalService's profile, files and registry: far
  more than a product would grant, to find whether that is where the
  refusal is.
- In `own-account-signed` the test service first tells Windows that
  from now on it loads Microsoft-signed libraries only. Our service
  cannot have that limit (`wireguard.dll` is WireGuard's); a program
  that only asks the internet could.
- In `own-account-limits` it sets that, every limit our service places
  on itself (`crates/service/src/harden.rs`), and "no window-system
  calls", which our service cannot have either. The last of them,
  "cannot start programs", stops the resolver being started: that run
  shows Windows' HTTP client under the limits, and not the resolver.

Beside the test service in the guest, built earlier and used as they
are: experiment 026's resolver with QUIC of its own on aws-lc, the same
with HTTP/3 of its own, and `wireguard.dll` as a library that is signed
and not by Microsoft. The resolver is there once more under a second
name, for which the guest is told "Microsoft-signed libraries only"
(`Set-ProcessMitigation`), and Windows is asked what limit that copy
runs under while it runs.

| Also tried, each run | Why |
|---|---|
| One request by Windows' HTTP client with nothing of the product's around it: without TLS, with it, and with "this client has no certificate" said first | is it TLS, and is it the search for a client's certificate? |
| Windows' TLS asked directly for a client's credentials, as it comes and with "none of mine" | is the refusal there? |
| Write in its own profile: where Windows keeps keys and certificates, and its own registry | what a restricted identity loses of its own |
| Nord's API in HTTP/3 only, by the product's code | Windows sends HTTP/3 from the kernel (experiment 026) |
| A DNS question by UDP from a socket of our own | what QUIC of our own would need |
| Listen on 127.0.0.1 port 53, UDP and TCP | what a resolver of our own would need |
| Load `wireguard.dll` | loaded, unless "Microsoft-signed only" is in force: the proof that the limit does what it says |
| The resolver, started by the test service: one name by Windows' HTTP client, by QUIC of its own (DoQ), by HTTP/3 of its own, DNSSEC checked | the ways of asking decision 0013 names, as this account |
| The same by DoQ, as the copy limited to Microsoft-signed libraries | QUIC and TLS of our own, compiled in, under that limit |
| That copy listening on 127.0.0.1 port 53, and a question put to it by UDP | the resolver whole, as this account |

## Results of the second round

Whole output: `results/run-2026-12-07.txt`. All twelve runs ran to the
end.

The six added runs:

| | `own-account` | `own-account-one-privilege` | `own-account-restricted` | `restricted-profile` | `own-account-signed` | `own-account-limits` |
|---|---|---|---|---|---|---|
| Account | its own | its own | its own | LocalService | its own | its own |
| Integrity level | high | high | high | system | high | high |
| Privileges in its token | 7 | 1 | 1 | 1 | 1 | 1 |
| Has `SeImpersonatePrivilege` | yes | no | no | no | no | no |
| Token restricted, for writing | no | no | yes | yes | no | no |
| Limits it set on itself | none | none | none | none | signed only | signed only and seven more |
| Load `wireguard.dll` | loaded | loaded | loaded | loaded | **refused, 577** | **refused, 577** |
| Nord's API, by the product's code (HTTP/2) | ok | ok | **failed, 12185** | **failed, 12185** | ok | ok |
| Nord's API, HTTP/3 only | ok | ok | **failed, 12190** | **failed, 12190** | ok | ok |
| A name, asked of public resolvers over HTTPS | ok | ok | **no answer** | **no answer** | ok | ok |
| Plain HTTP, by Windows' client | answered | answered | answered | answered | answered | answered |
| Windows' TLS, asked for a client's credentials | given | given | **refused, 0x8009030E** | **refused, 0x8009030E** | given | given |
| Write in its own profile: files | done | done | done | done (leave given) | done | done |
| Write in its own profile: registry | done | done | done | refused | done | done |
| A DNS question by UDP, a socket of our own | ok | ok | ok | ok | ok | ok |
| Listen on 127.0.0.1 port 53, UDP and TCP | bound | bound | bound | bound | bound | bound |
| Resolver: by Windows' HTTP client | ok | ok | **no answer** | not started, 0xc0000142 | ok | not started, 367 |
| Resolver: by QUIC of its own (DoQ) | ok | ok | ok | not started | ok | not started |
| Resolver: by HTTP/3 of its own | ok | ok | ok | not started | ok | not started |
| Resolver: DoQ, the copy limited to Microsoft-signed libraries | ok | ok | ok | not started | ok | not started |
| Resolver: that copy answering on 127.0.0.1 port 53 | ok | ok | ok | not started | ok | not started |
| Write: its own folder | done | done | done | done | done | done |
| Write: a folder for LocalService only | refused | refused | refused | refused | refused | refused |
| Write: the install folder; HKLM | refused | refused | refused | refused | refused | refused |
| Open the SYSTEM service's process | refused | refused | refused | refused | refused | refused |
| The LocalService service: put code in it; change who may | refused | refused | refused | refused | refused | refused |
| The pipe for its own identity | opened | opened | opened | opened | opened | opened |
| The pipe for SYSTEM alone | refused | refused | refused | refused | refused | refused |
| Firewall: add a sublayer | refused | refused | refused | refused | refused | refused |
| Act as a SYSTEM client that opened its pipe unguarded: write to HKLM | **done** | refused | refused | refused | refused | refused |
| The same, the client guarded | refused | refused | refused | refused | refused | refused |

What was added, in the six runs of the first round:

| | `system` | `localservice` | `sid` | `restricted-only` | `one-privilege` | `restricted` |
|---|---|---|---|---|---|---|
| Load `wireguard.dll` | loaded | loaded | loaded | loaded | loaded | loaded |
| Plain HTTP, by Windows' client | answered | answered | answered | answered | answered | answered |
| HTTPS, by Windows' client alone | 200 | 200 | 200 | **failed, 12185** | 200 | **failed, 12185** |
| The same, "this client has no certificate" said first | 200 | 200 | 200 | **failed, 12185** | 200 | **failed, 12185** |
| Windows' TLS, asked for a client's credentials | given | given | given | **refused, 0x8009030E** | given | **refused, 0x8009030E** |
| Write in its own profile: files, registry | done | done | done | refused | done | refused |
| Nord's API, HTTP/3 only | ok | ok | ok | **failed, 12190** | ok | **failed, 12190** |
| A DNS question by UDP, a socket of our own | ok | ok | ok | ok | ok | ok |
| Listen on 127.0.0.1 port 53, UDP and TCP | bound | bound | bound | bound | bound | bound |
| Resolver, all four ways, and answering on port 53 | ok | ok | ok | not started, 0xc0000142 | ok | not started, 0xc0000142 |

- **An account of its own did what LocalService could not.** The
  requests went through, and the LocalService service's process was
  refused it both ways: nothing else runs as this account. The pipe
  that names the service's identity opened; the rest was refused as it
  was to LocalService.
- **Windows gives that account `SeImpersonatePrivilege` too.** Seven
  privileges as they come, and with them the test service wrote to HKLM
  in the name of the SYSTEM program that opened its pipe. With one
  privilege (`sc privs`), refused. So the list of privileges is needed
  with this account as well.
- **It runs at high integrity** (S-1-16-12288), where LocalService and
  SYSTEM run at system integrity.
- **Windows made it a profile folder**,
  `C:\Windows\ServiceProfiles\<name>`. What becomes of that when the
  service is deleted was not looked at.
- **"Microsoft-signed libraries only" does what it says.** Without it
  `wireguard.dll` loaded; with it, refused (error 577,
  `ERROR_INVALID_IMAGE_HASH`). Windows' HTTP client went on working, in
  HTTP/2 and HTTP/3.
- **Every limit together.** Microsoft-signed libraries only; no
  window-system calls; no code made at run time; no libraries from
  shares or low-integrity files; no injected extension libraries; no
  links made by non-administrators followed; no outside fonts; cannot
  start programs. All eight were set, and Nord's API in HTTP/2 and in
  HTTP/3, both name lookups, UDP and listening on port 53 went through.
  The resolver could then not be started (error 367,
  `ERROR_CHILD_PROCESS_BLOCKED`): the last limit at work.
- **QUIC and TLS of our own under "Microsoft-signed libraries only".**
  The resolver with aws-lc and QUIC compiled in (2,368,000 bytes), the
  limit placed on it by name. Asked while it ran, Windows said the
  limit was on. It asked by DoQ, checked DNSSEC, and answered a UDP
  question on 127.0.0.1 port 53, in every run in which it started. The
  program's own file is not Microsoft's and ran: the limit is on what a
  program loads.
- **HTTP/3 by Windows went wherever HTTP/2 did**, whatever the account
  and the privileges. Windows sends it from the kernel (experiment
  026); the account asking made no difference here.
- **UDP and port 53 asked nothing of the account.** A UDP question from
  a socket of our own was answered, and 127.0.0.1 port 53 was bound for
  UDP and TCP, in all twelve runs: also restricted, with one privilege.
- **Restricted: where the refusal is.** Plain HTTP was answered. HTTPS
  failed with nothing of the product's around it, and saying "this
  client has no certificate" first changed nothing. Asked directly,
  Windows' TLS refused the program a client's credentials
  (`AcquireCredentialsHandleW`: 0x8009030E, `SEC_E_NO_CREDENTIALS`),
  also when asked for "none of mine". That is before any connection.
  In HTTP/3 the error is another: 12190
  (`ERROR_WINHTTP_HTTP_PROTOCOL_MISMATCH`).
- **It is not the profile.** A restricted LocalService service is
  refused writing in its own profile, files and registry. Given leave
  to write the files (`restricted-profile`), it wrote them and Windows'
  TLS refused it as before. The leave given on its registry did not
  reach where the write was tried, so that half shows nothing. But
  restricted in an account of its own, the service wrote both from the
  start, and was refused the same. So the cause is neither, and it is
  not the account. It was not found.
- **QUIC and TLS of our own went through restricted.** In
  `own-account-restricted` the resolver asked by DoQ and by HTTP/3 of
  its own, and answered on port 53. The same resolver asking by
  Windows' HTTP client got no answer.
- **A restricted LocalService service could not start a program**
  (0xc0000142, `STATUS_DLL_INIT_FAILED`); restricted in an account of
  its own, it could. Why was not looked for. So of the resolver as
  restricted LocalService, nothing is shown.

## What this does not show

- **Why Windows' TLS refuses a restricted identity.** Narrowed to the
  request for credentials; not explained.
- **What restricting an account of its own buys.** Nothing tried here
  told `own-account-restricted` from `own-account-one-privilege` but
  HTTPS failing. The account is in Users, Authenticated Users and "all
  services"; what those let it write was not gone through.
- **An AppContainer.** Microsoft's servicing criteria name it a
  boundary; they name no service account. Not tried.
- **The requests while the kill switch holds**, when the rule that lets
  them out would have to name this program. HTTP/3 by Windows is sent
  by System there (experiment 026).
- **The resolver under every limit.** It ran under "Microsoft-signed
  libraries only" and no other. The build with HTTP/3 of its own was
  not run under any.
- **TLS of our own over TCP, restricted.** What went through was QUIC.
- **The resolver as a service.** It was started by the test service and
  ran with that service's token.
- **Who else may take 127.0.0.1 port 53.** No privilege was needed for
  it; whether an ordinary user's program can have it first was not
  tried.
- **In an MSIX package.** What worked here was registered with `sc`.
  By Microsoft's schema page for a packaged service (`desktop6:Service`,
  read 2026-12-07) its account is one of `localSystem`, `localService`
  and `networkService`, and the page has no place for an account of the
  service's own, a list of privileges or the kind of identity. Page:
  `learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-desktop6-service`.
- **Long use**: sleep, a change of network, a second start.

## To run

    ./build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-fetch-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The test service is for the test machine. On any other computer it is
run only as `fetchlab say`.
