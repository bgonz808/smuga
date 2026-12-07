# Experiment 034: the requests to the internet, made by a lesser account

Asked 2026-12-06. Our service runs as LocalSystem because it makes the
adapter, sets addresses and routes, and writes the firewall's rules. In
the same process it also asks Nord's API and public resolvers, and reads
what they answer. Could that part be a second service, of an account
that can do none of the first?

Run in the test machine 2026-12-06. In short:

- **As LocalService, yes.** The product's own requests went through as
  they do for SYSTEM, also with one privilege in place of eleven.
- **With its identity restricted, no.** Every HTTPS request by Windows'
  HTTP client then failed (error 12185). Plain TCP, an echo request and
  a name asked of Windows still worked.
- **Without the restriction, one privilege is not enough.** The service
  may still change who may get into another LocalService service's
  process, and such a service, as Windows gives the account, holds the
  privilege this one gave up.

So the proposal as first put (LocalService, restricted, one privilege)
does not work with Windows' HTTP client as it stands. What to try next
is at the end.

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
  service set up six ways in turn.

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

## Results

Whole output: `results/run-2026-12-06.txt`.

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

## What this does not show, and what to try next

- **Why the restricted identity breaks HTTPS**, and whether granting
  that identity something would mend it.
- **A service account of its own** (`NT SERVICE\<name>`, which Windows
  makes for a service that asks): shared with nothing, so no neighbour
  to borrow from, and not restricted. Not tried.
- **A TLS of our own** in place of Windows' (decision 0014's opt-in
  build): plain TCP worked restricted, so that should; not tried.
- **An AppContainer.** Microsoft's servicing criteria name it a
  boundary; they name no service account.
- **The requests while the kill switch holds**, when the rule that lets
  them out would have to name this program.

## The second round: built, not yet run

Four more runs, and more tried in every run.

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
  "cannot start programs", is expected to stop the resolver being
  started.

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

## To run

    ./build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-fetch-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The test service is for the test machine. On any other computer it is
run only as `fetchlab say`.
