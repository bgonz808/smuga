# Experiment 034: the requests to the internet, made by a lesser account

Asked 2026-12-06. Our service runs as LocalSystem because it makes the
adapter, sets addresses and routes, and writes the firewall's rules. In
the same process it also asks Nord's API and public resolvers, and reads
what they answer. Could that part be a second service, of an account
that can do none of the first?

**Built, and not yet run in the test machine.**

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

## To run

    ./build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-fetch-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The test service is for the test machine. On any other computer it is
run only as `fetchlab say`.
