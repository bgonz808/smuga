# Experiment 035: the requests to the internet, made inside an AppContainer

Asked 2026-12-07. Experiment 034 found an account for the part that
reads from the internet: one of the service's own, with one privilege.
That is hardening. Microsoft's servicing criteria (read 2026-12-06 for
034) name no service account as a boundary; they name the AppContainer.
Could that part be started inside one, and still do its work?

**Built, not yet run.**

## What is tried

An AppContainer is not something a service is registered into: a
program is started into one by its parent, which names the container
and the capabilities it is to have. So here a service (the launcher)
starts the one under test as its child. Two launchers are tried:
LocalSystem, as our service is today, and an account of the service's
own with one privilege, as 034 found.

## What was built

- Experiment 034's test service (`../034-fetch-account/harness/`), with
  three roles added:
  - **launch**, a service. Starts the same program as `inside`, and
    experiment 026's resolver, each as a child inside an AppContainer
    with the capabilities the run names. Their output comes back on a
    pipe the launcher made, so the report does not depend on the child
    being able to write anywhere.
  - **inside**: everything 034's `fetch` tries, and what is listed
    below, written to its output.
  - **sid**: the identity Windows derives from the container's name.
- The service standing in for ours (`up`, LocalSystem) also serves two
  pipes that name the container's identity, one of them marked writable
  from low integrity, and listens on 127.0.0.1 port 8053.
- `scripts/vm-container-lab.ps1`: in the test virtual machine, eleven
  runs.

| Run | Launcher | Container | Capabilities |
|---|---|---|---|
| `outside-system` | LocalSystem | none | |
| `system-none` | LocalSystem | ordinary | none |
| `system-internet` | LocalSystem | ordinary | `internetClient` |
| `outside-own` | own account, one privilege | none | |
| `own-none` | own account, one privilege | ordinary | none |
| `own-internet` | own account, one privilege | ordinary | `internetClient` |
| `own-internet-server` | the same | ordinary | and `internetClientServer`, `privateNetworkClientServer` |
| `own-less` | the same | less privileged | `internetClient` |
| `own-less-more` | the same | less privileged | and `lpacCryptoServices`, `lpacIdentityServices`, `registryRead`, `lpacCom` |
| `own-internet-profile` | the same | ordinary, its profile made first | `internetClient` |
| `own-internet-limits` | the same | ordinary | `internetClient`; the child sets all eight limits of 034 on itself |

- The two `outside` runs are the controls for the test itself: the same
  children, started the same way, with no container. What a container
  is meant to refuse must be seen to succeed there.
- The two `none` runs are the control for the container: with no
  capability, the network must be refused.
- "Less privileged": the child is not one of "all application
  packages", so it is let into less of Windows. The four named
  capabilities in `own-less-more` are a guess at what Windows' HTTP
  client then needs.
- `own-internet` is the one hoped for.

## What each run tries

Everything in experiment 034's list, by the child, and:

| Also tried | Why |
|---|---|
| Is the token an AppContainer's, whose, with which capabilities, at what integrity | that it is what was asked for |
| Read: the report folder (the container is not named there) | must be refused inside |
| Read: the install folder; Windows' hosts file | what it can still see |
| Write: a folder that names the container, marked low integrity; the same, not marked | what it takes to give it a place to write |
| The pipe that names the container, as it comes and marked low | how it would hand over what it fetched |
| TCP to the SYSTEM service's listener on 127.0.0.1 | may it reach other programs on this computer |
| The resolver, started by the launcher inside the same container: by Windows' HTTP client, by QUIC of its own, by HTTP/3 of its own, and limited to Microsoft-signed libraries | the ways of asking decision 0013 names |
| That resolver listening on 127.0.0.1 port 53 inside, and a UDP question put to it by the launcher, outside | can a resolver of our own live in one |
| The resolver started by the child itself (034's list) | may a contained program start another |

## What this will not show

- **The requests while the kill switch holds**, and how a rule would
  name a contained program.
- **A container started by anything but a service** in session 0.
- **Why**, where something is refused: only that it is.

## To run

    ../034-fetch-account/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-container-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The test service is for the test machine. On any other computer it is
run only as `fetchlab say`.
