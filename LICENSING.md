# Licensing

smuga is free software. This file says under what terms, part by part.
It is the project's own statement of what it understands the terms to
be, not legal advice.

smuga is an independent project. It is not made, endorsed or supported
by Nord Security, NordVPN, WireGuard LLC or the WireGuard project. Their
names are used here only to say what the software works with.

## Our own code

Everything in this repository that we wrote is licensed under the GNU
General Public License, version 3 or (at your option) any later version
(SPDX: `GPL-3.0-or-later`). The text of version 3 is in [LICENSE](LICENSE).

    Additional permission under GNU GPL version 3 section 7

    If you modify this Program, or any covered work, by linking or
    combining it with wireguard.dll (the WireGuardNT library published
    by WireGuard LLC, or a modified version of that library), containing
    parts covered by the terms of that library's own licence, the
    licensors of this Program grant you additional permission to convey
    the resulting work.

The permission covers our code only. We cannot grant it for anyone
else's.

## What the programs are built from

The repository holds none of the following. The build fetches each at a
pinned commit or version (`experiments/021-own-glue/scripts/fetch-*.sh`,
`harness/Cargo.lock`).

| Part | Licence | In |
|---|---|---|
| libtelio (Nord Security) | GPL-3.0-only | the service |
| NepTUN (Nord Security; from Cloudflare's BoringTun) | BSD-3-Clause | the service |
| wireguard-nt-rust-wrapper, wireguard-uapi (Nord Security) | MIT | the service |
| crates from crates.io | mostly MIT or Apache-2.0; the full list is what `cargo deny check licenses` accepts (`harness/deny.toml`) | all three programs |
| Natural Earth map data | public domain | the tray |

Because the service program contains libtelio, the service program as
a whole can be passed on only under GPL-3.0. The tray and the set-up
program do not contain libtelio; they are separate programs that talk
to the service through a pipe.

### libtelio and NepTUN are changed at build time

`experiments/021-own-glue/rules.toml` lists every change the build
makes to libtelio and NepTUN, each with its reason; `slim.py` applies
them and takes them off again. Each change leaves a comment beginning
`// smuga:` at the place it was made. The rules quote short passages of
those projects to find their place, and are offered under the licence
of the project each applies to as well as under ours.

If you receive a smuga program, the source it was built from is: the
pinned commits of libtelio and NepTUN, those rules, the lock file and
the build scripts, all at the commit the program names in its log at
start ("commit ...").

## wireguard.dll

`wireguard.dll` is not ours and is not free software in the sense of
the licences above. It is the WireGuardNT library, published as a
signed binary by WireGuard LLC under its "Prebuilt Binaries License"
(`LICENSE.txt` in the `wireguard-nt` archive at
https://download.wireguard.com/wireguard-nt/); the source it is built
from is licensed GPL-2.0 (https://git.zx2c4.com/wireguard-nt/).

- It is not in this repository. The build fetches the official archive
  from WireGuard's site.
- It is used unmodified, and only through the interface in
  `wireguard.h`, which is what that licence permits when the file is
  passed on beside other software.
- The build and the service both refuse any file whose SHA-256 is not
  the one in `harness/service/src/verify.rs`, and the build also
  requires a valid signature by WireGuard LLC.
- That licence does not let WireGuard's name be used to endorse or
  promote this project, and nothing here is meant to.
