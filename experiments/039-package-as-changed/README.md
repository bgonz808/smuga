# Experiment 039: the product in a package, after it was changed for one

Asked 2026-12-07. Experiments 037 and 038 said what a package needs of
the product: the data out from beside the program, into the folder
Windows makes for the package; no set-up program to lean on. The
product was changed accordingly (f569fc1): in a package the service
keeps its data in that folder, keeps the key itself under its own
account, and is given the key by `smuga key`, which hands it over as an
administrator. Does that hold, in a package, in the test machine?

Who can read the key and who can change it are asked separately: they
are guarded by different things (the encryption; the folder), and one
failing would not show in the other.

Run in the test machine, 2026-12-07, twice (the second time for one
thing the first lost). In short: **it holds.**

- **The data is in Windows' folder and nowhere beside the program**;
  the service's look at its installation found nothing; its status
  said it had no key, and after one was given, that it had.
- **Reading the key.** SYSTEM read and decrypted it. An administrator
  read the file and could not decrypt it. A user could not read the
  file. The file in the form the key was kept in until now, where a
  user could read it, was decrypted by the user.
- **Changing the key.** SYSTEM could. An administrator could not, and a
  user could not: neither open it for writing nor make a file beside
  it.
- **The next version found the key and went on with the log.**
- **The tray was started by Windows at sign-in**, about a minute after
  it, and worked. Experiment 038 had looked too soon.
- **`smuga status` by its name to type** answered a user at the
  desktop.
- **A key given by a user, through the elevated copy, is the key the
  service then holds.** Read back as SYSTEM, it was the second made-up
  key and no longer the first. (Seen in the second run: the first lost
  those lines to a fault in the lab's script.)
- **Removed with the package: the folder, the key in it, the service,
  the tray.**
- **One line of the service's log was wrong for a package** ("as the
  set-up program left it"). Mended.

## What was built

- `package/AppxManifest.xml`: experiment 037's, and the request for the
  package's folder for the whole computer.
- `build.sh`: two versions of the package from `built/winhttp`.
- `scripts/vm-package-lab.ps1`: in the test virtual machine, one pass.
  It makes up two keys in the guest (32 random bytes each; nobody's),
  and puts there two small scripts of its own that say whether a file
  can be read, decrypted, or written to, and never what it holds.

## The pass

| Step | Looked at |
|---|---|
| The package is added | Where the service keeps its data: nothing beside the program, the log in Windows' folder. What its look at its installation finds. That its status says it has no key |
| A made-up key is given, straight (`smuga key --have`, as SYSTEM) | Kept, and where; the status |
| Who can read the key as kept | SYSTEM: reads and decrypts. An administrator: reads the file, cannot decrypt. A user (at the desktop, below): cannot read the file. Beside it, a file in the form the key was kept in until now, in a folder anyone may read: who decrypts that |
| Who can change it | SYSTEM can. An administrator, a user: open it for writing, make a file beside it |
| The next version is added over it | The key still there and still read; the log going on |
| The guest signs its user in by itself; programs are raised without asking; restart | |
| At the desktop, without an administrator's rights | `smuga status`. Reading and changing the key. A second made-up key given by `smuga key --have`: it must start itself again elevated and pass the key on; is the key the service then holds that one. The tray: started at sign-in, given two and a half minutes; if not, started three ways, and what Windows wrote down about it |
| The package is removed | The folder and the key gone |

No tunnel is made.

## Results

Whole output: `results/run-2026-12-07.txt`, and of the second run
`results/run-2026-12-07-again.txt`. The two agree in everything both
show.

| | Seen |
|---|---|
| Beside the program, a folder `data` | not there, at any step |
| In Windows' folder for the package's data | the log; after a key was given, `secret\nordlynx-key.own`; after the update, the same and the service's history |
| The service's status, before a key | "the service has no key yet: `smuga key` gives it one" |
| `smuga key --have`, as SYSTEM | "The service has the key"; the service's log: given by an administrator, kept encrypted to its own account |
| The next version over it | the key read and decrypted as before; the log went on (the lines of before, the stop, the new start) |
| The package removed | the service unregistered, the folder for its data gone, the tray ended |

### Who can read the key

| | The key as the service keeps it | A file in the old form, in a folder anyone may read |
|---|---|---|
| SYSTEM | read, and **decrypted** | |
| An administrator | read; decrypting **refused** ("Key not valid for use in specified state") | decrypted |
| A user, at the desktop | **could not be read** (access denied) | **decrypted** |

So the two guards are each seen at work: the folder keeps a user from
the file, and the encryption keeps an administrator who has the file
from the key. And the form the key was kept in until now was readable
by anyone who could read the file, which is why the folder had to do
all the work then.

### Who can change the key

| | Open the key's file for writing | Make a file beside it |
|---|---|---|
| SYSTEM | could | could |
| An administrator | refused | refused |
| A user, at the desktop | refused | refused |

### At the desktop

| | Seen |
|---|---|
| `smuga status`, typed | answered |
| The tray | **started by Windows after sign-in**: seen running 66 s after it in the first run, 25 s in the second; its log: 150 countries from the built-in copy, then from Nord. Windows' own record: the process made for the application `Tray` |
| A second key, `smuga key --have`, typed by the user | "Windows now asks whether smuga may run as an administrator ... The service has the key". The service's log: given by an administrator. **The key read back as SYSTEM: the second made-up key's SHA-256, where before it was the first's** |

- **The elevated hand-over works, in a package, by the name to type.**
  The user's copy of the program, without an administrator's rights,
  started itself again elevated and passed the key on; the service
  took it; and what the service then held was that key.
- **A fault of the lab's script, in the first run.** After the restart
  it numbered its runs from one again and, where a new run had not yet
  written, took files left by a run of the same number before the
  restart. Three lines of the first run's step 7 are not the commands'
  own; its results file says which. Mended, and run again.
- **Windows wrote down**, both times, that it could not delete the
  service's file and `wireguard.dll` of the version before, in its
  folder for removed packages (access denied), after the update. What
  becomes of them was not followed.
- **One line of the service's log was wrong**: with nothing found in a
  package it said "as the set-up program left it (...; set-up program
  present)", which is what it says after a set-up install. It now says
  what was looked at in a package.

## What this does not show

- **Windows' own question** when a program asks for an administrator's
  rights: the guest is set not to ask, since nobody is there to answer.
  That the hand-over waits for the answer, and what it does at "no",
  is for a person to try.
- **A real key, or a connection.**
- **Someone with the disk in their hands**: what encryption to the
  service's account is worth against that is not something this can
  show. By what is known of it: nothing, without disk encryption.

## To run

    scripts/build.sh winhttp
    experiments/039-package-as-changed/build.sh
    sudo powershell -NoProfile -ExecutionPolicy Bypass -File <full path>\scripts\vm-package-lab.ps1 -Repo <repository> -PasswordFile <file> -Log <full path>\out\raw\run.log

Every path in full: the elevated window does not start in the folder it
was asked from.

The packages are for the test machine. They are not passed on to
anyone.
