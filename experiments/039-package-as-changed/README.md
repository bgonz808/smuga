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

**Built, not yet run.**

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

## What this will not show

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
