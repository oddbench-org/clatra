# Clatra

Clatra encrypts your files on your own device before any cloud or sync service sees them. It works with any folder that a sync client keeps up to date: Dropbox, Google Drive, OneDrive, iCloud Drive, Nextcloud, Syncthing, a network share or a USB drive. The service only stores files it cannot read, and it cannot change them, roll them back or swap them unnoticed.

The name comes from the Latin *clatra*, "lattice": the post-quantum algorithms Clatra uses for sharing are built on lattices.

> **Status: early development.** Nothing has been released. The storage format may still change, and the code has not been audited. Do not use it for data you cannot afford to lose.

## Features

- **File by file.** A storage is an ordinary folder that any sync client can handle file by file. File names and the times of your files are encrypted; with padding on, exact sizes are hidden too. The sync service still sees how many files there are, when and how often each changes, the length of names and which member wrote it, and it can probably work out how folders are nested.
- **Integrity across the whole storage.** Every entry is signed, and each device remembers what it has seen. A file that this device has seen before and that is then rolled back, replaced or reused raises an alarm instead of being shown as valid. A new device has nothing to compare with yet, and a file that is deleted or held back raises no alarm: keep a backup.
- **Sharing without a server.** Members are added by their public keys. Key exchange is hybrid post-quantum (X-Wing: ML-KEM-768 + X25519); signatures combine ML-DSA-65 and Ed25519.
- **Revocation.** Removing a member starts a new key epoch. The contents of files written afterwards are closed to the former member; names are not, for whoever can still reach the folder. Anything the former member signed is checked again before it is trusted.
- **Several ways to unlock.** Passwords (Argon2id, optionally with a key file), recovery keys and device keys.
- **Crash safety.** Changes go through a local journal, so a power loss or a half-synced folder never leaves a file that looks valid but is not.
- **No network code.** The libraries make no network requests and collect no telemetry.

## Cryptography

| Purpose | Algorithm |
| --- | --- |
| File content | XChaCha20-Poly1305 |
| File names | AES-256-SIV |
| Key derivation | HKDF-SHA-512 |
| Passwords | Argon2id |
| Key exchange | X-Wing (ML-KEM-768 + X25519) |
| Signatures | ML-DSA-65 and Ed25519, both required |

Clatra implements no cryptographic primitives of its own: it uses the [RustCrypto](https://github.com/RustCrypto) crates.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/core` | The storage format: keys, configuration, entries, blocks, history. No I/O. |
| `crates/format-ref` | A second copy of the format code, used to catch slips in the first. It shares its design and libraries, so it is not an independent check. |
| `crates/storage` | The layout of a storage on disk and crash-safe writing. No keys. |
| `crates/vfs` | Files and directories of an open storage: reading, writing, access management. |
| `crates/cli` | `clatra`, the command line client: files and folders, members and invitations, checking and repairing. |
| `crates/manifest-sim` | A prototype used to evaluate design options; not part of the product. |
| `crates/xtask` | Development tasks. |
| `vectors/v1` | Test vectors for the format. |

Desktop and mobile clients are planned.

## Command line

`clatra` works on a storage in a folder given with `--storage DIR`. What the device knows about it is kept in a state directory, `--state-dir` or `CLATRA_STATE_DIR`.

The password is asked every time, at the terminal, or read with `--password-file` or `--password-fd`; it is never an argument. Nothing is kept on the device unless you run `remember`, and commands that change who has access ask for the password even then. Every command for members is in this program, with no licence check.

| Command | What it does |
| --- | --- |
| `create` | Makes a new storage with a password and, unless you decline, a recovery key |
| `status [--full]` | Shows the id of the storage, its version, its members and a fork that waits. With `--full` it reads every directory and counts what is under old keys or left in a branch |
| `ls`, `cat`, `put`, `mkdir`, `rm`, `mv` | Work on single files and directories |
| `import`, `export` | Copy a directory tree in or out. After an interrupted `import`, run it again: it replaces what is there already |
| `check` | Looks for what is damaged, missing or left behind |
| `repair` | Gives files and folders their names back that a sync client has changed in case. It deletes nothing |
| `ignore ID…` | Has this device leave alone what you have looked at and do not want, such as the version behind an alarm; `--undo` takes that back |
| `alarm show PATH`, `alarm cat PATH`, `alarm accept PATH --id ID` | Look at a file that contradicts what this device has seen, read it, and accept it, without deleting anything |
| `state reset` | Puts aside what this device knows about a storage, when that is damaged or lost. An older state of the storage is not noticed afterwards, so it asks first |
| `members list` | Lists who can open the storage, by fingerprint: as groups, as a link, and as words with `--words` |
| `members revoke FINGERPRINT…` | Takes access away, then signs the files of the revoked member again |
| `password` | Changes your password and keeps your recovery key |
| `recovery-key new`, `recovery-key remove` | Makes a new recovery key, or removes it |
| `remember`, `forget` | Keeps your keys in the key store of the device, so that the storage opens there without the password, or removes them. Guarded by the login session only |
| `identity replace` | Makes new keys for you, if somebody may know your password |
| `sign-again [--confirm PATH…]` | Finishes a revocation: signs what a former member wrote again, after you have looked at it |
| `join request`, `join show`, `join cancel`, `join finish` | Ask to be let into a storage of somebody else, and finish once a member has added you |
| `members requests`, `members add`, `members reject`, `members fingerprint` | See who asks, let them in by their fingerprint, and show your own. `--qr` on `join request` and `members fingerprint` also shows the fingerprint as a QR code |
| `fork show`, `fork changes`, `fork choose`, `fork merge`, `fork adopt`, `fork clean` | When two members changed the access at the same time: look at the branches, choose one, and take over what was done in the other |
| `reencrypt [PATH]` | After a revocation: encrypts again what is still under keys the former member knows. It can be interrupted and repeated |
| `licenses` | Shows the notices of third-party parts |

Inviting somebody goes through the folder itself, and takes two messages outside it:

1. Share the folder with them through your provider, as you would share any folder.
2. They run `clatra join request` and send you the fingerprint it prints, through a messenger or in person.
3. You run `clatra members add` and paste that fingerprint; then you send them yours, which the command prints.
4. They run `clatra join finish`, paste your fingerprint, and set their own password and recovery key.
5. Nobody ever answers "yes" to a fingerprint on the screen: each side pastes what the other has sent, so the provider cannot put itself in between.

Somebody whose access was taken away, or who has lost both the password and the recovery key, asks the same way from their own device with `clatra join request --again`: they get new keys, and the device keeps what it knows about the storage. Revoke the old fingerprint if the keys were lost.

If two members change who has access at the same moment, for example each removes somebody, the storage has two branches and nobody's program decides between them. `clatra status` says so.

1. `clatra fork show` lists the branches, who signed what in each, and an id for each that is the same on every device.
2. Talk to the others outside the folder, then run `clatra fork choose ID` on every device, with the same id. Taking a branch that is not the one the device is on, or one that keeps somebody whom another branch removes, asks for confirmation; a script passes `--yes`.
3. `clatra fork changes` shows what the other branch did: who was added or removed there, and the paths written there. `clatra fork merge` carries over the changes of access you name and starts a new key epoch.
   If you set or changed your password, recovery key or keys in a branch that is left, `fork show`, `fork choose` and `fork changes` say so, and what to run again. Nothing of the left branch is carried over. If your only password was set there, as after a `join finish` at the wrong moment, `fork choose` has you set a new one before it takes the branch (`--new-password-file` and `--recovery-key` or `--no-recovery-key` for a script); the password and the recovery key of the left branch are void.
4. `clatra fork adopt` takes over the files, and `clatra fork clean` deletes the left versions once nothing is left to take over and every device has chosen. It refuses while they hold the only password of a member who has not set a new one yet, and names that member; `--lock-out FINGERPRINT` is for somebody who will not return. If a `fork choose` was stopped before the new password was stored, running `clatra fork choose` again, with the old password and no branch, goes on from there.

When one file is changed on two devices before they have synced, both versions carry the same number and only one is in the folder under the right name. Many sync clients put the other one beside it under a name of their own, its header and its content each for itself: `check` calls these `conflict-copy` and says what each of them is. Every device that saw the other one refuses that file, and only that file: `ls`, `check` and `export` go on and name it. `clatra alarm show PATH` says who signed what is there and what this device saw; `clatra alarm accept PATH --id ID` takes it, always with the password, and only the version whose id `alarm show` printed. Anything but that plain conflict is a possible rollback, for example a version older than the one this device saw, which can also be the lost update of a device that saved twice: at a terminal you confirm it by typing, a script adds `--rollback` to `--yes`. The same refusal is how an old version that somebody put back shows up, and `alarm show` tells these cases apart: read it before accepting. If you do not want that version, `clatra ignore ID` has this device leave it alone, and `check` calls it `ignored`. It is still not used, and nothing is deleted. That the version this device knows is not there is told by itself from then on (`header-missing`), and can be ignored in the same way. Any other version there is an alarm as before, and so is this one once the version this device knows, or a newer one, has been back in its place. Until then the name stays taken: to use it for something else, accept what is there and then remove it. `clatra ignore --undo ID` takes your decision back.

`ignore` also takes what a former member has signed and this device has not seen before the revocation, what is damaged or forged, and content whose header is gone (`header-missing`). `check` prints the id of each. What is damaged or forged can be neither accepted nor removed, so use another name for something new. A file that this device knows is there only if its entry is accepted in its place. Otherwise `check` tells it by itself, whatever stands there instead, lies beside it or has been ignored, so one file can be told twice, and with a directory that cannot be reached each file in it that this device knows.

How it is told depends on what is left. While its content is there, or a header of it that is signed and not old, it is `header-missing`, also if another file has its name by now: another device has renamed `log` to `log.1` and made a new `log`, and `log.1` does not reach this device. If nothing is left, it is `missing`, a note with a count for each directory. If nothing is left and another file has its name, `check` says nothing: every file looks like that which was deleted elsewhere and made anew, as many programs do when they save. What was in a directory of which nothing is left is told with that directory, and by itself if the directory is ignored or another one has its name.

No program can tell for certain what is only left over from what a sync client is still bringing, so nothing cleans up by itself, and `repair` has no option for it. What is left over takes up room and does no harm. A `conflict-copy` that is not the same as what is under the right name can be the only copy of what somebody wrote: if you want it out of the storage, move it somewhere else and keep it.

`check` and `repair` tell a script by the exit code how it stands:

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing to do. There can be notes: a file this device knew that is gone (`missing`), usually because another device has deleted it, though one that somebody keeps from you looks the same; what is left over or still arriving, a request that waits, what you have chosen to ignore |
| 1 | Something to look at, such as a file without its content or a conflict copy, or not everything could be read. Also any other error |
| 4 | Alarm: something contradicts what this device has seen |

A device that only ever runs `check` does not learn which files there are: only listing or opening them does that. If somebody then takes away the header of a file, `check` can only say that nothing names its content (`orphan-blocks`, a note). A device that has listed the file says `header-missing`, which is no note.

`check`, `repair` and `ignore` do not finish a change of this device that was interrupted, and say `unfinished`. Any other command that opens the storage does. Do that when syncing is over: if the content of a newer version is here and its header is not, finishing can cut that content short.

An invited member who opens the storage on a second device is told the fingerprint of the member who signed the configuration found there. They compare it with that member over another channel, as when they joined, and then give it once with `--signer`; the program never asks yes or no about it.

`clatra help COMMAND` explains each of them. Some things to know:

- `put`, `import` and `rm` replace or remove what you name without asking, as usual on a command line. These ask first: `mv` onto an existing file, `recovery-key remove`, `identity replace`, `members revoke`, and the choices about a fork, an alarm and the local state. When the password comes from a file nobody is asked at the terminal, and the command needs `--yes`.
- Names that begin with `.clatra-part-` are kept for uploads in parts and refused for files and directories.

- A changed password or recovery key does not close old versions: whoever has the old one and an old copy of the folder still reads that copy. `identity replace` and `members revoke` are for the case that somebody else may know a secret.
- On Unix a password file must not be readable or writable by other users (`chmod 600`). On Windows this is not checked.

## Building

Clatra needs Rust 1.100 or newer.

There is no release yet, and none can be built: the storage format is not ready, so `cargo build --release` and `cargo install` stop with `not for release`. Storages made by earlier builds cannot be opened. To try Clatra out, make a debug build:

```sh
cargo build --workspace
cargo test --workspace
target/debug/clatra help
```

On Linux the command line client needs `libdbus-1-dev` and `pkg-config` to build, and the binary links the libdbus of the system: that is how it reaches the key store.

The CI also runs `cargo clippy`, a build with the minimum Rust version, and [`cargo deny`](https://github.com/EmbarkStudios/cargo-deny). `cargo deny` checks licences and advisories, and bans the usual network crates by name.

## Security

Clatra protects your files from the storage provider and from anybody with access to the synced folder, including former members. It does not protect against malware on a device while a storage is open, and it does not hide how many files and directories there are.

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/oddbench-org/clatra/security/advisories/new), not in public issues.

## Supporting the project

Clatra has no tracking and no ads. If you would like to help it along, you can donate:

| | |
| --- | --- |
| Ko-fi | <https://ko-fi.com/W7W51Y1N6Q> |
| USDT or USDC (ERC-20, Ethereum) | `0x0112Ae671493cA16DBE21B71FC9f3Eb173D786f2` |
| Bitcoin | `bc1qedjx3xmrk6qmv8jvqz473asnx0g3amkct2gshd` |
| Monero | `894pA3Ddjd3jbrxsqszxiCWi2a4KBPuNs6UDYqfmKcmodDQEJJLGCbKABphz6fHXxaApfVAgekX3N9GKnF3rN7eGTv1RrcM` |

Send USDT and USDC on the Ethereum network only. Before sending, compare the address with the one on [the project page](https://oddbench-org.github.io/clatra/#donate).

## Licence

The libraries that implement the format and the storage (`clatra-core`, `clatra-format-ref`, `clatra-storage` and `clatra-vfs`) are licensed under the [Apache License 2.0](LICENSE-APACHE), so that any program can read and write Clatra storages.

Everything else, including the applications, is licensed under the [GNU General Public License v3.0 only](LICENSE-GPL).

Unless you state otherwise, any contribution you submit for inclusion is licensed under the licence of the part it changes, without any additional terms or conditions.
