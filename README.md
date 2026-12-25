# Clatra

Clatra encrypts your files on your own device before any cloud or sync service sees them. It works with any folder that a sync client keeps up to date: Dropbox, Google Drive, OneDrive, iCloud Drive, Nextcloud, Syncthing, a network share or a USB drive. The service only stores files it cannot read, and it cannot change them, roll them back or swap them unnoticed.

The name comes from the Latin *clatra*, "lattice": the post-quantum algorithms Clatra uses for sharing are built on lattices.

> **Status: early development.** Nothing has been released. The storage format may still change, and the code has not been audited. Do not use it for data you cannot afford to lose.

## Features

- **File by file.** A storage is an ordinary folder that any sync client can handle file by file. File names and the times of your files are encrypted; with padding on, exact sizes are hidden too. The sync service still sees how many files there are, when and how often each changes, the length of names and which member wrote it, and it can probably work out how folders are nested.
- **Integrity across the whole storage.** Every entry is signed, and each device remembers what it has seen. A file that this device has seen before and that is then rolled back, replaced or reused raises an alarm instead of being shown as valid. A new device has nothing to compare with yet, and a file that is deleted or held back raises no alarm: keep a backup.
- **Sharing without a server.** Everybody who can open a storage has a role: Viewers read, Editors write, Admins let others in and shut them out, and the owner, whose keys only the recovery key opens, names the Admins. The commands to invite and remove people and to change a role are still being built, so this version of the program cannot do that yet. Key exchange is hybrid post-quantum (X-Wing: ML-KEM-768 + X25519); signatures combine ML-DSA-65 and Ed25519.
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
| `crates/core` | The storage format: keys, who has access, entries, blocks. No I/O. |
| `crates/format-ref` | A second copy of the format code, used to catch slips in the first. It shares its design and libraries, so it is not an independent check. |
| `crates/storage` | The layout of a storage on disk and crash-safe writing. No keys. |
| `crates/vfs` | Files and directories of an open storage: reading, writing, access management. |
| `crates/cli` | `clatra`, the command line client: files and folders, checking and repairing. |
| `crates/manifest-sim` | A prototype used to evaluate design options; not part of the product. |
| `crates/xtask` | Development tasks. |
| `vectors/v1` | Test vectors for the format. |

Desktop and mobile clients are planned.

## Command line

`clatra` works on a storage in a folder given with `--storage DIR`. What the device knows about it is kept in a state directory, `--state-dir` or `CLATRA_STATE_DIR`.

The password is asked every time, at the terminal, or read with `--password-file` or `--password-fd`; it is never an argument. Nothing is kept on the device unless you run `remember`, and even then the password is asked for to change it, to accept or ignore what was refused, to go on without a change to who has access or hide what a former Admin leaves (`decide yes`, `decide hide`), and to `reencrypt`. Every command is in this program, with no licence check.

| Command | What it does |
| --- | --- |
| `create` | Makes a new storage with a password and a recovery key. The recovery key makes you the owner, so at a terminal you type it back before anything is made. With `--recovery-key` it goes to the standard output, for a script or into a file, and with `--save-recovery-key FILE` into a new file, which on Unix only you can read. On Windows such a file has no protection of its own: whoever can open the folder it is in can read it. This version cannot replace it later |
| `status` | Shows the id of the storage, its owner, who you are and what you may do, how many members there are, and why nothing can be written now, if that is so. With `--full` it reads every directory and counts what a former member can still read. `--json` is for scripts |
| `ls`, `cat`, `put`, `mkdir`, `rm`, `mv` | Work on single files and directories |
| `import`, `export` | Copy a directory tree in or out. After an `import` that did not store everything, run the same command again: it leaves what is there already with the same size, time and content, stores what is missing, and replaces what is different |
| `check` | Looks for what is damaged, missing or left behind |
| `repair` | Gives files and folders their names back that a sync client has changed in case. It deletes nothing. With `--folders` it also makes the folder of each directory that has none |
| `ignore ID…` | Has this device leave alone what you have looked at and do not want, such as the version behind an alarm; `--undo` takes that back |
| `decide list` | Shows what waits for you: a change to who has access that is missing, with the id of the question, and what former Admins have removed without effect. `--json` is for scripts |
| `decide yes ID`, `decide no ID` | Goes on without what is missing, or goes on waiting for it |
| `decide hide FINGERPRINT` | Shows nothing more of what this former Admin has removed without effect; `--undo` shows it again |
| `alarm show PATH`, `alarm cat PATH`, `alarm accept PATH --id ID` | Look at a file that contradicts what this device has seen, read it, and accept it, without deleting anything |
| `state reset` | Puts aside what this device knows about a storage, when that is damaged or lost. An older state of the storage is not noticed afterwards, so it asks first |
| `members list` | Lists who can open the storage, with their roles and by fingerprint: as groups, as a link, and as words with `--words`. The owner has a second one, for the keys that sign files every day. Without a recovery key the owner stands there alone, opened by nothing, and you with the role that you have. `--json` is for scripts |
| `members fingerprint` | Shows your own fingerprint, or with `--of-owner` that of the owner, to send to somebody who opens the storage for the first time; `--qr` also as a QR code |
| `password` | Changes your password and keeps your recovery key. It ends with an error as long as the folder does not take the new one; other devices want the old one until then, and the next command stores it. The old password is not shut out for good, see below |
| `remember`, `forget` | Keeps your keys in the key store of the device, so that the storage opens there without the password, or removes them. Guarded by the login session only |
| `reencrypt [PATH]` | Encrypts again what is still under keys that a former member knows. It can be interrupted and repeated |
| `licenses` | Shows the notices of third-party parts |

A storage that was made without a recovery key has an owner in name only, whose keys are lost from the start: nobody can ever be invited to it, nobody who learns the password can be shut out, and a forgotten password loses everything. So `create` makes one unless you say `--no-recovery-key`, and at a terminal type that you want none. Whoever has the key owns the storage for good.

When a device opens a storage for the first time, it shows whose storage that is, by the fingerprint of the owner. Compare it with them over another channel, or give it with `--owner`, and then no other storage is opened: whoever can write to the folder can put one of their own there. If the password opens more than one member or storage, or opens one while files of others have not arrived yet, the program asks who you are. It also asks once somebody has been removed: it can have been their password. In a folder that is new to the device it asks which storage you mean if there are several and it knows one of them. Without a terminal it opens nothing and names the options: `--owner` says whose storage is meant, `--member` who you are. Afterwards the device remembers it.

Who has access is written down as signed changes, and changes made on two devices at the same time both hold. Every device keeps copies of them outside the folder and puts back what is missing or damaged there, so nobody who was removed comes back because somebody turns the folder back. Reading always goes on. But nothing is written, and a command that would write ends with exit code 6, as long as one of these is open:

- A change is missing that another file names, or one is there that cannot be read. It can be the removal of somebody who could then read what you write now. Usually syncing brings it within minutes. If it never comes, you decide: at a terminal a command that writes asks whether to wait, which is the default, or to go on without it. In a script, or if the storage was opened without the password, it names the command for that, `clatra decide yes ID`. There is one question for all that is missing, and none about the same again. If several members use one device, each of them is asked: what one of them decides, or has seen, holds for nobody else. The id stands for what was shown. If somebody else is concerned by then, or a part of it has arrived, it is not taken any more, and `clatra decide list` shows the new one. If more is missing by then, it still answers what you have seen.
- The owner uses a newer version of Clatra. Update this one too. If an Admin has made a change with a newer version, that is a question like the one about a change that is missing.
- Who has access was changed on two devices at the same time, so a new key is needed. A device of an Admin makes it by itself as soon as it runs.
- An Admin gave you no key that works: their program is faulty, they mean it, or they knew a change that never arrived here and that can be about you. No device makes a new key for that by itself, so ask another Admin for any change to who has access: it gives you one.
- An Admin has removed somebody, but the owner had ended their time as an Admin and did not know of it. That does not count, so whoever was removed can still read. At a terminal the program names them all once and goes on. A script stops, and so does a command with `--password-file` or `--password-fd` at a terminal, where perhaps nobody reads it, until `clatra decide list` has shown them. Such a removal can be signed long afterwards, once for each member, and once more if it names a change that is not here: then it can still count. If you want to hear no more of it, `clatra decide hide FINGERPRINT` does that for one former Admin, until the owner makes them an Admin again and ends that too.

`clatra status` says which of them it is. As long as a change is missing, `ls`, `cat`, `export`, `members` and `alarm` say after what they show that it is not confirmed: who has access, and so whose files count, can have changed. If you go on without a change, it can be that a member has no key for what you write from then on. The program names them each time, until an Admin makes any change to who has access.

If somebody is let in or removed while an `import` runs, what it had encrypted before that is not stored, and the same command again stores it. A change of a single file that was interrupted before a removal and is finished after it stays readable for whoever was removed: the program says so, and `reencrypt` encrypts it anew, which takes nothing back that they have read. One that was made by whoever was removed is not finished, also if somebody else uses the device now: the version in the storage stays, and the program says where the data of the change is kept. The other way round, what an Editor had begun is finished also if somebody opens the storage there who may only read, and they are told whose it was.

When one file is changed on two devices before they have synced, both versions carry the same number and only one is in the folder under the right name. Many sync clients put the other one beside it under a name of their own, its header and its content each for itself: `check` calls these `conflict-copy` and says what each of them is. Every device that saw the other one refuses that file, and only that file: `ls`, `check` and `export` go on and name it. `clatra alarm show PATH` says who signed what is there and what this device saw; `clatra alarm accept PATH --id ID` takes it, always with the password, and only the version whose id `alarm show` printed. Anything but that plain conflict is a possible rollback, for example a version older than the one this device saw, which can also be the lost update of a device that saved twice: at a terminal you confirm it by typing, a script adds `--rollback` to `--yes`. The same refusal is how an old version that somebody put back shows up, and `alarm show` tells these cases apart: read it before accepting. If you do not want that version, `clatra ignore ID` has this device leave it alone, and `check` calls it `ignored`. It is still not used, and nothing is deleted. That the version this device knows is not there is told by itself from then on (`header-missing`), and can be ignored in the same way. Any other version there is an alarm as before, and so is this one once the version this device knows, or a newer one, has been back in its place. Until then the name stays taken: to use it for something else, accept what is there and then remove it. `clatra ignore --undo ID` takes your decision back.

`ignore` also takes what a former member has signed, or somebody who may only read, and this device has not accepted before, what is damaged or forged, and content whose header is gone (`header-missing`). `check` prints the id of each. What is damaged or forged can be neither accepted nor removed, so use another name for something new. A file that this device knows is there only if its entry is accepted in its place. Otherwise `check` tells it by itself, whatever stands there instead, lies beside it or has been ignored, so one file can be told twice, and with a directory that cannot be reached each file in it that this device knows.

How it is told depends on what is left. While its content is there, or a header of it that is signed and not old, it is `header-missing`, also if another file has its name by now: another device has renamed `log` to `log.1` and made a new `log`, and `log.1` does not reach this device. If nothing is left, it is `missing`, a note with a count for each directory. If nothing is left and another file has its name, `check` says nothing: every file looks like that which was deleted elsewhere and made anew, as many programs do when they save. What was in a directory of which nothing is left is told with that directory, and by itself if the directory is ignored or another one has its name.

No program can tell for certain what is only left over from what a sync client is still bringing, so nothing cleans up by itself, and `repair` has no option for it. What is left over takes up room and does no harm. A `conflict-copy` that is not the same as what is under the right name can be the only copy of what somebody wrote: if you want it out of the storage, move it somewhere else and keep it.

The exit code tells a script how a command has ended:

| Exit code | Meaning |
| --- | --- |
| 0 | It is done |
| 1 | An error that has no code of its own, also if you may read the storage but not write to it, or are no longer a member |
| 2 | A mistake in the command line |
| 3 | Wrong password or key |
| 4 | Alarm: something contradicts what this device has seen |
| 5 | There is no such file, no such finding, or no such question |
| 6 | Nothing was written, or not the rest of it, because something has to arrive or somebody has to decide first. The same command can succeed later |

For `check` and `repair` three of them say how it stands:

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing to do. There can be notes: a file this device knew that is gone (`missing`), usually because another device has deleted it, though one that somebody keeps from you looks the same; what is left over or still arriving, a request that waits, what you have chosen to ignore, a change to who has access that does not count (`change-void`), one without which you go on, or a key in one that does not open and that you have got from another one (`root-locked`) |
| 1 | Something to look at, such as a file without its content, a conflict copy, a change to who has access that is missing (`change-missing`) or needs a newer version of the program (`newer-change`), or a key that such a change does not give you, or that does not open, and that you have not got from elsewhere (`root-locked`), or not everything could be read. Also any other error |
| 4 | Alarm: something contradicts what this device has seen |

A device that only ever runs `check` does not learn which files there are: only listing or opening them does that. If somebody then takes away the header of a file, `check` can only say that nothing names its content (`orphan-blocks`, a note). A device that has listed the file says `header-missing`, which is no note.

A directory whose folder is not there is empty or still arriving, and nobody can tell which: some services do not carry empty folders. `check` says `not-here`, and nothing is put into the directory. When syncing is over, `clatra repair --folders` makes the folder. What arrives later is in it all the same.

`check`, `repair` and `ignore` do not finish a change of this device that was interrupted, and say `unfinished`. Nor does `decide list`. Any other command that opens the storage does, and so does `repair --folders` when it makes a folder. Do that when syncing is over: if the content of a newer version is here and its header is not, finishing can cut that content short. If nothing is in the folder `config/`, the storage may still be arriving: then the change waits, nothing is put back there, and a command that would write ends with exit code 6. Run it again when syncing is over. If it still says so, `clatra repair` puts back what belongs into `config/`. `check` puts nothing back: it says that `config` is `missing`, which is no note here, and goes on with the rest.

`clatra help COMMAND` explains each of them. Some things to know:

- `decide yes` does not ask again: whoever gives the id has seen the question.
- `put`, `import` and `rm` replace or remove what you name without asking, as usual on a command line. These ask first: `mv` onto an existing file, `ignore`, the choices about an alarm and the local state, and `create` where a part of another storage is. When the password comes from a file nobody is asked at the terminal, and the command needs `--yes`.
- Names that begin with `.clatra-part-` are kept for uploads in parts and refused for files and directories.
- A name longer than 1024 bytes is refused. So is a new name with a character that this version of the program does not know yet, such as an emoji newer than it. A file that a newer version has given a name with such a character can be read, changed and renamed, but moved to another folder only under another name.

- A changed password does not shut out the old one for good. This program does not use the old one any more, but what it opens stays in the folder. So whoever knows it and has the folder can still open the storage by taking the newer file away. They read everything, also what is written from then on, and can change files as you if they can write to the folder. If somebody may know it, export your files, import them into a new storage, and stop using this one.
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

Send USDT and USDC on the Ethereum network only. Before sending, compare the address with the one on [clatra.oddbench.org](https://clatra.oddbench.org/#donate).

## Licence

The libraries that implement the format and the storage (`clatra-core`, `clatra-format-ref`, `clatra-storage` and `clatra-vfs`) are licensed under the [Apache License 2.0](LICENSE-APACHE), so that any program can read and write Clatra storages.

Everything else, including the applications, is licensed under the [GNU General Public License v3.0 only](LICENSE-GPL).

Unless you state otherwise, any contribution you submit for inclusion is licensed under the licence of the part it changes, without any additional terms or conditions.
