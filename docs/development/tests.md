# Tests

ReefCrypt has several kinds of tests. All of them build with the Visual Studio x86 tools, so run
them on Windows after you [build](building.md) (or at least bootstrap OpenSSL).

| Test | Script | What it checks |
| --- | --- | --- |
| ECB vectors | `tests\test-ecb.ps1` | Known-answer test of the Blowfish ECB code against the vectors of the original FiSH 10 code (`tests\ecb-vectors.inc`). |
| Legacy key scope | `tests\test-legacy-scope.ps1` | How `blow.ini` legacy (`[contact]`) and network sections are read and written. |
| Key list | `tests\test-key-list.ps1` | What `/FiSH.listkeys` reports for each kind of `blow.ini` section, that no key is returned and `blow.ini` is not changed, and the `FiSH_ListKeys10` export of the built `fish_10.dll` (`-FishDir`, default `Release`). |
| Legacy lines | `tests\test-legacy-lines.ps1` | ECB and CBC lines through both DLLs' code: target lists, status targets, unusual line forms, long messages, the ECB warning, the `blow.ini` encoding, the DH1080 test vectors, and what is not sent on a WebSocket connection. Which lines are encrypted, blocked or sent as they are on other networks and after nick changes, and the marks of incoming lines in AEAD conversations. A table crosses every form of a name with every place where a name is read, also while the keys are locked. Takes a few minutes. |
| IRC detection | `tests\test-irc-detection.ps1` | How `fish_inject.dll` recognizes an IRC connection: every way to register, in any split, through proxies, TLS and STARTTLS. No received data can turn the encryption off, and other data passes unchanged. WebSocket connections of mIRC: only messages that ReefCrypt would change are held back. |
| AEAD | `tests\test-aead.ps1` | The AEAD implementation (deterministic crypto tests) and the AEAD key scope. |
| AEAD lines | `tests\test-aead-lines.ps1` | AEAD messages, actions, notices and topics as IRC lines, and `aead_show_old`: what is sealed, blocked, marked or passed on unchanged, in every line form that mIRC displays. |
| AEAD key exchange | `tests\test-aead-keyx.ps1` | Test vectors of both exchanges, state machines, tampering, removed offers, limits and the verified mark. |
| Sharing a channel key | `tests\test-aead-share.ps1` | The vectors, the parser, consent and the code in the answer, replacing a key, offers in another order, replayed, altered, expired and reflected ones, a restart, contacts that are not verified or whose key is used elsewhere, limits, nick changes, who has a key, and new channel keys. |
| Master password | `tests\test-master.ps1` | Test vectors, every operation on ANSI, UTF-8 and UTF-16 files, a failure, a damaged copy and a killed process at every step of a rewrite, read-only and busy files, IRC lines and exports while the keys are locked, several processes that write to one `blow.ini` at the same time and in a fixed order, a lost `master=` line, odd target lists, every form of a section header that Windows accepts, random files, WebSocket connections while the keys are locked, 3000 contacts, what stays in memory after locking, and the password dialog of the built `fish_10.dll` (`-FishDir`, default `Release`). With `-OldRelease <folder>`: an older release does not touch the protected keys, and both write the same bytes without a master password. The slow parts run at the same time, which takes two to three minutes on a fast computer. `-Long` tries 500 random files instead of 60. |
| OpenSSL imports | `tests\test-imports.ps1` | That the built DLLs (`-FishDir`, default `Release`) import no OpenSSL function missing from OpenSSL 3.0. |
| Cross-version compatibility | `tests\compat\test-compat.ps1` | Old releases against this build, and this build against old releases. |
| mIRC end-to-end | `tests\mirc\run-mirc-e2e.ps1` | Two real mIRC clients talking through a local IRC server. |

Run all unit tests (`tests\test-*.ps1`) at the same time, or a single one:

```powershell
pwsh -File .\tests\run-all.ps1
```

```powershell
pwsh -File .\tests\test-aead.ps1
```

`run-all.ps1` shows the output and the time of every test, and its exit code is 1 if one fails. While
you work, run the tests that belong to your change. Run all of them on the final commit, and with
`-Long` before a release.

The GitHub workflow `win32.yml` builds the DLLs, runs all unit tests and then the cross-version
compatibility test, on pull requests to `master` and on `master`. Start it by hand for other branches.

## Cross-version compatibility

ReefCrypt must keep interoperating with every earlier release and with other FiSH clients:
Blowfish ECB, Blowfish CBC (`+OK *...`), DH1080 and AEAD v1 traffic, and existing `blow.ini`
files. The harness in `tests\compat` checks that with the DLLs that were actually shipped, not
with recompiled sources.

```text
compat gen   <fish_10.dll> <dll-dir> <fixture.txt>
compat check <fish_10.dll> <dll-dir> <fixture.txt> [--verbose]
compat ref   <fish_10.dll> <dll-dir>
```

- `gen` encrypts a fixed corpus with fixed keys and writes a fixture, plus a `blow.ini`
  written by the same DLL.
- `check` makes another DLL verify every record.
- `ref` checks the DLL against the vectors of the original FiSH 10 code.

The records cover ECB, CBC, whole IRC lines, AEAD frames, DH1080, and keys in `blow.ini`
(including aliases and AEAD keys). The corpus covers keys of 1, 8, 16 and 56 bytes, the 64
and 72 byte legacy ECB keys (`enforce_max_key_length=0`), keys with spaces, punctuation and
UTF-8, and many text shapes.

```powershell
pwsh -File tests\compat\test-compat.ps1 [-FishDir <folder>] [-OldReleases <folder>,<folder>] [-DownloadReleases]
```

1. It checks `-FishDir` (default `Release`) against the original FiSH 10 ECB vectors and against
   every committed fixture.
2. With `-OldReleases` or `-DownloadReleases`, it generates a fixture with this build and lets
   every old release check it, and lets each old release generate a fresh fixture for this build.

`-DownloadReleases` downloads the ZIPs listed in `releases.csv` with `gh release download` and
refuses any ZIP whose SHA256 differs from the pinned value.

### AEAD frames and the clock

An AEAD v1 receiver rejects frames sealed more than 600 seconds away from its clock. To check
committed AEAD frames, `check` pins the clock that the DLL under test reads to the recorded
sealing time while it opens a frame. The DLL is otherwise unmodified.

### Compatibility matrix

Fixtures are committed for the releases below. They are generated once and **never
regenerated**: a fixture that no longer passes is a regression, not a stale file.

| Release | ZIP |
| --- | --- |
| [v1.0.0](https://github.com/samhan-io/ReefCrypt/releases/tag/v1.0.0) | `ReefCrypt-1.0.0-win32.zip` |
| [v1.1.0](https://github.com/samhan-io/ReefCrypt/releases/tag/v1.1.0) | `ReefCrypt-1.1.0-win32.zip` |
| [v1.1.1](https://github.com/samhan-io/ReefCrypt/releases/tag/v1.1.1) | `ReefCrypt-1.1.1-win32.zip` |
| [v1.1.2](https://github.com/samhan-io/ReefCrypt/releases/tag/v1.1.2) | `ReefCrypt-1.1.2-win32.zip` |
| [v1.1.3](https://github.com/samhan-io/ReefCrypt/releases/tag/v1.1.3) | `ReefCrypt-1.1.3-win32.zip` |
| [v1.2.0](https://github.com/samhan-io/ReefCrypt/releases/tag/v1.2.0) | `ReefCrypt-1.2.0-win32.zip` |
| [v1.2.1](https://github.com/samhan-io/ReefCrypt/releases/tag/v1.2.1) | `ReefCrypt-1.2.1-win32.zip` |

Release 1.0.0 has no AEAD, so the AEAD records are reported as not applicable for it.

## mIRC end-to-end

`run-mirc-e2e.ps1` starts two real mIRC clients (Alice and Bob), loads a ReefCrypt build in each,
and lets them talk through a throwaway local IRC server. Everything the clients send is
captured in `wire.log` and checked for plaintext leaks.

The workflow `mirc-e2e.yml` runs it for pull requests that change the DLLs, the script or the
harness, once against the same build and once against release 1.1.3. mIRC is shareware: the
workflow installs it from mirc.com on a throwaway runner after checking its signature, and never
stores or publishes a mIRC file.

Requirements:

- Windows 10 or 11 with an interactive desktop.
- PowerShell 7.
- Visual Studio 2022 or Build Tools with the C++ x86 tools (only to compile a tiny helper once).
- Python 3 on `PATH`.
- A clean mIRC 7.73+ install folder. It is only copied, never modified.
- A ReefCrypt build folder (the `Release` output or an extracted release ZIP).

```powershell
./tests/mirc/run-mirc-e2e.ps1 -Mirc C:\path\to\mirc-install -Build .\Release
```

Parameters: `-PeerBuild` (the build Bob uses, default `-Build`), `-Port` (local IRC server port,
default 16667), `-Work` (work directory), `-KeepWork` (keep an automatically created work
directory after a passing run).

The script prints one `PASS`, `FAIL` or `SKIP` line per check, and exits with 1 if any check
failed. After a failure, look at `wire.log` and `alice\events.log` / `bob\events.log` in the
work directory.

To test against an older release, pass it as the peer:

```powershell
./tests/mirc/run-mirc-e2e.ps1 -Mirc C:\path\to\mirc-install -Build .\Release `
    -PeerBuild C:\path\to\ReefCrypt-1.0.0-win32
```

AEAD scenarios are skipped automatically when a build does not export the AEAD functions
(for example 1.0.0).

| # | Covers |
| --- | --- |
| S1 | Channel ECB, both directions. |
| S2 | Channel CBC both ways, CBC `/describe` and `/notice` both ways, `+OK *` on the wire. |
| S3 | The `+p ` prefix sends plain text on purpose, and encryption resumes for the next message. |
| S4 | DH1080 `/keyx`, then an encrypted query both ways. |
| S5 | The peer changes nick: the key follows and the query stays encrypted. |
| S6 | A wrong key on one side: the other side shows undecryptable text, never plain text. |
| S7 | AEAD: channel and query messages decrypt with the `[AEAD]` mark. `/me` and `/describe` look like messages on the wire. A replayed and a tampered frame are not accepted. |
| S8 | The AEAD key follows a nick change of the peer in a query. |
| S9 | `/fishdebug` runs to the end. |
| S10 | AEAD key exchange: same code on both sides, four public notices, `[AEAD]` messages both ways, the verified mark. |
| S11 | With an existing AEAD key, nothing changes until the peer accepts. The new key is unverified. |
| S12 | With a legacy key, the exchange notices stay unencrypted, and NOTICE keeps the legacy key afterwards. |
| S13 | A lost REPLY or CONFIRM ends in a visible timeout, without an unconfirmed key or a fallback to DH1080. |
| S14 | A tampered REVEAL installs nothing. |
| S15 | Crossing starts give one shared key. A nick change cancels a running exchange. |
| S16 | With a `-PeerBuild` before 1.2: the old client ignores the exchange, and DH1080 still works. |
| S17 | Long AEAD messages arrive complete, in order, in several messages, also when mIRC cuts the line itself. |
| S18 | `/FiSH.checkupdate` against a local web server: newer, same, older and pre-release versions, and unusable answers. |
| S19 | `/FiSH.listkeys` with a few hundred keys, without key material or changes to `blow.ini`, and the full and simple menus of a query window. |
| S20 | A NOTICE to several channels is encrypted for each of them with its own key and mode. |
| S21 | Long ECB and CBC messages and actions arrive complete and in order in several messages. `split_long_messages=0` sends one line. |
| S22 | Mircryption's `DH1080_INIT_cbc` is answered with `DH1080_FINISH_cbc`, then an encrypted CBC query both ways. |
| S23 | Saving a setting keeps the ANSI text of `blow.ini`. |
| S24 | An ECB message from a contact set to CBC is decrypted, with one local warning. |
| S25 | AEAD actions: `/me` and `/describe` both ways, also long ones, look like messages on the wire. An older peer shows them as text starting with `* `. |
| S26 | AEAD notices both ways, to operators and to several channels. A Blowfish key with `encrypt_notice=1` stays in use, and a faked `[AEAD]` notice is marked. An older peer sees ciphertext. |
| S27 | `/onotice`, `/omsg`, `@#chan` and `+#chan` use the key of the channel, and `nick@server` the key of the nick. Lines that cannot be encrypted are not sent. |
| S28 | Without `plain_prefix`, `+p ` is the prefix and `+picard` is encrypted. An empty entry turns the prefix off. |
| S30 | Hybrid key exchange: same code on both sides, both users told that ML-KEM was used, sixteen public paced notices even with a legacy key, its duration, a cancel that stops the parts, `/fishdebug`. |
| S31 | Hybrid client and an older `-PeerBuild`, in both directions: the 1.2 exchange, and the user is told. Before 1.2: a timeout. `aead_keyx_hybrid=require` stops the exchange. |
| S32 | Hybrid key exchange under attack: a part dropped, a part changed, the REPLY turned into a 1.2 one. Nothing is installed, and there is no fallback. |
| S33 | AEAD topics both ways, after a rejoin and from the channel dialog. A topic at the limit of the server and a longer one. Old, cut and faked topics are marked, in every form of the line that mIRC accepts. A Blowfish key with `encrypt_topic=1` stays in use. An older peer sees ciphertext. |
| S34 | Old AEAD messages, actions and notices played back by a bouncer, with `aead_show_old` 0 and 1. Replays of fresh messages are still rejected. |
| S35 | Master password: set it in the real dialog while messages arrive, restart mIRC, connect with the dialog open. Locked: nothing is sent to targets with a key, `[LOCKED]` messages, no key exchange, a nick change. Wrong password, unlock, then ECB, CBC and AEAD both ways. |
| S36 | Master password: change it, `/FiSH.lock`, the old password is refused, text behind `/FiSH.unlock` is refused, turn it off. No file or window of mIRC has a password. Without the `master=` line, the affected contacts are named and get nothing. Unloading the DLL or leaving mIRC with an open dialog does no harm. |
| S37 | Servers and proxies that send a lot, or something unusual, before mIRC registers: more than 8 KB, PING, half a line, long and split proxy answers; in plain text, with TLS and with STARTTLS. Scripts that send lines of their own first. The messages after that must be encrypted. |
| S38 | Connections that are not IRC stay byte-identical: HTTP and HTTPS downloads, script sockets (plain and TLS, also with a WebSocket of their own), DCC SEND of 5 MB and of a text with IRC commands, and DCC CHAT, in both directions, active and passive. Runs before S37. |
| S39 | WebSocket servers (`ws:` and `wss:`): messages, actions, notices, CTCP and topics for a target with an ECB, CBC or AEAD key are not sent, each with an error, and everything for other targets is. Runs before S37. |
| S45 | Sharing a channel key: nothing for a contact that is not verified on either side, decline, accept, a wrong code, `replace`, a newer offer behind the question, replayed, reflected and altered notices, a nick change. No key in `wire.log`, `events.log`, a mIRC log, a setting or a window. Runs before S38. |
| S46 | `/FiSH.aeadrekey` with two receivers and one that cannot get the key, the reminder after a part and a kick but not after a lost connection, and names with characters of the mIRC language. |
| S47 | Sharing a channel key with a `-PeerBuild` before 1.3: it shows ciphertext, and the sender is told that 1.3 is needed. |
| S48 | A nick change copies the AEAD key but not the verified mark: messages stay encrypted, no channel key is shared with or taken from the new nick until its code is confirmed, and a mark of an older version is not enough. |
| S49 | `/FiSH.aeadrekey` keeps the old key while other offers fill the queue or when the connection ends during the question, and drops offers of the old key. |
| S50 | Channel names in offers: a warning for letters that are not ASCII, the same lines in the window of the menu, and invisible characters are refused. |
| S51 | Confirming a code marks only the key that was compared: a key exchange that finishes while the question of the menu is open or before `confirm` is typed, a code that was never shown, a wrong code, the code with spaces, a key replaced by another mIRC, and a new connection. |
| S52 | Lines and targets that need the key: `@#chan`, `/onotice`, `/omsg`, `nick@server`, lists, `#chan,`, lines without a colon, `+picard`, `SATOPIC`, `WALLCHOPS`. |
| S53 | A DH1080 exchange that would replace a key: the question, accept, decline, expiry, CBC to ECB, `]bob[` for `[bob]`, a request that somebody else swaps, a contact that quits, the global key, a request of Mircryption, special nicks and many requests. Takes two minutes. |
| S54 | Plain text in an AEAD conversation has the `[UNAUTHENTICATED]` mark in every tested form, also in lines that are not well formed and after the network name changes. `aead_drop_plaintext=1` drops them only for a key of this network. |
| S55 | A nick change after the network name changed, also with NickTracker off: nothing is sent to the new nick until the user decides. Names that the Windows code page lacks or that are not sent as UTF-8, and names that are not nicks. A second command or more text behind a CR, also when only some recipients of the line have a key. Runs before S54. |
| S56 | A contact whose key belongs to another network, or a server without a network name: nothing is sent in plain text. `/FiSH.allowplain` allows it for one contact, network and server. Runs before S38. |
| S57 | Channel keys and the rules for keys of other networks: accepting a key ends the permission for plain text and the question names the key elsewhere, an offer survives a repeated 001 and cannot be accepted under another network name, no new key if that name changes during the question, a space in front of the nick of an offer, and a nick change or quit after a code was shown. |

To read the menus, S19 right-clicks Alice's query window, so the mouse pointer moves for a
moment. The menu checks are skipped when the window cannot be clicked, for example on a locked
desktop.
