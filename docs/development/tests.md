# Tests

ReefCrypt has several kinds of tests. All of them build with the Visual Studio x86 tools, so run
them on Windows after you [build](building.md) (or at least bootstrap OpenSSL).

| Test | Script | What it checks |
| --- | --- | --- |
| ECB vectors | `tests\test-ecb.ps1` | Known-answer test of the Blowfish ECB code against the vectors of the original FiSH 10 code (`tests\ecb-vectors.inc`). |
| Legacy key scope | `tests\test-legacy-scope.ps1` | How `blow.ini` legacy (`[contact]`) and network sections are read and written. |
| IRC detection | `tests\test-irc-detection.ps1` | How `fish_inject.dll` recognizes an IRC connection: every way to register, in any split, through proxies, TLS and STARTTLS. No received data can turn the encryption off, and other data passes unchanged. |
| Lines | `tests\test-legacy-lines.ps1` | Which outgoing lines are encrypted, blocked or sent as they are, for every form of a line and target and on other networks, and the marks of incoming lines in AEAD conversations. A table crosses every form of a name with every place where a name is read. Takes about a minute. |
| AEAD | `tests\test-aead.ps1` | The AEAD implementation (deterministic crypto tests) and the AEAD key scope. |
| AEAD key exchange | `tests\test-aead-keyx.ps1` | Test vectors, state machine, tampering, limits and the verified mark. |
| Cross-version compatibility | `tests\compat\test-compat.ps1` | Old releases against this build, and this build against old releases. |
| mIRC end-to-end | `tests\mirc\run-mirc-e2e.ps1` | Two real mIRC clients talking through a local IRC server. |

Run a script with `pwsh -File`, for example:

```powershell
pwsh -File .\tests\test-aead.ps1
```

The GitHub workflow `win32.yml` runs the legacy scope, IRC detection and line tests, builds the DLLs, runs
the AEAD tests and then the cross-version compatibility test, on every push and on pull requests to
`master`.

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
| S7 | AEAD: channel and query messages decrypt with the `[AEAD]` mark. `/me` and `/describe` to an AEAD target are refused with nothing on the wire. A replayed and a tampered frame are not accepted. |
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
| S37 | Servers and proxies that send a lot, or something unusual, before mIRC registers: more than 8 KB, PING, half a line, long proxy answers and proxy answers in several parts; in plain text, with TLS and with STARTTLS. Scripts that send lines of their own first. The messages after that must be encrypted. |
| S38 | Connections that are not IRC stay byte-identical: HTTP and HTTPS downloads, script sockets (plain and TLS), DCC SEND of 5 MB and of a text with IRC commands, and DCC CHAT, in both directions, active and passive. Runs before S37. |
| S39 | A contact whose key belongs to another network, or a server without a network name: nothing is sent in plain text. `/FiSH.allowplain` allows it for one contact, network and server. Runs before S38. |
| S40 | Lines and targets that need the key: `@#chan`, `/onotice`, `/omsg`, `nick@server`, lists, `#chan,`, lines without a colon, `+picard`, `SATOPIC`, `WALLCHOPS`. |
| S41 | A DH1080 exchange that would replace a key: the question, accept, decline, expiry, CBC to ECB, `]bob[` for `[bob]`, a request that somebody else swaps, a contact that quits, the global key, special nicks and many requests. Takes two minutes. |
| S42 | Plain text in an AEAD conversation has the `[UNAUTHENTICATED]` mark in every tested form, also in lines that are not well formed and after the network name changes. `aead_drop_plaintext=1` drops them only for a key of this network. |
| S43 | A nick change after the network name changed, also with NickTracker off: nothing is sent to the new nick until the user decides. Names that the Windows code page lacks or that are not sent as UTF-8, and names that are not nicks. A second command behind a CR. Runs before S42. |
