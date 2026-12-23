# mIRC end-to-end regression harness

`run-mirc-e2e.ps1` starts two real mIRC clients (Alice and Bob), loads a ReefCrypt
build in each and lets them talk through a throwaway local IRC server. Everything the
clients send is captured in `wire.log` and checked for plaintext leaks.

The workflow `mirc-e2e.yml` runs it for pull requests that change the DLLs, the script or
this harness, once against the same build and once against release 1.1.3. mIRC is shareware:
the workflow installs it from mirc.com on a throwaway runner after checking its signature,
and never stores or publishes a mIRC file.

## Requirements

- Windows 10 or 11 with an interactive desktop (mIRC opens windows; dialogs are
  clicked away automatically).
- PowerShell 7.
- Visual Studio 2022 or Build Tools with the C++ x86 tools (only to compile the tiny
  `mcmd.cpp` helper once; it is cached under `%TEMP%\reefcrypt-e2e-tools`).
- Python 3 on `PATH` (runs `ircd.py` and `mallory.py`).
- A clean mIRC 7.73+ install folder (containing `mirc.exe`). It is only copied, never
  modified, and nothing of mIRC is stored in this repository.
- A ReefCrypt build folder containing `fish_10.dll`, `fish_inject.dll`, `fish_10.mrc`,
  `libcrypto-3.dll`, `libssl-3.dll` and `libcrypto-legacy.dll` (the `Release` output
  folder or an extracted release zip).

## Running

```powershell
./tests/mirc/run-mirc-e2e.ps1 -Mirc C:\path\to\mirc-install -Build .\Release
```

Parameters: `-PeerBuild` (build used by Bob, default `-Build`), `-Port` (local IRC
server port, default 16667), `-Work` (work directory, default a new temp folder),
`-KeepWork` (keep an automatically created work directory after a passing run).

The script prints one `PASS`, `FAIL` or `SKIP` line per check and a summary, and exits
with 1 if any check failed. After a failure the work directory is kept; look at
`wire.log` and `alice\events.log` / `bob\events.log` (what each client saw after
decryption). The script only stops the mIRC and Python processes it started itself.

### Cross-version check

Download an older release zip from
<https://github.com/samhan-io/ReefCrypt/releases>, extract it and pass it as the peer:

```powershell
./tests/mirc/run-mirc-e2e.ps1 -Mirc C:\path\to\mirc-install -Build .\Release `
    -PeerBuild C:\path\to\ReefCrypt-1.0.0-win32
```

Alice runs the current build, Bob the old one. AEAD scenarios are skipped
automatically when a build does not export the AEAD functions in `fish_10.dll`
(for example 1.0.0), so the non-AEAD scenarios still show that old and new builds
interoperate.

## Scenarios

| # | Covers |
|---|--------|
| S1 | Channel ECB, both directions. |
| S2 | Channel CBC both ways, CBC `/describe` (ACTION) and `/notice` both ways (`encrypt_action=1`, `encrypt_notice=1`), `+OK *` on the wire. |
| S3 | `+p ` prefix typed in the edit box sends plaintext on purpose (the only allowed plaintext marker), and encryption resumes for the next message. |
| S4 | DH1080 `/keyx`, then an encrypted query both ways. |
| S5 | Peer changes nick; the key follows and the query stays encrypted both ways. |
| S6 | Wrong key on one side: the other side shows undecryptable text, never plaintext, in both directions. |
| S7 | AEAD (ChaCha20-Poly1305): keys from `FiSH_GenAeadKey10` / `FiSH_WriteAeadKey10`; channel and query messages travel as `+FISH-AEAD1 ...` and decrypt (with the `[AEAD]` mark); `/me` and `/describe` to an AEAD target are refused and nothing reaches the wire; a replayed and a tampered frame injected by `mallory.py` are not accepted by either client. |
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

Every scenario uses unique markers. After each scenario the wire log is searched and
any marker found in a client-to-server line is a `FAIL`, except the deliberate `+p`
one. Delivery is also checked on the receiving side through `testhook.mrc`, which logs
the decrypted text of each incoming message to `events.log`.

## mIRC quirks the harness works around

- FiSH must be loaded before the client connects, and mIRC needs `[ssl] load=1` in
  `mirc.ini` (the harness writes it).
- The About dialog blocks mIRC's startup until closed, and a script replaced outside
  mIRC is skipped from `[rfiles]` at startup. The harness therefore clicks Yes, Cancel
  and OK on dialogs of its own instances and loads the scripts with `/load -rs`; if
  the init that normally runs on START did not happen, it performs the same init
  itself.
- Only the first matching `on INPUT` per script fires, and `/msg` does not trigger
  `on INPUT`. Scenarios that depend on it (`+p`, `/me`, `/describe` refusal) use
  `/editbox -n <window> <text>`, which simulates typing.
- mIRC renames a query window before `on NICK` fires, so the nick change scenarios use
  `/msg` rather than window names.
- A blocking dialog would hang the SendMessage API call, so every call to mIRC keeps
  clicking dialogs while it waits. `mcmd.exe` uses a per-run shared-memory index
  (`MCMD_INDEX`) so concurrent runs do not collide.
