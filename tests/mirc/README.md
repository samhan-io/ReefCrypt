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
  `mcmd.cpp` helper once; it is built in the work directory).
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
`-KeepWork` (keep an automatically created work directory after a passing run),
`-Only S16,S19` (run only these scenarios).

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
| S7 | AEAD (ChaCha20-Poly1305): keys from `FiSH_GenAeadKey10` / `FiSH_WriteAeadKey10`; channel and query messages travel as `+FISH-AEAD1 ...` and decrypt (with the `[AEAD]` mark); `/me` and `/describe` to an AEAD target look like messages on the wire; a replayed and a tampered frame injected by `mallory.py` are not accepted by either client. |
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
| S34 | Old AEAD messages, actions and notices played back by a bouncer, with `aead_show_old` 0 and 1. Replays of fresh messages are still rejected. Plaintext is marked in every line form that mIRC displays, for example with leading spaces, or with a CR or NUL inside. |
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
| S58 | A channel operator writes to a contact in the same channel on a server with `CPRIVMSG` and `CNOTICE`, as on EFnet: messages, actions and notices with ECB, CBC and AEAD. |

S10 to S16 run with `aead_keyx_hybrid=off`, so they keep covering the exchange of 1.2. S30 to S32
turn the hybrid exchange on, and are skipped when a build does not have it. With the same build on
both sides, Bob stands in for the older client in S31.

The exchange scenarios attack through `wire.log.filter`, which `ircd.py` reads for every message.
A line is `<drop|tamper|delay|downgrade> <text prefix> [n]`, where `n` limits it to the n-th
matching message.

S33 and S34 play a hostile server and a bouncer through `wire.log.play`: `ircd.py` sends each line
`<nick> <raw line>` of that file as it is, and then deletes the file.

S35 and S36 type into the password dialog of the DLL with window messages, one per letter, through
its control numbers in `fish_10/src/master_ids.h`. There is no other way in. They are skipped when
Alice's build has no master password.

Every scenario uses unique markers. After each scenario the wire log is searched and
any marker found in a client-to-server line is a `FAIL`, except the deliberate `+p`
one. Delivery is also checked on the receiving side through `testhook.mrc`, which logs
the decrypted text of each incoming message to `events.log`.

## mIRC quirks the harness works around

- FiSH must be loaded before the client connects, and mIRC needs `[ssl] load=1` in
  `mirc.ini` (the harness writes it).
- The About dialog blocks mIRC's startup until closed, and a script replaced outside
  mIRC is skipped from `[rfiles]` at startup. The harness therefore clicks Yes, Cancel
  and OK on dialogs of its own instances (never on the master password dialog) and loads the scripts with `/load -rs`; if
  the init that normally runs on START did not happen, it performs the same init
  itself.
- Only the first matching `on INPUT` per script fires, and `/msg` does not trigger
  `on INPUT`. Scenarios that depend on it (`+p`, typed `/me`) use
  `/editbox -n <window> <text>`, which simulates typing.
- mIRC renames a query window before `on NICK` fires, so the nick change scenarios use
  `/msg` rather than window names.
- mIRC opens popup menus only for real mouse input. S19 therefore right-clicks Alice's query
  window (the pointer moves for a moment) and reads the menu that opens. The menu checks are
  skipped when the window cannot be clicked, for example on a locked desktop.
- A blocking dialog would hang the SendMessage API call, so every call to mIRC keeps
  clicking dialogs while it waits. `mcmd.exe` uses a per-run shared-memory index
  (`MCMD_INDEX`) so concurrent runs do not collide.
