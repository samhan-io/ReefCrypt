# ReefCrypt

ReefCrypt is an encryption plug-in for mIRC 7 based on
[FiSH 10](https://github.com/flakes/mirc_fish_10) by flakes. It interoperates with
FiSH clients, the original *blowcrypt/bloW* script, and *Mircryption*. Existing
installations use the same DLL filenames, mIRC commands, and blow.ini profiles.
It encrypts private chats, channels, actions, notices and topics in three formats:

| Format | Works with | Key exchange |
| --- | --- | --- |
| AEAD (ChaCha20-Poly1305), recommended | ReefCrypt 1.1 or later | `/FiSH.aeadkeyx`, 1.2 or later |
| Blowfish CBC | FiSH 10, Mircryption and other CBC clients | `/keyx` (DH1080) |
| Blowfish ECB | All FiSH clients | `/keyx` (DH1080) |

**[Website](https://samhan-io.github.io/ReefCrypt/)** ·
**[Manual](https://samhan-io.github.io/ReefCrypt/manual/)** ·
**[Roadmap](https://samhan-io.github.io/ReefCrypt/manual/development/roadmap/)**

The official ReefCrypt channel is **#reefcrypt on EFnet**, for questions, help and
release news.

## SETUP

ReefCrypt integrates with mIRC in memory and leaves the mirc.exe file on disk intact.

Furthermore, we now have an installer that handles most of the setup routine for you.
All you have to do is download and point it to the directory where your mIRC installation
is located.

The installer automatically detects whether mIRC is running in portable mode or not.
If portable mode is detected, setup won't leave any traces on your system outside
of the mIRC folder.

If you just upgraded from mIRC 6, you have to manually unload the `FiSH.mrc` file.

### DOWNLOAD

See [ReefCrypt releases](https://github.com/samhan-io/ReefCrypt/releases) for packages
or [BUILD.md](BUILD.md) to compile the DLLs.

### MANUAL SETUP

In case you prefer to not use the installer for whatever reason, you can still download
a zip file. Here are the instructions to get ReefCrypt going in that case. We assume you are
running mIRC in portable mode.

* Shut down mIRC, extract all \*.dll files and fish_10.mrc to your mirc.exe folder.
* If you do not have an existing configuration file, extract blow.ini-EXAMPLE and rename it to "blow.ini".
* Start mIRC back up.
* Load the script: `//load -rs $qt($nofile($mircexe) $+ fish_10.mrc)`
* Restart mIRC.

In case you are __not__ running mIRC in portable mode, please extract the \*.dll files to
your *Program Files\mIRC* folder and the fish_10.mrc and blow.ini files to *%appdata%\mIRC*.
Use `//load -rs fish_10.mrc` to load the script.

### SECURITY INFORMATION

Please refer to the [SECURITY](SECURITY.md) document.

## TROUBLESHOOTING

* Do you have the latest release? Check the downloads page for updates.

* You have to set `load=1` under `[ssl]` in mirc.ini. The installer does this, and fish_10.mrc
  sets it on first start if it is missing. Restart mIRC when the status window asks you to.

* Use mIRC 7.73 or later.

* Check for ReefCrypt startup notices for fish_inject.dll and fish_10.dll in the mIRC status window.

* Do you use any kind of connect-on-startup script? You may have to turn that off or add a timer.
  The fish_10.mrc script MUST be loaded before any connection is made or it will not work.
  If it is loaded while connected, it says so in the status window: reconnect to each server.

* Ensure that fish_10.mrc is not loaded/started twice.

* You can check the active path to blow.ini using `//echo %blow_ini`

* For legacy ECB keys between 57 and 72 bytes, use the blow.ini option
  `enforce_max_key_length=0`. Longer CBC keys are accepted, as in older versions;
  the cipher uses their first 56 bytes.

* If an error like "*patching ... failed*" shows up, something specific to your system went wrong.
It could be something simple like an incompatible OpenSSL DLL, something weird like
your anti-virus program, or a bug in ReefCrypt. Check existing reports or open an
issue on the [ReefCrypt issue tracker](https://github.com/samhan-io/ReefCrypt/issues).
(Hint for Windows Vista and above: Hit Ctrl + C to copy the message box contents into the clipboard,
then paste into your bug report using Ctrl + V)

* To dump a lot of useful debug information, use:

        /fishdebug

* Ensure that blow.ini is writable by mIRC - if it's not, you will be notified on startup.

* Known issues are listed at the end of this README.

* If you are unable to resolve your problem, ask for help in #reefcrypt on EFnet, the
official ReefCrypt channel.

### OpenSSL compatibility with mIRC 7.83 and 7.85

mIRC includes its own SSL support. ReefCrypt uses the external OpenSSL 3 DLLs
for encryption and to intercept TLS reads and writes. [mIRC SSL documentation](https://www.mirc.com/ssl.html)

If ReefCrypt reports an OpenSSL error on startup, close mIRC and copy the following
files from the same FireDaemon OpenSSL 3.5 LTS ZIP to the folder containing
`mirc.exe`. Back up any existing copies before replacing them.
[FireDaemon downloads](https://kb.firedaemon.com/support/solutions/articles/4000121705)

| ZIP path | Name alongside `mirc.exe` |
| --- | --- |
| `x86/bin/libcrypto-3.dll` | `libcrypto-3.dll` |
| `x86/bin/libssl-3.dll` | `libssl-3.dll` |
| `x86/lib/ossl-modules/legacy.dll` | `libcrypto-legacy.dll` |

Set `load=1` in the `[ssl]` section of `mirc.ini`, restart mIRC, and run
`/fishdebug`. Check that `SSL ready` is `$true` and `SSL mode` is `1`.
To check key storage, run `/FiSH.setkey #fish-test test-key` on a connected
network, verify it with `/FiSH.showkey #fish-test`, then remove it with
`/FiSH.removekey #fish-test`. This setup was reported to work with
mIRC 7.83 using OpenSSL 3.6.0 and with mIRC 7.85 using OpenSSL 3.5.9.
[mIRC 7.83 report](https://github.com/flakes/mirc_fish_10/issues/80#issuecomment-3651525338),
[mIRC 7.85 report](https://github.com/flakes/mirc_fish_10/issues/80#issuecomment-6372411019)

## FEATURES

### AEAD

AEAD messages cannot be changed, replayed or forged without the key. ReefCrypt shows them with
the `[AEAD]` mark, and marks anything else in the same conversation as `[UNAUTHENTICATED]`.
The format is public: [docs/fish-aead-v1.md](docs/fish-aead-v1.md).

* Private chat: run `/FiSH.aeadkeyx nick`, then compare the 12-digit code by voice and confirm it
  with `/FiSH.aeadverify nick confirm`.
* Channel: one person runs `/FiSH.genaeadkey #channel` and passes the key on through a safe
  channel. The others enter it with `/FiSH.setaeadkey #channel`. From version 1.3, the key can be
  sent in a private chat, see below.

New in version 1.3, which is available as a [release candidate](https://github.com/samhan-io/ReefCrypt/releases) for testing:

* `/me`, notices and channel topics are encrypted with AEAD too. Notices and topics need 1.3 on
  both sides. `aead_notice=0` restores the notices of version 1.2.
* The key exchange combines X25519 with ML-KEM-768 when both sides have version 1.3, so that it
  also resists quantum computers. With 1.2 clients, it works as before.
  See [docs/fish-aead-keyx-v2.md](docs/fish-aead-keyx-v2.md).
* `/FiSH.aeadsharekey #channel nick` offers the AEAD key of a channel to a contact, encrypted in the
  private chat. Both sides need 1.3 and a verified key for the private chat. The contact sees who
  offers which key and accepts with `/FiSH.aeadacceptkey` or declines with `/FiSH.aeaddeclinekey`.
  `/FiSH.aeadrekey #channel nick nick` makes a new key when somebody has left.
  See [Share a channel key](docs/usage/sharing-keys.md).
* After a nick change, the new nick gets the AEAD key but is no longer marked as verified, because a
  server can invent nick changes. Compare the code again and type `/FiSH.aeadverify nick confirm`.
* `aead_show_old=1` shows the messages that a bouncer plays back, with their date.
* On a server with a WebSocket address (`ws:` or `wss:`), which ReefCrypt does not support,
  messages for a contact with a key are not sent, instead of being sent in plain text.

See [AEAD channels and queries](docs/usage/aead.md) for details and limits.

### MASTER PASSWORD

Version 1.3 can encrypt the keys in blow.ini with a password of your choice, so that a copy of the
file is useless without it. It is optional and off by default. Run `/FiSH.masterpassword` to set,
change or remove it, `/FiSH.unlock` after starting mIRC, and `/FiSH.lock` to lock the keys again.
While they are locked, nothing is sent to contacts that have a key, and encrypted messages stay
encrypted.

* **A forgotten password cannot be recovered.** The keys are then lost.
* Keep a backup of blow.ini. If its `master=` line gets lost, no password opens the protected keys.
  ReefCrypt then names the affected contacts and sends nothing to them.
* Several mIRC on one computer can share a blow.ini: only one of them writes to it at a time. This
  does not work between computers that share it over the network.
* Remove the password before you go back to an older version. Older versions keep the protected
  keys in the file, but cannot use them. They encrypt Blowfish messages with a wrong key, so that
  nobody can read them. Versions 1.1 and 1.2 block AEAD messages. After a nick change, versions 1.1.0
  to 1.2.0 can send messages to the new nick in plain text; 1.2.1 does not send them. Versions before
  1.1 and FiSH 10 ignore AEAD keys.

See [Master password](docs/usage/master-password.md).

### KEY LIST, SIMPLE MENU AND UPDATE CHECK

Version 1.3 adds `/FiSH.listkeys`, which lists the contacts that have a key without showing the
keys, and an optional simple right-click menu. `/FiSH.checkupdate` (1.2.1 or later) looks for a
newer version when you ask for it. See [Commands and menus](docs/usage/commands.md).

### MULTI-NETWORK SUPPORT

The old FiSH never supported using different keys for #chan on NetworkOne and #chan
on NetworkTwo. ReefCrypt keeps separate keys per network and continues to read existing
blow.ini profiles. If only one of the two channels has a key, `/FiSH.allowplain #chan` allows
plain text in the other one.

### CBC MODE

ReefCrypt implements Mircryption's CBC mode, as defined here:
www.donationcoder.com/Software/Mouser/mircryption/extra_cbcinfo.php

ReefCrypt retains FiSH 10’s DH1080 negotiation for CBC. CBC is enabled
automatically when both clients support this negotiation. ReefCrypt also answers Mircryption's
own `DH1080_INIT_cbc`. The protocol is described in [docs/dh1080.md](docs/dh1080.md).

Messages that are too long for one IRC line after encryption are sent as several complete
messages. Set `split_long_messages=0` in blow.ini to turn this off.

There are however at least three broken DH1080 implementations that take the remainder of
the string in `DH1080_(INIT|FINISH)` instead of splitting at space characters:

* "[G]Script (OrbitIRC)", "Trillian Astra" and "[FiSH-irssi] (https://github.com/markusn/FiSH-irssi)".

You can use the right-click menu in queries to selectively disable CBC mode key exchange
for those users. Please note that this is only a problem if you initiate the key exchange,
not if they do.

For contacts who use WeeChat, irssi, KVIrc, Quassel, Konversation or eggdrop, see
[Other IRC programs](docs/usage/other-clients.md): commands, settings and what each program sends
without encryption. Each one was tested with ReefCrypt.

## ABOUT

ReefCrypt's `fish_10.mrc` is derived from the FiSH 10 script (by flakes, itself based
on FiSH 1.30 by RXD), restructured for ReefCrypt. It retains the
script filename, the `/FiSH.*` and `/keyx` commands, the existing `blow.ini` profiles,
and DH1080 key exchange with ECB and optional CBC negotiation.

RXD wrote the original FiSH 1.30 add-on. The historical FiSH 10 script adapted RXD's
`FiSH.mrc` with changes by flakes. The repository history records that earlier work.

FiSH 10 uses [MinHook](https://github.com/TsudaKageyu/minhook) by TsudaKageyu and
utility methods from [iNFekt](http://code.google.com/p/infekt/). Earlier releases
used code from [DirtIRC](https://dirtirc.sourceforge.net/) for Blowfish ECB.
The current Blowfish ECB implementation uses OpenSSL and preserves the FiSH wire format.
The rest of the code is what I contributed myself and is licensed under the
"Go fuck yourself, it's free!" license.

## TECHNICAL

ReefCrypt uses three OpenSSL 3.x runtime DLLs (`libssl-3.dll`,
`libcrypto-3.dll`, and `libcrypto-legacy.dll`). ReefCrypt reports
missing or incompatible OpenSSL dependencies at startup.

For local Visual Studio builds in this repository, you can bootstrap the pinned
OpenSSL 3.5.9 package with:

    pwsh -File .\scripts\bootstrap-openssl.ps1

This downloads the current ZIP configured by the repository, verifies the
SHA-256 checksum, copies the Win32 import libraries and runtime DLLs into
`.\lib`, copies the legacy provider DLL expected by the release packaging, and
copies the headers into `.\include`. Building `fish_10` then copies the three
runtime DLLs into the selected Visual Studio output directory alongside ReefCrypt.
The Win32 toolchain, MinHook version, and build commands are documented in [BUILD.md](BUILD.md).

You can read some lines about the in-memory patching in fish-inject.cpp. fish_inject.dll
does the magic of intercepting the system calls and managing buffers. For complete lines,
it calls into fish_10.dll which does the actual IRC parsing and encryption things.
Key-exchange, getting the public IP etc. is still handled by fish_10.mrc, like it
has always been (with the help of fish_10.dll).

### Encryption DLL calls

Use `FiSH_GetKey10` with `<network> <contact> hex` to retrieve the active
key bytes as hex. CBC keys retain the `cbc:` prefix. Pass the result to
`FiSH_EncryptMsg10` or `FiSH_DecryptMsg10` as `hex_key <key> <message>`.
This preserves spaces and byte values in the key across the mIRC DLL interface.
The first space after the key separates the arguments. Additional spaces
belong to the message.

The `raw_bytes` format passes key bytes through as supplied. The legacy
`decode_utf8` format uses the Windows ANSI code page and rejects keys
that cannot be converted without changing the input.

## KNOWN ISSUES

**Update to 1.2.1 or later.** In every version before 1.2.1, and in FiSH 10, an IRC server or proxy could
make the plug-in send all messages of a connection in plain text, also to contacts with a key. The
[known issues](https://samhan-io.github.io/ReefCrypt/manual/troubleshooting/known-issues/) in the
manual say who is affected. 1.2.1 also fixes other cases in which messages were sent in plain text or a
key could be replaced by somebody else.

If a contact only has a key on another network, messages to it are not sent. Set a key on this
network, or allow plain text there with `/FiSH.allowplain <target>`. The same applies to the new nick of a
contact if its key could not be copied.

Servers with a WebSocket address (`ws:` or `wss:`) are not supported. Messages for a contact with a key
are not sent there. Before version 1.3, they were sent in plain text.

FiSH 10 documented an incompatibility with AdMuncher because both integrate with mIRC.
If you encounter this conflict, whitelist mirc.exe in AdMuncher.

Before version 1.3, some entries of the right click menu converted an ANSI blow.ini file to UTF-8,
which broke a crypt mark such as the middot "·" and the keys of contacts with accented names.
ReefCrypt 1.3 keeps the encoding. If your file was already converted, set the mark again from the
menu, and set the keys of contacts with accented names again.

On servers without `STATUSMSG`, mIRC sends `/omsg` as private messages to the operators. They are
encrypted only for operators whose nick has a key.

When using psyBNC's multi-network feature (network prefixes), it's VITAL that you define one of
your networks as "main network". Otherwise, psyBNC won't send a NETWORK name when connecting
and all DH1080 key exchanges as well as some other things will fail silently.

Outgoing messages fail closed: if a key is configured for a network/contact but cannot be read
(for example a malformed "+OK " value), the line is not sent at all (it is never sent in plain text,
and no global key is used instead). mIRC shows "*** ReefCrypt: message to <target> NOT sent: ...".

## THE FUTURE

See the [roadmap](docs/development/roadmap.md).
