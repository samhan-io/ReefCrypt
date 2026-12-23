# Known issues

## Before 1.2.1: a server could turn off the encryption

!!! danger "Update to 1.2.1 or later"
    Every ReefCrypt version before 1.2.1 is affected, and so is FiSH 10, where this code comes from.
    [Download the latest release](https://github.com/samhan-io/ReefCrypt/releases/latest).

ReefCrypt must first recognize that a connection is an IRC connection. Before 1.2.1, unusual data
from the server or a proxy, at the moment when mIRC connects, could make it decide that this is
something else. Every message on that connection was then sent in plain text, also to contacts with a
key, without a warning. Messages from others stayed encrypted on your screen.

- **Who can do this:** the IRC server, bouncer or proxy that you connect to. Without TLS, or with
  `STARTTLS`, also anybody who can change your traffic on the way. They do not need your key.
- **It can also happen without an attacker**, for example with a server that sends a long text or a
  `PING` very early, or with a script that sends its own lines in `on LOGON`. A script can cause it
  with TLS too.
- **What to do:** update, and restart mIRC. If messages from your contacts were not decrypted
  although you have the right key, your own messages on that connection were probably sent in plain
  text.

From version 1.2.1, only what mIRC itself sends decides.

## WebSocket servers

ReefCrypt does not support servers with a WebSocket address (`ws:` or `wss:`). All messages there are
sent in plain text, also to contacts with a key. Use the normal address of the server, with TLS.

## Lines before the registration

ReefCrypt begins to work when mIRC registers with the server. Lines that the server sends before that
are shown as they are, so a server can show a false `[AEAD]` mark at that moment. A message that
appears before mIRC says that it is connected is never authentic.

## Script sockets that speak IRC

A script that opens its own connection to an IRC server with `/sockopen` is treated like mIRC itself
from the moment it registers. Its messages are encrypted when there is a key for the network and the
target. Before version 1.2.1, this was only the case if the script began with `CAP LS`.

## AdMuncher

FiSH 10 documented an incompatibility with AdMuncher because both integrate with mIRC. If you
run into this conflict, whitelist `mirc.exe` in AdMuncher.

## Crypt mark and `blow.ini` encoding

If you keep using an old `blow.ini` and a non-ANSI crypt mark (such as the default middot
`·`), then using any right-click menu inside mIRC converts your `blow.ini` from ANSI to UTF-8.
That destroys ReefCrypt's ability to read the crypt mark.

Workaround: use `$chr(183)` instead of `·` in `mark_encrypted`.

## psyBNC multi-network

When you use psyBNC's multi-network feature (network prefixes), you must define one of your
networks as the "main network". Otherwise psyBNC does not send a NETWORK name, and all DH1080
key exchanges and some other things fail silently.

## Clients with broken DH1080

Some clients read the rest of the string in `DH1080_INIT` and `DH1080_FINISH` instead of
splitting at spaces: "[G]Script (OrbitIRC)", "Trillian Astra" and "[FiSH-irssi]". Turn off the
CBC key exchange for those contacts. See [DH1080 key exchange](../usage/key-exchange.md).

## Outgoing messages fail closed

This is not a bug. If a key is configured for a network and contact but cannot be read, the line
is not sent at all. See [Common problems](common-problems.md).

## Planned improvements

From the project README ("The future"):

- Clean up, fix and improve the `.mrc` file.
- Avoid sending truncated Blowfish messages by splitting long messages into several lines
  automatically, as AEAD does
  (with an option to turn it off).
- Support Mircryption's `DH1080_INIT_cbc` and `DH1080_FINISH_cbc` methods.
- A DH1080 specification document.
