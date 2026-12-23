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

mIRC 7.85 and later can also connect to a server with a WebSocket address (`ws:` or `wss:`). ReefCrypt
does not encrypt or decrypt anything on such a connection. Use the normal address of the server, with
TLS.

- From version 1.3, messages, actions, notices and topics for a target with a key are **not sent**, and
  ReefCrypt shows an error. This includes texts that are normally sent in plain text: those with the
  plaintext prefix, notices with `encrypt_notice=0`, topics with `encrypt_topic=0`, and CTCP requests and
  replies (at most one error a minute for replies). In a message to several targets, one key is enough to
  stop it for all of them.
- With `process_outgoing=0`, only AEAD keys stop a message, because ECB and CBC are turned off.
- Everything for targets without a key is sent as usual, and so are key exchanges.
- What you receive is shown as it arrives: encrypted messages stay encrypted, and no message has an
  authentic `[AEAD]` mark.
- **Before version 1.3**, everything on such a connection is sent in plain text, also to contacts with a
  key.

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

Before version 1.3, changing the plaintext prefix, the encryption marker or the marker position
from the menu converted an ANSI `blow.ini` to UTF-8. A mark such as the middot `·` was then shown
wrong, and keys of contacts with accented names were no longer found. ReefCrypt 1.3 keeps the
encoding of the file.

A file that was already converted is not repaired. Set the mark again with *Set encryption marker*,
and set the keys of contacts with accented names again. mIRC's own `/writeini` still converts the
file, so do not use it on `blow.ini`.

## psyBNC multi-network

When you use psyBNC's multi-network feature (network prefixes), you must define one of your
networks as the "main network". Otherwise psyBNC does not send a NETWORK name, and all DH1080
key exchanges and some other things fail silently.

## Clients with broken DH1080

Some clients read the rest of the string in `DH1080_INIT` and `DH1080_FINISH` instead of
splitting at spaces: "[G]Script (OrbitIRC)", "Trillian Astra" and "[FiSH-irssi]". Turn off the
CBC key exchange for those contacts. See [DH1080 key exchange](../usage/key-exchange.md).

About 1 in 250 exchanges with some other clients gives two different keys. See the
[DH1080 specification](../dh1080.md#known-interoperability-problems). Run the exchange again.

## Messages that are still sent in plain text

- `/omsg` and `/vmsg` on a server without `STATUSMSG` for `@` and `+`. mIRC then sends a private message
  to each operator or voiced user, and ReefCrypt can only use the keys of those nicks. `/onotice` uses
  `@#channel` if the server announces `STATUSMSG` or `WALLCHOPS`.
- Channel names with brackets in another spelling. Many servers treat `#a[b]` and `#a{b}` as the
  same channel, but a Blowfish key for one is not used for the other. Use the name that you set the
  key for.
- With `no_legacy=1`, messages on a server that does not send its network name, or sends another one
  than the key was stored for.

## Outgoing messages fail closed

This is not a bug. If a key is configured for a network and contact but cannot be read, the line
is not sent at all. See [Common problems](common-problems.md).

## Planned improvements

From the project README ("The future"):

- Clean up, fix and improve the `.mrc` file.
