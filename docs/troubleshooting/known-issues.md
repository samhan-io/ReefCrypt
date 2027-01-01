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

### Other problems fixed in 1.2.1

These also affect every version before 1.2.1, unless the text says otherwise.

- **Messages of ReefCrypt could stop appearing.** If two or more mIRC windows ran at the same time for
  long, ReefCrypt could lose the ability to show why a message was not sent. The message was still not
  sent.
- **The network name decided whether a message was encrypted.** The server sends the name of the
  network. If it was missing or not the name under which the key is stored, messages, actions,
  notices and topics to that contact were sent in plain text. This mostly affects profiles with
  `no_legacy=1`. AEAD contacts were affected only with `no_legacy=1` and a name with letters that the
  Windows code page lacks. Now ReefCrypt does not send them and tells you why. See
  [the same name on two networks](../usage/multi-network.md#the-same-name-on-two-networks).
- **A nick change could end the encryption.** If the network name was wrong when a contact changed nick,
  the key was not copied, and your next messages in the same query window were sent in plain text. Now
  ReefCrypt [does not send them](../usage/nick-changes.md#if-the-key-was-not-copied) until you decide.
  This also applies if NickTracker is off. A server could also change the nick to a name that is not a
  nick, such as a channel. mIRC [no longer shows](../usage/nick-changes.md#nick-changes-that-are-not-shown)
  such a change.
- **Some lines did not use the key.** Messages and notices to the operators of a channel (`@#chan`,
  `/omsg`, `/onotice`), to `nick@server` and to some lists of targets, notices that begin with `DH`,
  topics set with `SATOPIC`, and lines that a script sends in an unusual form were sent in plain
  text, although there is a key. Now they are encrypted like a normal line, or not sent if that is
  not possible, for example with `WALLCHOPS`. The settings for notices and topics still apply.
- **Names that are not sent as UTF-8 had no key.** If a server or another client sends a name such as
  `#café` in Latin-1, mIRC shows the usual name, but ReefCrypt did not find its key. Messages were not
  decrypted, and marks and keys after a nick change were missing. Now ReefCrypt reads names as mIRC does.
- **An empty section `[]` in `blow.ini` hid the contacts after it.** Together with a wrong network
  name, messages to AEAD contacts were sent in plain text (since 1.1.0).
- **A key exchange could replace your key.** Anybody who used the nick of a contact could replace the
  Blowfish key for that contact with a DH1080 key exchange, also with a key for the weaker ECB mode.
  Now ReefCrypt asks you first. See [Key exchange](../usage/key-exchange.md#when-you-already-have-a-key).
  An [AEAD key exchange](../usage/aead.md) with a contact who only has a key on another network was
  accepted without a question (since 1.2.0). Now ReefCrypt asks there too.
- **Some plain text in an AEAD conversation had no mark** (since 1.1.0). `[UNAUTHENTICATED]` was
  missing when the network name was different or missing, when the nick was written in another way
  that IRC treats as equal, such as `bob{1}` for `bob[1]`, when a name was not sent as UTF-8, in
  channels that begin with `+` or `!`, and for unusual lines that mIRC shows like a normal message. So another person could show you a message with a false `[AEAD]` mark.

If one of these can have affected you, treat the messages as read by others. If a key was replaced
without your knowledge, agree on a new one and compare it with your contact.

## AEAD: lines without a mark

In an AEAD conversation, `[UNAUTHENTICATED]` marks messages, actions, notices and topics. ReefCrypt does
not mark other lines, see [what you see](../usage/aead.md#what-you-see). An `[AEAD]` mark in one of these
is not authentic, whoever sends it. ReefCrypt shows the real mark only at the start of a message, action
or notice, or of a topic.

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
- This also applies if the key belongs to [another network](../usage/multi-network.md#the-same-name-on-two-networks),
  or if a contact with a key [changed nick](../usage/nick-changes.md#if-the-key-was-not-copied), until you
  allow plain text there.
- Everything for targets without a key is sent as usual, and so are key exchanges.
- What you receive is shown as it arrives: encrypted messages stay encrypted, and no message has an
  authentic `[AEAD]` mark.
- ReefCrypt cannot [hide a nick change](../usage/nick-changes.md#nick-changes-that-are-not-shown) there. It
  ends the connection instead.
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

## Nicks with `[`, `]` and `~`

In `blow.ini`, `[` and `]` in a nick are stored as `~`. So `[bob]`, `]bob[` and `~bob~` share one
Blowfish key. Before a key exchange replaces such a key, ReefCrypt shows the name under which it is
stored. AEAD keys are not affected.

## Names outside the Windows code page

`blow.ini` is normally stored in the code page of Windows. Characters that this code page does not have,
such as Japanese or Cyrillic letters on a Western European Windows, are stored as `?` or as a similar
letter. This only matters with `no_legacy=1`. Such names of the same length can share one entry: `#日本`
and `#мы` both become `#??`. A new key for one of them replaces the key of the other one, and a key on
another network blocks plain text to both. A name cannot be stored correctly if it has a character that
Windows replaces by `]`, or by a space at its end. Messages to it are not sent.

If you use `no_legacy=1`, prefer names with letters of your code page for encrypted channels.

If you or another program wrote a name such as `#café` into `blow.ini` in the code page, and
`no_legacy=0`, ReefCrypt uses this key only for messages that arrive in Latin-1. Your messages to this
name are not sent. Set the key again with `/FiSH.setkey`.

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

## A contact called `fish`

Without `no_legacy=1`, the key of a contact with this name is stored in `[FiSH]`, the section of the
settings. Before version 1.3, removing this key also removed all settings, unless a master password
was set. ReefCrypt 1.3 removes only the key.

## psyBNC multi-network

When you use psyBNC's multi-network feature (network prefixes), you must define one of your
networks as the "main network". Otherwise psyBNC does not send a NETWORK name, and all DH1080
key exchanges and some other things fail silently.

## Clients with broken DH1080

Some clients read the rest of the string in `DH1080_INIT` and `DH1080_FINISH` instead of
splitting at spaces: "[G]Script (OrbitIRC)", "Trillian Astra", the "[FiSH-irssi]"
of markusn and Konversation. Turn off the CBC key exchange for those contacts. See
[DH1080 key exchange](../usage/key-exchange.md).

About 1 in 250 exchanges with some other clients gives two different keys. See the
[DH1080 specification](../dh1080.md#known-interoperability-problems). Run the exchange again.

## Messages that are still sent in plain text

- `/omsg` and `/vmsg` on a server without `STATUSMSG` for `@` and `+`. mIRC then sends a private message
  to each operator or voiced user, and ReefCrypt can only use the keys of those nicks. `/onotice` uses
  `@#channel` if the server announces `STATUSMSG` or `WALLCHOPS`.
- Channel names with brackets in another spelling. Many servers treat `#a[b]` and `#a{b}` as the
  same channel, but a Blowfish key for one is not used for the other. Use the name that you set the
  key for.

## Outgoing messages fail closed

This is not a bug. If a key is configured for a network and contact but cannot be read, the line
is not sent at all. See [Common problems](common-problems.md).

## Planned improvements

See the [roadmap](../development/roadmap.md).
