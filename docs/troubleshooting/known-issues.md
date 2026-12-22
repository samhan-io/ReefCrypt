# Known issues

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
