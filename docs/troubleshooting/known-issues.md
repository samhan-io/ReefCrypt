# Known issues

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
