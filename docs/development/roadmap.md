# Roadmap

This page lists what is planned. It is not a promise: an item moves to a later version if it is
not ready or not safe. Finished work is on the
[releases page](https://github.com/samhan-io/ReefCrypt/releases).

## Rules for every version

- ECB, CBC, DH1080 and AEAD v1 keep working with existing `blow.ini` files and older clients.
- In an AEAD conversation, an error never sends plain text.
- Every published release stays in the [compatibility tests](tests.md#compatibility-matrix).
- A new wire format is documented before it is released.

## Version 1.3

**Encryption**

- AEAD for `/me`, notices and topics.
- Key exchange that also resists quantum computers (X25519 with ML-KEM-768). Version 1.2 clients
  keep the current exchange.
- Sharing a channel's AEAD key with a nick through an encrypted private chat, and changing the key.
- Optional master password for the keys in `blow.ini`, off by default.

**Gaps inherited from FiSH 10**

- Notices sent to several targets are encrypted for each target.
- Long ECB and CBC messages are split instead of truncated by the server.
- A warning when a contact set to CBC sends ECB.
- The encryption mark survives changes made from the mIRC menu.
- Messages for a contact with a key are not sent on WebSocket connections (`ws:` and `wss:`), instead
  of being sent in plain text.
- A DH1080 specification. Mircryption's `DH1080_INIT_cbc` variant, if its format can be confirmed.

**Everyday use**

- A check for a new version in the mIRC menu.
- A list of the contacts that have a key, without showing the keys.
- An optional simple menu.
- A review of messages replayed by bouncers (ZNC, psyBNC).

Version 1.3 is published as a release candidate first, and tested on a public network before the
final version.

## Version 1.4

- A script for another IRC client, WeeChat or HexChat, that reads and writes the ReefCrypt AEAD
  format.
- Fuzz tests for everything that is read from the network.

## No version set

- Signed binaries. There is no budget for a certificate, and the free programs require an
  OSI-approved license for the whole code.
- The move of this manual away from Material for MkDocs, whose support ends in 2027.

## Not planned

- Removing ECB, CBC or DH1080.
- Automatic updates. ReefCrypt only tells you about a new version when you ask.
