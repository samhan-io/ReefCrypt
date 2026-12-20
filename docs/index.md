# ReefCrypt

ReefCrypt is a Blowfish encryption plug-in for **mIRC 7**. It is based on
[FiSH 10](https://github.com/flakes/mirc_fish_10) by flakes. It encrypts private chats,
channels and topics, and it comes with a key exchange (DH1080) so you do not have to type
keys by hand.

ReefCrypt talks to other FiSH clients, the original *blowcrypt/bloW* script and
*Mircryption*. It keeps the DLL file names, the mIRC commands and the `blow.ini` profiles
of FiSH 10, so an existing installation keeps working.

[Download the latest release :material-download:](https://github.com/samhan-io/ReefCrypt/releases/latest){ .md-button .md-button--primary }
[Start with the introduction](getting-started/introduction.md){ .md-button }

!!! tip "Official channel"
    Questions, help and release news: **#reefcrypt on EFnet**.

## Highlights

- **Interoperable.** Works with FiSH, blowcrypt/bloW and Mircryption. ECB, CBC and the new
  AEAD format all keep working side by side.
- **ECB and CBC modes.** Regular ECB Blowfish, plus the more secure CBC mode as defined by
  Mircryption. Use a `cbc:` key prefix to choose CBC.
- **AEAD (ChaCha20-Poly1305).** An opt-in format, `FISH-AEAD1`, for private chats and
  channels. It authenticates messages and rejects tampered and replayed ones.
  See [AEAD channels and queries](usage/aead.md).
- **DH1080 key exchange.** Start it with `/keyx <nick>`. CBC is negotiated automatically when
  both clients support it.
- **Private chat, channels and topics.** See [Topic encryption](usage/topics.md).
- **Multi-network keys.** Use different keys for `#chan` on different networks.
- **Fails closed.** If a key is configured but cannot be read, the line is not sent at all.
  It is never sent in plain text.
- **Easy setup.** An installer finds your mIRC folder and handles most of the work.
  ReefCrypt integrates with mIRC in memory and leaves `mirc.exe` untouched on disk.

## Quick links

| I want to... | Go to |
| --- | --- |
| Install ReefCrypt | [Installation](getting-started/installation.md) |
| Install from the ZIP file | [Manual installation](getting-started/manual-installation.md) |
| Upgrade from FiSH 10 | [Upgrading](getting-started/upgrading.md) |
| Encrypt my first chat | [First encrypted conversation](getting-started/first-conversation.md) |
| Look up a command | [Commands and menus](usage/commands.md) |
| Change a setting | [blow.ini reference](configuration/blow-ini.md) |
| Fix a problem | [Troubleshooting](troubleshooting/common-problems.md) |
| Understand the limits of FiSH | [Security model](security/model.md) |

## Community

- Chat: **#reefcrypt** on EFnet (official channel).
- Bugs and feature requests: [GitHub issues](https://github.com/samhan-io/ReefCrypt/issues).
- Source code: [samhan-io/ReefCrypt](https://github.com/samhan-io/ReefCrypt).
