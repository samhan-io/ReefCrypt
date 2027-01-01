# ReefCrypt Manual

!!! note
    This manual covers ReefCrypt **1.2** and the release candidates of **1.3**. Features that need 1.3 say
    so. To help test 1.3, see [Test a release candidate](getting-started/upgrading.md#test-a-release-candidate).

!!! danger "Update to 1.2.1"
    In older versions, a server could make ReefCrypt send your messages in plain text. See
    [Known issues](troubleshooting/known-issues.md#before-121-a-server-could-turn-off-the-encryption).

ReefCrypt is an encryption add-on for **mIRC 7**, based on
[FiSH 10](https://github.com/flakes/mirc_fish_10) by flakes. It encrypts private chats, channels
and topics before they leave mIRC, and decrypts what you receive. You and the people you talk to
share a key, which you can type or agree on with a key exchange.

It works with other FiSH clients, the original *blowcrypt/bloW* script and *Mircryption*. It keeps
the file names, commands and `blow.ini` profiles of FiSH 10, so an existing installation keeps
working.

[Download the latest release :material-download:](https://github.com/samhan-io/ReefCrypt/releases/latest){ .md-button .md-button--primary }

## Start here

1. [Introduction](getting-started/introduction.md): what ReefCrypt does and how it fits into mIRC
2. [Requirements](getting-started/requirements.md): Windows, mIRC 7.73 or later, OpenSSL
3. [Installation](getting-started/installation.md) with the installer, or
   [from the ZIP file](getting-started/manual-installation.md)
4. [First encrypted conversation](getting-started/first-conversation.md): exchange a key and talk
5. [AEAD channels and queries](usage/aead.md): the format to use when everyone has it
6. [Security model](security/model.md): what ReefCrypt does not protect

Already using FiSH 10 or an older ReefCrypt? See [Upgrading](getting-started/upgrading.md).

## Reference

- [Commands and menus](usage/commands.md)
- [blow.ini reference](configuration/blow-ini.md) and [mIRC settings](configuration/mirc-settings.md)
- [Keys and modes](usage/keys-and-modes.md): ECB, CBC, AEAD and key lengths
- [DH1080 key exchange](usage/key-exchange.md)
- [Other IRC programs](usage/other-clients.md): WeeChat, irssi, KVIrc, Quassel, Konversation, eggdrop
- Specifications: [AEAD v1](fish-aead-v1.md), [AEAD key exchange](fish-aead-keyx-v1.md), its
  [post-quantum version](fish-aead-keyx-v2.md) and [DH1080](dh1080.md)

## Everyday use

- [Topic encryption](usage/topics.md)
- [Plaintext prefix](usage/plaintext-prefix.md): send one message unencrypted on purpose
- [Multi-network keys](usage/multi-network.md)
- [Nick changes](usage/nick-changes.md)
- [Master password](usage/master-password.md): encrypt the keys in `blow.ini`

## Getting help

- [Common problems](troubleshooting/common-problems.md) and
  [Known issues](troubleshooting/known-issues.md)
- [Diagnostics](troubleshooting/diagnostics.md): what `/fishdebug` shows
- **#reefcrypt on EFnet**, the official channel
- [GitHub issues](https://github.com/samhan-io/ReefCrypt/issues) for bugs and requests
- [Reporting a vulnerability](security/reporting.md) in private
