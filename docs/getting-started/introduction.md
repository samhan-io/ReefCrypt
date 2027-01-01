# Introduction

## What ReefCrypt does

ReefCrypt encrypts the text you send on IRC and decrypts the text you receive. You and the
people you talk to share a key. Everyone without the key sees scrambled text.

It works inside mIRC 7. Two DLL files hook into mIRC in memory:

- `fish_inject.dll` intercepts the network traffic and manages buffers.
- `fish_10.dll` parses IRC lines and does the encryption and decryption.

The script `fish_10.mrc` manages keys, preferences, key exchange and the menus. It uses the
DLLs for the actual work. ReefCrypt never changes `mirc.exe` on disk.

## Supported features

- Private chat (queries), channels and topics.
- Blowfish in ECB mode and in CBC mode.
- DH1080 key exchange. CBC is negotiated automatically when both clients support it.
- AEAD (`FISH-AEAD1`, ChaCha20-Poly1305) for private chats and channels.
- Separate keys per network.

## Compatibility with other clients

ReefCrypt interoperates with:

- FiSH clients,
- the original *blowcrypt/bloW* script,
- *Mircryption*, including its CBC mode,
- WeeChat, irssi, KVIrc, Quassel, Konversation and eggdrop. See
  [Other IRC programs](../usage/other-clients.md) for the commands and the limits of each.

ReefCrypt keeps the DLL file names, the mIRC commands (`/FiSH.*`, `/keyx`) and the
`blow.ini` profiles of FiSH 10. See [Upgrading](upgrading.md).

!!! note "Where AEAD fits"
    AEAD is a new, opt-in format. Only software that implements
    [FiSH AEAD v1](../fish-aead-v1.md) can read it. Plain ECB and CBC conversations are not
    affected by it.

## How this manual is organised

1. **Getting started** installs ReefCrypt and walks you through a first encrypted chat.
2. **Using ReefCrypt** explains keys, key exchange, AEAD and every command.
3. **Configuration** lists every `blow.ini` option.
4. **Troubleshooting** helps when something does not work.
5. **Security** explains what FiSH does and does not protect.
6. **Development** is for people who build and test ReefCrypt.

!!! warning "Read the security model"
    FiSH is not a tool that protects you from a determined attacker.
    Read the [Security model](../security/model.md) before you rely on it.
