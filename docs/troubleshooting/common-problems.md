# Common problems

Work through this list from the top.

## Nothing is encrypted

- **Do you have the latest release?** Check the
  [releases page](https://github.com/samhan-io/ReefCrypt/releases/latest).
- **Is SSL loading on?** `load=1` must be set under `[ssl]` in `mirc.ini`. The installer
  sets it, and `fish_10.mrc` sets it on first start if it is missing. Restart mIRC when the
  status window asks you to. See [mIRC settings](../configuration/mirc-settings.md).
- **Do you use mIRC 7.73 or later?** Older versions are not supported.
- **Do you see startup notices?** Look in the status window for notices about
  `fish_inject.dll` and `fish_10.dll`. A message such as "ReefCrypt could not find its DLLs
  next to mIRC" means the DLLs are not in the folder of `mirc.exe`.
- **Did you connect before the script loaded?** `fish_10.mrc` must be loaded before any
  connection is made. If it was loaded while you were connected, the status window says so.
  Reconnect to each server. If you use a connect-on-startup script, turn it off or add a
  timer.
- **Is the script loaded twice?** Make sure `fish_10.mrc` is not loaded or started twice.
- **Which `blow.ini` is used?** Run `//echo %blow_ini`.
- **Is `blow.ini` writable?** mIRC must be able to write to it. ReefCrypt notifies you on
  startup if it is not.

## A message was not sent

If a key is configured for a contact but cannot be read, ReefCrypt refuses to send, and shows
`*** ReefCrypt: message to <target> NOT sent: ...`. It never sends the line in plain text
and never uses another key. Typical causes: a malformed `+OK ` value in `blow.ini`, or a
broken `Alias=` entry. Set the key again with `/FiSH.setkey`.

If the message says that there is a key for this name elsewhere, the key belongs to another network,
or the server sent no network name or a different one. See
[the same name on two networks](../usage/multi-network.md#the-same-name-on-two-networks).

If the message says that a contact with a key changed nick, NickTracker could not copy the key. See
[Nick changes](../usage/nick-changes.md#if-the-key-was-not-copied).

For AEAD targets, see [what is refused](../usage/aead.md#what-is-refused-instead-of-leaked).

## Key exchange does nothing

- The nick must be a private nick, not a channel.
- Use `/keyx <nick>` on a connected network.
- With psyBNC and its multi-network feature, define one network as the main network.
  See [Multi-network keys](../usage/multi-network.md).
- If your contact already has a key for you, they may have to accept the exchange first (since 1.2.1).
  See [When you already have a key](../usage/key-exchange.md#when-you-already-have-a-key).
- Some clients cannot handle the CBC part of the exchange. Turn off *CBC key exchange* for that
  contact. See [DH1080 key exchange](../usage/key-exchange.md).

## A key between 57 and 72 bytes does not work

Set `enforce_max_key_length=0` in the `[FiSH]` section of `blow.ini` for legacy ECB keys
between 57 and 72 bytes. Longer CBC keys are accepted as they are. The cipher uses their
first 56 bytes. See [Keys and modes](../usage/keys-and-modes.md).

## I see `[UNAUTHENTICATED]` in front of messages

You have an AEAD key for that conversation, or for the same name on another network, and the message was plain text, legacy ciphertext
or an AEAD frame that failed a check. See [AEAD channels and queries](../usage/aead.md).
Check that everyone has the same key and that clocks are within about 10 minutes. For messages
played back by a bouncer, see
[Old messages from a bouncer](../usage/aead.md#old-messages-from-a-bouncer).

## Error like "patching ... failed"

Something specific to your system went wrong. It could be:

- an incompatible OpenSSL DLL,
- your anti-virus program,
- a bug in ReefCrypt.

Check existing reports, or open an issue on the
[issue tracker](https://github.com/samhan-io/ReefCrypt/issues). On Windows Vista and later,
press Ctrl + C on the message box to copy its contents, then paste them into your report.

If the error is about OpenSSL, see [OpenSSL and mIRC 7.83/7.85](openssl.md).

## Still stuck?

Run [diagnostics](diagnostics.md), then see [Getting help](getting-help.md).
