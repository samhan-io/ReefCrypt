# Topic encryption

ReefCrypt can encrypt the topics you set in a channel. Incoming encrypted topics are
decrypted automatically when you have the channel's key.

## Turn it on for a channel

Right-click the channel and choose *ReefCrypt > Topic encryption [On/Off]*. This toggles
`encrypt_topic` in the channel's section of `blow.ini`:

```ini
[EFNet:#channel]
encrypt_topic=1
```

The default is **off**. The setting applies to channels only, and it needs a key for the
channel. With it on, the topic you set is encrypted with the channel key, and everybody with
the key sees it in clear text.

## Things to know

- Topic encryption is per channel. Setting it does not affect other channels.
- If the channel has no key on this network, but another network has a key and topic encryption for
  the same name, ReefCrypt does not send the topic. See
  [Multi-network keys](multi-network.md#the-same-name-on-two-networks).
- Topics are covered by the global `process_incoming` and `process_outgoing` options
  (both on by default).
- On a channel that uses an [AEAD key](aead.md), the AEAD format does not protect topics.
  A topic is only sent if the channel also has a legacy key and `encrypt_topic=1`. In that
  case it is encrypted with the legacy key, and ReefCrypt warns you. Otherwise ReefCrypt
  refuses to send it, so it never reaches the server in plain text.
- On an AEAD channel, clearing the topic or asking for the current topic is not blocked.
