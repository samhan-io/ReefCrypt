# Topic encryption

ReefCrypt can encrypt the topics you set in a channel. Incoming encrypted topics are
decrypted automatically when you have the channel's key.

A channel with an [AEAD key](aead.md) encrypts its topics by itself. See
[Topics of AEAD channels](#topics-of-aead-channels). The next section is for channels with a
Blowfish key.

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
- With 1.3 or later, `/satopic` of server operators is encrypted like `/topic`. A topic for a list of
  channels is not sent if one of them encrypts its topics: set it for each channel.
- Topics that you set through a service, for example with `/msg ChanServ topic #channel ...`, are
  ordinary messages to that service. ReefCrypt does not encrypt them with the key of the channel.

## Topics of AEAD channels

With ReefCrypt 1.3 or later, the topic you set in a channel with an AEAD key is encrypted and
authenticated. There is nothing to turn on. A topic always shows when it was set:

| You see | Meaning |
| --- | --- |
| `[AEAD 2026-12-22 14:03] text` | An authentic topic, set at that time by somebody who has the key. |
| `[AEAD OLD TOPIC 2026-12-01 09:12] text` | An authentic but old topic. You have already seen a newer one, or somebody set an old topic again. |
| `[AEAD WRONG DATE 2027-03-04 05:06] text` | Its date is in the future. A clock is wrong, yours or that of the person who set it. |
| `[UNAUTHENTICATED] text` | Anybody could have set this: plain text, a Blowfish topic, or a topic that was changed or cut. |

!!! warning "Check the date"
    The server or a channel operator can put back any topic that was ever set with the current
    key, claim that somebody else set it, or clear it. Encryption cannot prevent this. After a
    restart of mIRC, only the date tells you that a topic is old. A new channel key makes all
    old topics unreadable.

- **A topic is never split.** Encryption needs space, and servers limit the length of a topic. If
  yours is too long, ReefCrypt does not send it and tells you how much fits: 182 bytes on a server
  with a limit of 307, and never more than about 230 bytes.
- When you edit a topic, you can leave the mark in front. ReefCrypt replaces it.
- Clearing the topic or asking for the current one works as usual. To clear it, remove the mark too.
- ReefCrypt 1.1 and 1.2 show the topic as unreadable text that starts with `+FISH-AEAD1T`, and
  cannot set an AEAD topic. Versions 1.1.0 and 1.1.1 send it in plain text.
- In the channel list (`/list`), AEAD topics stay unreadable.
- If the channel also has a Blowfish key and `encrypt_topic=1`, the topic is encrypted with that key
  as before, with a warning. Older versions can read it. ReefCrypt 1.3 marks it as
  unauthenticated.
