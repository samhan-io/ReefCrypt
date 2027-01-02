# Other IRC programs

Your contacts do not need mIRC. This page shows how to talk to people who use another program with
FiSH encryption: which commands they type, what to change in ReefCrypt, and what their program sends
without encryption.

Every program in the table was tested in January 2027 against mIRC 7.86 with ReefCrypt 1.3.0-rc2, in
both directions.

| Program | `/me` it sends | Notices it sends | Topics it sets | Long messages it sends | DH1080 |
| --- | --- | --- | --- | --- | --- |
| [WeeChat](#weechat) 4.8.1, `fish.py` 1.0 | Encrypted | Encrypted | Encrypted | Lose text, unless you change a setting | CBC |
| [irssi](#irssi) 1.4.5, FiSH-irssi 1.6 | **Plain text**, use `/me+` | **Plain text**, use `/notice+` | **Plain text**, use `/topic+` | Lose text | CBC |
| [KVIrc](#kvirc) 5.2.10 | Encrypted | **Plain text** | **Plain text** with `/topic`, encrypted in the topic bar | Refused | Yes, mixed modes |
| [Quassel](#quassel) 0.14.0 | **Plain text** | **Plain text** | Encrypted | Complete | Yes, mixed modes |
| [Konversation](#konversation) 25.12.3 | Encrypted | **Plain text** | Encrypted | Lose text | ECB, after a setting |
| [eggdrop](#eggdrop) 1.10.1 | With a script | With a script | With a script | With a script | No |

Ordinary ECB and CBC messages work with all of them, in both directions, also with accents and symbols.
None of them can read [AEAD](aead.md). Use a Blowfish key for a channel or a contact with one of these
programs, and prefer CBC.

!!! warning "Plain text looks normal"
    When your contact's program sends something in plain text, you can read it like any other message,
    and so can the server. Look for the encryption mark (`mark_encrypted`) in mIRC.

## Settings in ReefCrypt

- **`/me` and notices.** With a Blowfish key, ReefCrypt itself sends `/me` and notices in plain text
  unless you set `encrypt_action=1` and `encrypt_notice=1` in [`blow.ini`](../configuration/blow-ini.md).
  Quassel and Konversation cannot read them encrypted. These settings apply to all your contacts.
- **Topics.** Turn on [topic encryption](topics.md) for the channel.
- **Keys.** Use the same key and the same mode on both sides. In ReefCrypt, `cbc:` in front of the key
  means CBC, and no prefix means ECB. Other programs can have another default, so the examples below
  always show the mode. Keep the key at 56 bytes or less.
- **Long messages** from ReefCrypt arrive complete in all these programs. In the other direction, ask
  your contacts to stay under 250 characters. Encryption makes a message longer, and the server cuts what
  does not fit, without an error message. KVIrc refuses to send such a message, and Quassel splits it.

In the examples, `#channel` and `Nick` are the channel or the contact, and `secret` is the key.

## WeeChat

Install the script `fish.py` with `/script install fish.py`.

| To | Type in WeeChat |
| --- | --- |
| Set a CBC key | `/blowkey set #channel cbc:secret` |
| Set an ECB key | `/blowkey set #channel secret` |
| Remove a key | `/blowkey remove #channel` |
| Exchange a key | `/blowkey exchange Nick` |

- Messages, `/me`, notices and topics are encrypted, and both sides can read them.
- **Long messages lose text.** In our test this started between 275 and 325 characters in ECB, and between
  325 and 400 in CBC. To prevent this, type `/set irc.server_default.split_msg_max_length 350`. WeeChat then
  sends several shorter messages, and all the text arrives.
- DH1080 gives a CBC key, no matter who starts. If you turn off the CBC offer, you get an ECB key.

## irssi

Use the [FiSH-irssi](https://github.com/falsovsky/FiSH-irssi) module, version 1.6.

| To | Type in irssi |
| --- | --- |
| Set a CBC key | `/setkey #channel cbc:secret` |
| Set an ECB key | `/setkey #channel secret` |
| Remove a key | `/delkey #channel` |
| Exchange a key | `/keyx Nick` |

- **The normal `/me`, `/notice` and `/topic` send plain text**, even with a key. Use `/me+`, `/notice+`
  and `/topic+` instead.
- **Long messages lose text**, with the same limits as in WeeChat.
- **DH1080 works in CBC.** If you turn off [the CBC offer](key-exchange.md#cbc-and-dh1080) for a contact
  who had a CBC key before, irssi keeps using CBC with the new key and cannot read your messages. Leave the
  CBC offer on. To repair it, the irssi user types `/setkey Nick anything` before the next exchange. The
  current source code on GitHub, newer than version 1.6, does not have this problem.

## KVIrc

Open the window of the channel or contact first.

1. Show the buttons of the window with the small arrow at the right of the topic bar, and click the
   padlock.
2. Turn on *Use the encryption engine* and choose **Mircryption**.
3. Type the key under *Encrypt key*: only the key for CBC, or `ecb:secret` for ECB. Leave *Hex* off and
   *Decrypt key* empty.

| To | Type in KVIrc |
| --- | --- |
| Set a CBC key | `/eval window.setCryptEngine $window Mircryption $asciiToHex(secret)` |
| Set an ECB key | `/eval window.setCryptEngine $window Mircryption $asciiToHex(ecb:secret)` |
| Exchange a key | `/fish.keyx Nick` |

- **KVIrc sends notices in plain text**, even with a key. It can read encrypted ones.
- **`/topic` sends plain text too.** To set an encrypted topic, double-click the topic bar, type the topic and
  press Enter.
- **KVIrc does not send long messages.** In CBC, 340 characters worked and 352 did not. It shows
  `Data buffer too long, no data sent to the server`.
- **After DH1080, KVIrc always sends CBC**, also when ReefCrypt says that it has an ECB key. Both sides can
  read everything, unless you use `strict_cipher_mode=1`. If you start the exchange with the CBC offer on,
  both sides use CBC.

## Quassel

In Quassel, the **core** encrypts. It stores the keys, and it can read the messages. Use this only with a
core that you trust. The core needs the QCA library with its OpenSSL plugin.

| To | Type in Quassel |
| --- | --- |
| Set a CBC key | `/setkey #channel cbc:secret` |
| Set an ECB key | `/setkey #channel ecb:secret` |
| Remove a key | `/delkey #channel` |
| Exchange a key | `/keyx Nick` |

- **Quassel sends `/me` and notices in plain text**, even with a key. It also cannot read encrypted ones:
  the user sees `+OK ...`. Leave `encrypt_action=0` and `encrypt_notice=0` in ReefCrypt.
- **After DH1080**, ReefCrypt uses ECB, but Quassel sends CBC. Both sides can read everything, but
  Quassel writes `ERROR_NONCBC:` in front of your messages. With `strict_cipher_mode=1`, ReefCrypt leaves
  the messages from Quassel encrypted. To avoid both problems, set a CBC key by hand on both sides.

## Konversation

Konversation needs the QCA library with its OpenSSL plugin.

| To | Type in Konversation |
| --- | --- |
| Set a CBC key | `/setkey #channel cbc:secret` |
| Set an ECB key | `/setkey #channel ecb:secret` |
| Remove a key | `/delkey #channel` |
| Exchange a key | `/keyx Nick` |

- **Konversation sends notices in plain text**, even with a key.
- **It cannot read encrypted `/me` and notices**: the user sees `+OK ...`. Leave `encrypt_action=0` and
  `encrypt_notice=0` in ReefCrypt.
- **Long messages lose text**, with the same limits as in WeeChat.
- **DH1080 fails with the CBC offer.** Turn it off for this contact: *ReefCrypt > CBC key exchange*. Then
  both sides get an ECB key. It also works when the Konversation user starts. For CBC, set a key by hand.
- Konversation writes `(e)` in front of messages that were encrypted.

## eggdrop

The `blowfish` module of eggdrop only has the Tcl commands `encrypt` and `decrypt`. A script has to
recognise `+OK `, and to add it to what the bot sends. The formats are the same as in ReefCrypt:

```tcl
set text [decrypt cbc:secret [string range $message 4 end]]
putserv "PRIVMSG #channel :+OK [encrypt cbc:secret $text]"
```

- Write `cbc:` or `ecb:` in front of the key. Without it, the mode depends on the bot's
  `blowfish-use-mode` setting.
- eggdrop does not split long messages. The script has to do that.
- CBC keys of more than 56 bytes do not work between eggdrop and ReefCrypt.
- There is no DH1080. Set the key by hand.

A ready-made script is planned, see the [roadmap](../development/roadmap.md#version-14).

## Programs without FiSH

Halloy, glirc, senpai and AndroidIRCx (Android) cannot read or send FiSH messages. AndroidIRCx has its own
encryption, which works only between its users.

With these programs, people see the encrypted text `+OK ...`. To write one message that they can read, use
the [plaintext prefix](plaintext-prefix.md). Everybody can then read it, including the server.

## When it does not work

| You see | Try this |
| --- | --- |
| `+OK ...` instead of a message | That side has no key for this channel or nick, or the program cannot read this type of message (see the table). |
| Random characters | The keys or the modes differ. Set the key again on both sides, with `cbc:` in front on both. |
| Random characters after DH1080 | About 1 exchange in 250 gives two different keys with these programs. [Exchange again](../dh1080.md#known-interoperability-problems). |
| The end of a message is missing | It was too long. Ask your contact to write shorter messages. |
| No answer to DH1080 | Check that the contact's program is in the table, and [turn off the CBC offer](key-exchange.md#cbc-and-dh1080) if its section says so. |

DH1080 does not prove who your contact is. Compare the key in another way, as described in
[DH1080 key exchange](key-exchange.md).
