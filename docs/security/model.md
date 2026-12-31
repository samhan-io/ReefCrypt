# Security model

!!! danger "Short version"
    **Can FiSH encryption protect me from being spied on by the NSA?** No, absolutely not.

ReefCrypt makes casual snooping harder. It is not a tool for people whose life depends on
secrecy. This page lists the known weaknesses of FiSH in general and what ReefCrypt does
about them. The project's own document is
[SECURITY.md](https://github.com/samhan-io/ReefCrypt/blob/master/SECURITY.md).

## Known weaknesses

### Plain text caused by the server (before 1.2.1)

Before 1.2.1, the server or a proxy could turn off the encryption of a whole connection. Use 1.2.1 or
later. See [Known issues](../troubleshooting/known-issues.md#before-121-a-server-could-turn-off-the-encryption).
Version 1.2.1 also fixes [other problems](../troubleshooting/known-issues.md#other-problems-fixed-in-121):
plain text after a changed network name, after a nick change behind it, or to `@#chan`, and keys that
others could replace.

The server still delivers your messages and chooses names. It can tell mIRC that a contact has a new
nick. If the key does not follow, ReefCrypt [does not send](../usage/nick-changes.md#if-the-key-was-not-copied)
your messages until you decide. It remembers such nicks until you restart mIRC. A nick that the server
or a person only tells you in a message is not known to ReefCrypt: messages to it are plain text if it
has no key.
Connections to [WebSocket servers](../troubleshooting/known-issues.md#websocket-servers) are not
encrypted. Since version 1.3, messages for a contact with a key are not sent there.

### Unsigned distribution

The binaries are not signed. A third party could provide similar, malicious files, and there is
no integrity guarantee. As a partial countermeasure, each release publishes a
`SHA256SUMS.txt`. See [Verify your download](../getting-started/upgrading.md#verify-your-download).
Signing would fix it, but it is not planned.

### No forward secrecy

If someone gets hold of a channel or private message key, they can decrypt all previous
messages. This is inherent to the way FiSH is designed.

### ECB mode is weak

The ECB mode lets anybody who sniffs the traffic recognise repeated messages. ECB is generally
considered broken. CBC does not have this problem. CBC is available as an alternative and can be
used in channels with the `cbc:` key prefix. ECB cannot be removed without breaking backwards
compatibility.

### Replay attacks (ECB and CBC)

Both ECB and CBC provide **zero** protection against replay attacks: an attacker who knows the
plain text of a ciphertext can retransmit it. This is unlikely to be fixed in the legacy modes.
[AEAD](../usage/aead.md) rejects replayed messages.

### Fake crypt mark

If an attacker knows your crypt mark, they can craft a message that looks encrypted but was
sent in plain text. Clear text can also be appended to an encrypted message and still look
encrypted. This is especially dangerous together with replay attacks. Most of this can be
fixed, and the project plans to fix it.

### No authentication

IRC and FiSH cannot verify that the remote party is who they claim to be.

### No protection against MITM attacks

FiSH does nothing to protect against man-in-the-middle attacks. This includes the DH1080 key
exchange. ReefCrypt asks before somebody else's exchange replaces a key and shows the address of the
sender, but the server can change that too. It cannot tell you who is asking.

## Using ReefCrypt securely

This is an incomplete list of steps that raise the level of security:

- Connect to IRC servers using SSL/TLS exclusively.
- Try to verify the identity of your IRC server. Storing the certificate's hash on first use is
  a reasonable middle ground.
- Assume compromise immediately if the certificate hash changes. Verify the hash with other
  parties.
- On a private network, assume the server may be compromised sooner or later. If the server is
  compromised, you are done, and you cannot detect it while connecting.
- Stop using ECB mode. Switch channels to `cbc:` keys.
- Never exchange keys in plain text (IRC, email, social media).
- Run a new DH1080 key exchange for each chat session, to invalidate old keys. If you do this,
  you **must** also verify the key (next point). Otherwise you lower the security level.
- After each new DH1080 key exchange, use a phone call or an in-person meeting to compare the
  **entire** key string with your partner.
- Set a [master password](../usage/master-password.md), and put mIRC and `blow.ini` on an encrypted
  file system with a strong password.
- Do not keep log files.
- Use LiveCDs or other non-permanent storage to make compromise harder.
- Ensure physical system security.
- Do not use FiSH if your life depends on it.

## What ReefCrypt adds

- **AEAD** for authenticated, replay-resistant messages. See [AEAD channels and queries](../usage/aead.md)
  and the [specification](../fish-aead-v1.md).
- **Fail-closed sending.** A configured key that cannot be used blocks the message. It is not
  sent in plain text. This includes a key that belongs to another network, because the server chooses
  the network name.
- **No silent key changes.** A key exchange replaces an existing key only if you started it or accept it.
- **Unauthenticated marks** on messages, actions, notices and topics in AEAD conversations, and an option
  to drop such messages.

AEAD still has limits: it authenticates possession of the shared key, not an individual, and
all holders of the key can create messages as any nick. The server can show an old AEAD topic again,
and with `aead_show_old=1` also old messages. Their date is authenticated, so check it.

## Shared channel keys

From version 1.3, a channel's AEAD key can be [sent to a contact](../usage/sharing-keys.md) in an
encrypted private notice.

- The server cannot read, change or replace the key, **if** both sides compared the verification code
  of their private chat. This is why ReefCrypt refuses to share keys with other contacts.
- The mark belongs to one nick. A server can invent nick changes, so a new nick gets the key and
  encrypted messages, but not the mark. Up to version 1.2 it got the mark too. ReefCrypt therefore asks
  you to confirm older marks once more before it shares a key.
- Confirming a code marks only the key that has this code. If the key changed while you compared, nothing
  is marked.
- ReefCrypt also refuses when the key of the private chat is stored for a channel or for another
  network. Other people could then write or read the offer, or it could be used on another network.
- A received key is never saved without your yes. The question shows who sent it, the channel, the
  code of the key and whether it replaces another one. Names with invisible characters are
  refused, and you are warned about letters that are not plain ASCII. Your answer counts for the key with that code
  only.
- The server can hold an offer back or lose it. You then see no answer. It can see that a key notice
  was sent, to whom and when.
- Everybody who has a channel key can give it to others, read the channel and write under any nick.
  Change the key when somebody leaves. This does not protect the old messages.

## Keys at rest

Stored keys are wrapped with the built-in blow.ini key. Unless that key has been customised, this
is only obfuscation: whoever can read `blow.ini` has your keys.

With a [master password](../usage/master-password.md) (1.3 or later), each key is encrypted with
ChaCha20-Poly1305 under a random data key. The data key is stored in `blow.ini`, encrypted with a
key that Argon2id derives from the password (64 MiB, 3 passes). The format is described in the
[design](https://github.com/samhan-io/ReefCrypt/blob/master/docs/design/reefcrypt-1.3.md#4-master-password).

What it gives you:

- A copy of `blow.ini` is useless without the password. How long guessing takes depends on the
  password, so use the suggested words or something as long.
- While the keys are locked, nothing is sent to a contact that has a key, unless you allowed plain text
  for that contact because its key belongs to [another network](../usage/multi-network.md#the-same-name-on-two-networks).
- The password is typed in a window of the DLL. It never passes through mIRC scripts, variables,
  logs or the command line. ReefCrypt overwrites the password and all derived keys in memory after
  use. While the keys are unlocked, the data key stays in memory, and the key of a contact is there
  for as long as a message is processed.
- `/FiSH.lock` overwrites the data key and what the DLL still has of the contacts' keys.
- A changed entry is noticed and blocks messages to that contact. The same goes for `key` and
  `aead_key` values that were swapped.

What it does not give you:

- Protection against malware, or against somebody who uses your computer while the keys are
  unlocked. A process of the same Windows user can read the memory of mIRC.
- A clean memory in every case. mIRC keeps its own copies of a key that you typed (`/FiSH.setkey`),
  showed (`/FiSH.showkey`) or that a script asked for, and ReefCrypt cannot erase them. Close mIRC
  to get rid of them. While the keys are unlocked, Windows may write the memory of mIRC to the swap
  file, to the hibernation file or to a crash dump, where the keys stay after locking and after mIRC
  is closed. Encrypt the whole disk against that.
- Protection of the file against changes. Somebody who can write to `blow.ini` can remove a
  protected key, put back an older one, or swap the protected keys of **two contacts**, and
  ReefCrypt does not notice. After a swap, a message to one contact is encrypted with the key of
  the other. They can also change settings, which are not protected.
- Secrecy of your contacts. Section names stay readable.
- Recovery. A forgotten password means new keys.
- Deletion of old data. Older copies of the file, and the disk space it used, still hold the keys
  in their old form.
