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
Connections to [WebSocket servers](../troubleshooting/known-issues.md#websocket-servers) are still not
encrypted.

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
- Put mIRC and `blow.ini` on an encrypted file system with a strong password.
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
- **Unauthenticated marks** in AEAD conversations, and an option to drop such messages.

AEAD still has limits: it authenticates possession of the shared key, not an individual, and
all holders of the key can create messages as any nick.

!!! note "Keys at rest"
    Stored keys are wrapped with the built-in blow.ini key. Unless that key has been customised,
    this is only obfuscation.
