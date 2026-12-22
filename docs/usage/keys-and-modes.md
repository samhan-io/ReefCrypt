# Keys and modes

A **key** is the shared secret for one contact. A contact is a channel (`#chan`) or a nick.
You set a key per contact, and everybody in that conversation needs the same key.

## ECB and CBC

| Mode | Key | Notes |
| --- | --- | --- |
| ECB | Plain text, for example `mysecret` | The classic FiSH mode. Compatible with every client, but weak. |
| CBC | Starts with `cbc:`, for example `cbc:mysecret` | Mircryption's CBC mode. More secure. |

!!! warning "Prefer CBC"
    ECB always encrypts the same message to the same ciphertext, so an eavesdropper can
    recognise repeated messages. Use CBC whenever everyone in the conversation supports it.
    See the [Security model](../security/model.md).

The `cbc:` prefix is only a mode indicator. It is not part of the key, and it does not count
toward the key length limit. In `blow.ini`, the same choice is stored as `cbc=1` in the
contact's section.

## Set a key

```text
/FiSH.setkey #channel cbc:a-long-random-secret
/FiSH.setkey SomeNick another-secret
```

Or use the menu: right-click a channel, a nick or a query and choose
*ReefCrypt > Set key (UTF-8)* or *Set key (ANSI)*. A masked prompt asks for the key. Type
`cbc:` at the start for CBC.

There are two ways to set a key. They differ in how they treat non-ASCII characters:

| Command | Menu entry | Behaviour |
| --- | --- | --- |
| `/FiSH.setkey <target> <key>` | Set key (ANSI) | Legacy format. Uses the Windows ANSI code page and rejects keys that cannot be converted without changing the input. |
| `/FiSH.setkey_utf8 <target> <key>` | Set key (UTF-8) | Passes the key bytes through as supplied. |

`/FiSH.setkey` and `/FiSH.setkey_utf8` always need a target and a key.

## Other key commands

```text
/FiSH.showkey [target]        shows the key in the @FiSH-Key window
/FiSH.removekey [target]      deletes the key
/FiSH.usechankey <target> <source>
```

If you leave out the target of `/FiSH.showkey` or `/FiSH.removekey`, ReefCrypt uses the active
query or channel.

`/FiSH.usechankey` makes `<target>` use the key of `<source>`. ReefCrypt copies the source
contact's key and CBC mode into the target's section. Older versions stored an `Alias=`
entry instead. Those entries are still read and followed (up to 8 hops).

## Key length rules

| Key type | Limit |
| --- | --- |
| ECB | 56 bytes by default (the Blowfish maximum). |
| ECB with `enforce_max_key_length=0` | Longer keys are accepted for compatibility with older clients. Blowfish uses the first 72 bytes. |
| CBC | Longer keys are accepted, as in older versions. The cipher uses the first **56** bytes. |

- `enforce_max_key_length` is checked only **when you set a key**. Existing longer keys keep
  working unchanged.
- To use an ECB key between 57 and 72 bytes, add `enforce_max_key_length=0` to the `[FiSH]`
  section of `blow.ini`.
- If you can, replace a long key with a new key of 56 bytes or less. That is always a good idea.
- Very long keys are still refused. The upper bound in the source is 1024 characters.

## How incoming messages are handled

ReefCrypt decrypts incoming `+OK ` and `mcps ` messages. By default it uses the mode that the
incoming message indicates. Set `strict_cipher_mode=1` in `blow.ini` to leave a message
encrypted when its CBC or ECB mode differs from the mode configured for the contact.

If you set a contact to CBC and it sends an ECB message, ReefCrypt decrypts it and tells you so in
the active window, once per contact and connection. Usually somebody set the key without `cbc:`.

## Messages to a part of a channel, or to a nick on a server

`/onotice`, `/omsg` and targets such as `@#chan`, `+#chan` or `@+#chan` use the key of `#chan`.
`Bob@irc.example.org` uses the key of `Bob`. If you set a key for the exact target, that key is used
instead. `&#chan` can also be a local channel: set a key for `&#chan` itself in that case.

ReefCrypt does not send a message to a target with a key if it cannot encrypt it, and shows why:

- `CPRIVMSG` or `CNOTICE` to a list of nicks
- `WALLCHOPS`, `WALLHOPS` and `WALLVOICES`. Use `/notice @#chan` instead.
- `/raw PRIVMSG #chan two words` without a colon in front of the text
- a notice to `@#chan` if `#chan` has an AEAD key and the notice would not be encrypted with a
  Blowfish key

For notices to targets with a Blowfish key, this applies only with `encrypt_notice=1`. See the
[known issues](../troubleshooting/known-issues.md#messages-that-are-still-sent-in-plain-text) for
messages that are not covered.

## Long messages

Encryption makes a message longer, and IRC servers cut lines at 512 bytes. ReefCrypt sends a
message that would not fit (from about 250 characters) as several complete encrypted messages, cut at
a space when possible. Everybody can read them, also with an older client. Your own window shows the
message once. Topics are not split. `split_long_messages=0` in `blow.ini` turns this off.

## Where keys are stored

Keys live in `blow.ini`. ReefCrypt stores them as `+OK ` followed by the key wrapped with the
blow.ini key built into the DLL. If that key has not been customised, this is obfuscation,
not protection. Restrict access to your `blow.ini` and its backups. A key stored without the
`+OK` prefix is read as plain text.

!!! note "Messages never leave as plain text by accident"
    If a key is configured for a contact but cannot be read (for example a malformed
    `+OK ` value), the line is **not sent**. ReefCrypt does not fall back to plain text or to
    another key, and mIRC shows `*** ReefCrypt: message to <target> NOT sent: ...`.
