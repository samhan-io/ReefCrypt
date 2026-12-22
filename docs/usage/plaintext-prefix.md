# Plaintext prefix

Sometimes you want to send one message without encryption, even though the contact has a key.
Start the message with the **plaintext prefix**. The default is `+p ` (plus, `p`, space).

```text
/msg #chan Hi, I will be encrypted!
/msg #chan +p Hi, I won't be encrypted...
```

ReefCrypt removes the prefix and sends the rest as plain text. Encryption resumes with the
next message.

## Change the prefix

```text
/FiSH.prefix               shows the current prefix
/FiSH.prefix PLAIN         sets the prefix to "PLAIN " (a trailing space is added)
```

Or use *ReefCrypt > Preferences > Set plaintext prefix*. To turn the prefix off, use
*Disable plaintext prefix*. In `blow.ini` this is the `plain_prefix` option. It is evaluated
case-sensitively. If the entry is missing, the prefix is `+p ` with the space, so a message such as
`+picard` is encrypted. If the entry is empty, there is no prefix.

!!! warning "Not for AEAD targets"
    On a target with an [AEAD key](aead.md) the prefix does not produce a plain message.
    Regular messages to such a target always use AEAD.

!!! tip
    The prefix only works for messages **you send**. Anyone on IRC can send plain text
    that looks like a normal line. Use the crypt mark (`mark_encrypted`) to tell encrypted
    messages apart. See the [blow.ini reference](../configuration/blow-ini.md).
