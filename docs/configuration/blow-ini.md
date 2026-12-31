# blow.ini reference

`blow.ini` holds your options and your keys. The `[FiSH]` section contains global options.
Every other section belongs to a contact.

To find the file that ReefCrypt uses, run `//echo %blow_ini`. Open it from the menu with
*ReefCrypt > Open blow.ini*. A fully commented list also ships as `README.BLOWINI`.

!!! warning "Protect this file"
    It contains your keys. Without a customised built-in key, the wrapping of stored keys is
    only obfuscation. Set a [master password](../usage/master-password.md) to encrypt the keys, or
    restrict access to the file and its backups.

## Example

```ini
[FiSH]
process_incoming=1
process_outgoing=1
plain_prefix="+p "
encrypt_notice=0
encrypt_action=0
mark_position=1
mark_encrypted=" 12$chr(183)"
MyIP_service=checkip.dyndns.org
no_legacy=1
enforce_max_key_length=1

[EFNet:#fish10]
key=+OK ...
cbc=1
encrypt_topic=1
```

The file `blow.ini-EXAMPLE` is a starting point for a new installation.

## `[FiSH]` section

| Option | Values | Default | Meaning |
| --- | --- | --- | --- |
| `process_incoming` | 0 or 1 | 1 | Decrypt incoming messages (topics, notices, etc.). You will generally not want to turn this off. |
| `process_outgoing` | 0 or 1 | 1 | Encrypt outgoing messages. You will generally not want to turn this off. |
| `plain_prefix` | text, in quotes | `"+p "` | Messages that start with this prefix are sent without encryption. Put the value in quotes so the trailing space is kept. Case-sensitive. See [Plaintext prefix](../usage/plaintext-prefix.md). |
| `encrypt_action` | 0 or 1 | 0 | Encrypt actions you send (`/me`). Contacts with an AEAD key always get encrypted actions. |
| `encrypt_notice` | 0 or 1 | 0 | Encrypt notices you send with the Blowfish key. For contacts with an AEAD key, see `aead_notice`. Key exchange notices are never encrypted: one word that starts with `DH` and contains `_`, such as `DH1080_INIT`, then a space and data. |
| `split_long_messages` | 0 or 1 | 1 | Send an ECB or CBC message, action or notice that is too long for one IRC line as several complete messages. Any FiSH client can read them. With 0, it is sent as one line and the server cuts off the end. Topics are never split. |
| `mark_encrypted` | text | none | A short string added to decrypted messages so you can tell them from plain ones. You can use `$chr(N)` and `$+`. |
| `mark_position` | 0, 1 or 2 | 0 | Where `mark_encrypted` goes: 1 appends, 2 prepends, 0 turns the mark off. |
| `aead_mark` | text | `[AEAD]` | Mark and a space put in front of every message that was authenticated and decrypted with an `aead_key`. For topics and old messages, it also contains a date. Cannot be turned off; an empty value uses the default. `mark_encrypted` and `mark_position` do not apply to AEAD messages. |
| `aead_unauthenticated_mark` | text | `[UNAUTHENTICATED]` | Mark and a space put in front of incoming messages, actions, notices and topics in an AEAD conversation that are not authenticated. An empty value uses the default. |
| `aead_drop_plaintext` | 0 or 1 | 0 | Drop those unauthenticated messages and actions instead of marking them. Notices and topics are only marked, and so is everything if the AEAD key belongs to another network. Lines for more than 20 targets are only marked too, unless the sender has an AEAD key. |
| `aead_show_old` | 0 or 1 | 0 | Show authenticated messages, actions and notices that are more than 600 seconds old, for example from a bouncer, marked `[AEAD OLD <date>]`. With 0 they stay encrypted. The server can then show recorded messages again, so check the date. See [Old messages from a bouncer](../usage/aead.md#old-messages-from-a-bouncer). |
| `aead_notice` | 0 or 1 | 1 | Encrypt notices to contacts with an `aead_key`. They need ReefCrypt 1.3 to read them. A contact that also has a Blowfish key still gets Blowfish notices when `encrypt_notice` is 1. With 0, notices follow `encrypt_notice` only, as in version 1.2, and are **not** protected by AEAD. |
| `aead_keyx_accept` | `auto`, `ask`, `off` | `auto` | Incoming AEAD key exchanges. `auto` answers when you have no key for the nick, also not on another network, and asks otherwise, `ask` always asks, `off` never answers. |
| `aead_keyx_timeout` | 30 to 600 | 180 | Seconds before an AEAD key exchange expires. A post-quantum exchange always gets at least 90 seconds. |
| `aead_keyx_hybrid` | `auto`, `require`, `off` | `auto` | Post-quantum AEAD key exchange (X25519 + ML-KEM-768). `auto` uses it when both clients can, `require` stops the exchange instead of using X25519 only, `off` never uses it. Any other value counts as `require`. |
| `MyIP_service` | URL or host name | none | Used by the *Show public IP* menu entry and `/FiSH.showmyip`. Examples: `checkip.dyndns.org`, `iplookup.flashfxp.com`, `ip4.me`, `www.ipchicken.com`, `ifconfig.me`. |
| `no_legacy` | 0 or 1 | 0 | Faster, but breaks compatibility with old `blow.ini` files. See below. Needs a restart of mIRC. |
| `enforce_max_key_length` | 0 or 1 | 1 | Limit ECB keys to 56 bytes. See [Keys and modes](../usage/keys-and-modes.md). |
| `strict_cipher_mode` | 0 or 1 | 0 | Leave an incoming message encrypted when its CBC or ECB mode differs from the mode configured for the contact. With 0, ReefCrypt uses the mode that the message indicates, and warns once per contact and connection when a CBC contact sends ECB. |

### `master`

Written by ReefCrypt when you set a [master password](../usage/master-password.md). It holds the
random key that protects all other keys, encrypted with your password.

!!! danger "Never edit or delete this line"
    Without it, no protected key can be opened, not even with the password. ReefCrypt then blocks
    messages to these contacts until you restore the line from a backup or
    [remove the keys](../usage/master-password.md#if-the-master-line-is-lost).

### `no_legacy`

Set this to 1 when you create a new `blow.ini`. Details:

- `blow.ini` is read and written as UTF-8 instead of the Windows code page (ACP).
- On key updates, ReefCrypt writes `[network:contact]` sections only, and omits the `[contact]`
  backwards-compatibility entry.
- It does not read from `[contact]` sections, only from `[network:contact]`. Without
  `no_legacy=1`, `[network:contact]` is preferred and `[contact]` is the fallback.

You cannot change this on the fly. Restart mIRC for it to take effect.

!!! warning "Changing `no_legacy` on an existing file"
    If you change or remove it, you have to re-code the file in ANSI, at least if your
    `mark_encrypted` has any UTF-8 characters.

### The crypt mark

`mark_encrypted` and `mark_position` add a short string to decrypted messages. Example:

```ini
; append a crypt mark after the message
mark_position=1
mark_encrypted=" 12$chr(183)"
; or put a mark in front
;mark_position=2
;mark_encrypted="12> "
```

Use `$chr(183)` instead of a middot, as above: it works in ANSI and in UTF-8 files. The menu entry
*Set encryption marker* does this for you. See [Known issues](../troubleshooting/known-issues.md).

## Contact sections

A section is named after the contact, for example `[#chan]`, `[EFNet:#fish10]` or `[duude]`.
Prefer the `[network:contact]` form.

| Option | Values | Default | Meaning |
| --- | --- | --- | --- |
| `key` | key text | none | The key. If the value starts with `+OK `, the rest is decrypted with the built-in blow.ini key. If it starts with `+MP1 `, it is protected with the master password. Otherwise it is read as a plain-text key. |
| `cbc` | 0 or 1 | 0 | Use CBC (more secure) by default for messages to this contact. Also used to check the mode of incoming messages when `strict_cipher_mode` is on. |
| `aead_key` | 64 hexadecimal characters | disabled | The AEAD key. See below. |
| `aead_verified` | set by ReefCrypt | none | Marks the current AEAD key as verified. Written by `/FiSH.aeadverify <target> confirm`; do not edit. |
| `aead_verified_nick` | set by ReefCrypt | none | Shows that you confirmed the key for exactly this nick, which is needed to [share channel keys](../usage/sharing-keys.md) (1.3 or later). Older versions ignore it. Do not edit. |
| `encrypt_topic` | 0 or 1 | 0 | Encrypt topics you set with the Blowfish key. The contact must be a channel. A channel with an `aead_key` always encrypts its topics; with 1 and a Blowfish key, it uses the Blowfish key for them. |
| `mark_encrypted` | 0 or 1 | 1 if the global `mark_encrypted` is not empty, otherwise 0 | Set to 0 to turn off the crypt mark on incoming messages for this contact. |
| `dh1080_cbc` | 0 or 1 | 1 | Offer CBC when you start a key exchange with this contact. This option is set by the menu entry *CBC key exchange*. |
| `Alias` | contact name on the same network | none | Legacy and no longer written. Existing entries are read and followed up to 8 hops. If an alias does not lead to a key, ReefCrypt blocks outgoing messages to the contact. Setting a key explicitly replaces the alias. |
| `allow_plain` | server address | none | Plain text is allowed for this contact although another network has a key for the name, or a contact with a key changed nick to it. Written by `/FiSH.allowplain`. See [Multi-network keys](../usage/multi-network.md#the-same-name-on-two-networks). |
| `date` | DD/MM/YYYY | set automatically | Updated whenever a new key is set. Not used for anything else. |

### `aead_key`

Set this only in a network-specific section such as `[EFNet:#fish10]`. Do not edit it by hand
when you can use the commands: `/FiSH.setaeadkey`, `/FiSH.genaeadkey` and
`/FiSH.removeaeadkey`. A [shared channel key](../usage/sharing-keys.md) is written here once you accept
it. New AEAD keys are stored as `+OK ` followed by the wrapped key, or as
`+MP1 ` followed by the encrypted key when there is a master password.
Existing entries with 64 raw hexadecimal characters are still read. All details are in
[AEAD channels and queries](../usage/aead.md).
