# Multi-network keys

The original FiSH could not use different keys for `#chan` on NetworkOne and `#chan` on
NetworkTwo. ReefCrypt keeps a **separate key per network** and still reads existing
`blow.ini` profiles.

## How keys are stored

In `blow.ini` each contact has a section named after the network and the contact:

```ini
[EFNet:#fish10]
key=+OK ...
cbc=1
```

Old profiles use a section with only the contact name, for example `[#chan]` or `[duude]`.
ReefCrypt prefers `[network:contact]`, and uses `[contact]` as a fallback unless you set
`no_legacy=1`. See [blow.ini reference](../configuration/blow-ini.md).

ReefCrypt takes the network name from the `NETWORK=` token the server sends (numeric 005).
Make sure the network you connect to reports one.

!!! warning "psyBNC"
    When you use psyBNC's multi-network feature (network prefixes), define one of your
    networks as the "main network". Otherwise psyBNC does not send a NETWORK name, and all
    DH1080 key exchanges and some other things fail silently.

## The same name on two networks

If a contact has no key on the current network, but the same name has one on another network,
ReefCrypt does not send your message (since 1.2.1):

```text
*** ReefCrypt: message to #chan NOT sent: it has no key on this network, but there is a key for
this name, or a similar one, elsewhere. To allow plain text here, type /FiSH.allowplain #chan
```

The reason is that the server chooses the network name. With a wrong name, it could otherwise make
ReefCrypt send plain text to a contact with a key. A similar message appears if the server sends no
network name.

What you can do:

- **It should be encrypted here:** set a key on this network with `/FiSH.setkey` or `/keyx`.
- **It is another channel or person, and you want plain text:** type `/FiSH.allowplain #chan`, or
  use *ReefCrypt > Allow plain text here* in the menu. `/FiSH.allowplain #chan off` blocks it again.
- **You did not expect this message:** the server may have changed its network name. Do not allow
  plain text.

ReefCrypt stores the permission for this contact, this network and the server address that you connected
to. If you connect with another address, you have to allow it again. Another server that uses the same
network name cannot use it. If you reach several networks through one bouncer address, the bouncer can.
If two connections begin within ten seconds, with the same nick and the same server name in the welcome
message, ReefCrypt cannot tell them apart. The permission then does not work there until you connect
again. Another server could cause this on purpose. Setting a key ends the permission. Setting, changing
or removing the [master password](master-password.md) keeps it. It is not possible
for a name that has an [AEAD key](aead.md) on any network. A permission for `@#chan` or `bob@server` is
the one for `#chan` or `bob`.

Topics use the setting *Encrypt topic* of the key. Without a key on this network, a topic is encrypted or
blocked if the setting is on for the same name on any network.

A similar message appears when a contact with a key changes nick and the key cannot be copied. See
[Nick changes](nick-changes.md#if-the-key-was-not-copied).

The plaintext prefix (`+p `) still sends a single message in plain text.

## Commands

The key commands act on the network of the window you use them in. A key you set in a
channel window on one network does not apply to the same channel name on another network.
AEAD keys are always network-specific. See [AEAD channels and queries](aead.md).
