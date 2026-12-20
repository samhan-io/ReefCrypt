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

## Commands

The key commands act on the network of the window you use them in. A key you set in a
channel window on one network does not apply to the same channel name on another network.
AEAD keys are always network-specific. See [AEAD channels and queries](aead.md).
