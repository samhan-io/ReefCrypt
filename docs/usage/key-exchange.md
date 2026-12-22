# DH1080 key exchange

DH1080 lets two people agree on a key without typing it. ReefCrypt uses it for **private
chats**, not for channels.

## Start an exchange

```text
/keyx <nick>
```

In a connected query you can type `/keyx` without a nick. `/FiSH.DH1080_INIT` does the same.
The menu entry is *ReefCrypt > Start key exchange*.

What happens:

1. ReefCrypt creates a key pair and sends a `DH1080_INIT` notice to the nick. It adds `CBC`
   to offer CBC mode, unless you turned that off for the contact.
2. The other client answers with `DH1080_FINISH`.
3. Both sides compute the same key. ReefCrypt stores it for that nick and says so:
   `ReefCrypt established an CBC key with <nick>.` (or `ECB`).

The key pair is kept in memory for 120 seconds. It is never written to disk. If nobody
answers in time, ReefCrypt reports that the exchange timed out.

If both sides start an exchange at the same time, the attempt from the first nick in sorted
order wins. Only one exchange per nick can be pending.

## CBC and DH1080

CBC is negotiated automatically when both clients support it. A few clients handle the
`DH1080_INIT` message badly because they read the rest of the line instead of splitting at
spaces. Known examples:

- "[G]Script (OrbitIRC)"
- "Trillian Astra"
- "[FiSH-irssi]" (<https://github.com/markusn/FiSH-irssi>)

You can turn off the CBC offer for a single contact. Use the right-click menu *ReefCrypt >
CBC key exchange [On/Off]* in a query or on a nick. This only matters when **you** start the
exchange. It is stored as `dh1080_cbc` in the contact's section of `blow.ini` (default on).

Mircryption uses its own command for CBC, `DH1080_INIT_cbc`. ReefCrypt answers it, but never sends it.
For a CBC key with a Mircryption user, let them start the exchange.

The protocol is described in the [DH1080 specification](../dh1080.md).

## Automatic key exchange

Turn on *ReefCrypt > Preferences > Auto-KeyXchange*. When a query window opens with a nick
that has no key yet, ReefCrypt starts an exchange by itself. The option is off by default.
It is stored in the mIRC variable `%autokeyx`; see [mIRC settings](../configuration/mirc-settings.md).

!!! warning "DH1080 does not authenticate anyone"
    A man in the middle can sit between you and your contact during the exchange.
    After each exchange, compare the **entire** key with your contact over a phone call or
    in person. Comparing the first or last few characters is not enough.
    See the [Security model](../security/model.md).

## Rules ReefCrypt enforces

- Only notices from a private nick are accepted. DH1080 from a channel name is ignored.
- Public keys must be valid. Invalid ones are ignored and ReefCrypt tells you.
- A `DH1080_FINISH` you did not ask for is ignored.
- The exchange is for ECB or CBC keys. For an AEAD key, use
  [`/FiSH.aeadkeyx`](aead.md#exchange-a-key-in-a-private-chat) instead.
