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

## When you already have a key

An exchange that somebody else starts does not replace a key without your permission (since 1.2.1).
ReefCrypt shows who asks and from which address (`user@host`), the name under which your current key is
stored, whether the new key would use ECB instead of CBC, and whether the key for all networks is
replaced too:

```text
ReefCrypt: bob wants to replace a Blowfish key that you already have by DH1080 key exchange. The request came from bob@example.net.
This replaces the key stored for bob on EFNet.
Type /FiSH.dhaccept bob to accept or /FiSH.dhdecline bob to decline. ...
```

- `/FiSH.dhaccept <nick>` replaces the key and sends the answer. `/FiSH.dhdecline <nick>` keeps the
  old key. The menu has both entries while a request waits.
- Anybody can use a free nick. Before you accept, ask your contact in another way.
- A request ends after 110 seconds, or when the contact quits or changes nick, or when you disconnect.
  The other client gets no message about it and reports a timeout.
- ReefCrypt also asks if the only key for this name belongs to another network, or if a contact with a
  key [changed nick](nick-changes.md#if-the-key-was-not-copied) to this one.
- If another request arrives while the question waits, or your key changes, `/FiSH.dhaccept` shows the
  question again. Check the address: somebody else can have taken the nick.
- Without `no_legacy=1`, a new key is stored for this network and also as the key for every network
  without its own key.
- In ten minutes, ReefCrypt shows not more than one question for a contact and five on a connection.
  You can still accept a request that was not shown: ReefCrypt then shows the question first.

Any other contact without a key needs no question, and neither does an exchange that you start yourself.

## CBC and DH1080

CBC is negotiated automatically when both clients support it. A few clients handle the
`DH1080_INIT` message badly because they read the rest of the line instead of splitting at
spaces. Known examples:

- "[G]Script (OrbitIRC)"
- "Trillian Astra"
- "[FiSH-irssi]" (<https://github.com/markusn/FiSH-irssi>)
- [Konversation](other-clients.md#konversation)

You can turn off the CBC offer for a single contact. Use the right-click menu *ReefCrypt >
CBC key exchange [On/Off]* in a query or on a nick. This only matters when **you** start the
exchange. It is stored as `dh1080_cbc` in the contact's section of `blow.ini` (default on).

Mircryption uses its own command for CBC, `DH1080_INIT_cbc`. ReefCrypt answers it, but never sends it.
For a CBC key with a Mircryption user, let them start the exchange.

For WeeChat, irssi, KVIrc, Quassel and Konversation, see [Other IRC programs](other-clients.md).

The protocol is described in the [DH1080 specification](../dh1080.md).

## Automatic key exchange

Turn on *ReefCrypt > Preferences > Auto-KeyXchange*. When a query window opens with a nick
that has no key yet, also not on another network, ReefCrypt starts an exchange by itself. The option is off by default.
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
- A `DH1080_INIT` replaces an existing key only after you accept it.
- The exchange is for ECB or CBC keys. For an AEAD key, use
  [`/FiSH.aeadkeyx`](aead.md#exchange-a-key-in-a-private-chat) instead.
