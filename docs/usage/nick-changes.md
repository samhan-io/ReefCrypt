# Nick changes

When a contact changes nick, your key would normally not apply to the new nick, and your
messages to it could not be encrypted. **NickTracker** prevents that.

## How it works

When someone you have a key for changes nick:

1. ReefCrypt copies the key and CBC mode of the old nick to the new nick.
2. If the old nick had an AEAD key, it is copied too, unless the new nick already has one.
3. A key that the new nick already has is **never replaced**.
4. The AEAD key of the new nick is **not verified**. The old nick keeps its mark. Messages are encrypted
   as before.

## Why the new nick is not verified

You compared the verification code with somebody who had the old nick. The server tells your mIRC
who changes nick, and it can invent that. If you still talk to the same person, compare the code
once more and confirm it for the new nick:

```text
/FiSH.aeadverify NewNick
/FiSH.aeadverify NewNick confirm
```

Both nicks are then verified, also after later changes between them. ReefCrypt only
[shares channel keys](sharing-keys.md) with a nick that you confirmed.

Before version 1.3, the mark was copied to the new nick. ReefCrypt still shows such a nick as
verified, but asks you to confirm it before it shares a channel key.

NickTracker does nothing for your own nick changes.

## If the key was not copied

A nick change comes from the server, and so does the name of the network. If the key of the old nick
belongs to another network name, NickTracker cannot copy it. Then ReefCrypt does not send your messages
to the new nick (since 1.2.1):

```text
*** ReefCrypt: message to bob2 NOT sent: a contact with a key changed nick to this one, and the key was
not copied. To allow plain text here, type /FiSH.allowplain bob2
```

- **It should be encrypted:** set a key for the new nick, or start a [key exchange](key-exchange.md).
- **You want plain text:** type `/FiSH.allowplain <nick>`, or use *ReefCrypt > Allow plain text here* in
  the menu.

This also applies to the next nicks of this contact, on every connection. It ends for a nick when you set
a key for it, allow plain text or restart mIRC. If you remove a key yourself, that nick is not blocked,
unless there is still a key for it elsewhere. A contact to whom you allowed plain text can change nick
without this. If a contact with a key gets a nick to which you allowed plain text, the permission ends.

If you have a key for your own nick, ReefCrypt treats your own nick changes in the same way. It only
affects messages that you send to yourself.

## Nick changes that are not shown

ReefCrypt hides a nick change of a contact with a key from mIRC in two cases (since 1.2.1):

- The new name is not a nick, but for example a channel, a list or `nick@server`. No normal server sends
  this. Messages to such a name would go to somebody else.
- The keys of about 1000 nick changes on one connection could not be copied, or of 10000 in all.

The window then keeps the old nick, and your messages still go there, with its key. ReefCrypt shows one
message about this for each connection. Channels and other contacts are not affected. If a contact is no
longer reachable after such a message, connect again or restart mIRC.

On a connection to a [WebSocket server](../troubleshooting/known-issues.md#websocket-servers), ReefCrypt
cannot hide a line. There it ends the connection in these two cases (1.3 or later).

## Turn it on or off

NickTracker is on by default. Toggle it with *ReefCrypt > Preferences > NickTracker*.
It is stored in the mIRC variable `%NickTrack`. See [mIRC settings](../configuration/mirc-settings.md).

!!! note
    If you turn NickTracker off, no key is copied. Messages to the renamed contact are then not sent
    until you set a key or allow plain text. Before 1.2.1, they were sent in plain text.
