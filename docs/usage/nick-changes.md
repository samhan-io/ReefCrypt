# Nick changes

When a contact changes nick, your key would normally not apply to the new nick, and your
messages to it could not be encrypted. **NickTracker** prevents that.

## How it works

When someone you have a key for changes nick:

1. ReefCrypt copies the key and CBC mode of the old nick to the new nick.
2. If the old nick had an AEAD key, it is copied too, unless the new nick already has one.
3. A key that the new nick already has is **never replaced**.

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
unless there is still a key for it elsewhere. A contact to whom you allowed plain text can change nick without this. After about 1000 such nick changes,
ReefCrypt asks for a decision for every nick without a key.

## Turn it on or off

NickTracker is on by default. Toggle it with *ReefCrypt > Preferences > NickTracker*.
It is stored in the mIRC variable `%NickTrack`. See [mIRC settings](../configuration/mirc-settings.md).

!!! note
    If you turn NickTracker off, no key is copied. Messages to the renamed contact are then not sent
    until you set a key or allow plain text. Before 1.2.1, they were sent in plain text.
