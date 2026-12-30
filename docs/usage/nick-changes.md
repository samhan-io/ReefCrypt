# Nick changes

When a contact changes nick, your key would normally not apply to the new nick, and your
messages to it would go out in plain text. **NickTracker** prevents that.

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

## Turn it on or off

NickTracker is on by default. Toggle it with *ReefCrypt > Preferences > NickTracker*.
It is stored in the mIRC variable `%NickTrack`. See [mIRC settings](../configuration/mirc-settings.md).

!!! note
    If you turn NickTracker off, messages to the renamed contact are no longer encrypted
    with the old key.
