# Share a channel key

!!! note "Version 1.3"
    Both sides need ReefCrypt 1.3 or later.

ReefCrypt can send the AEAD key of a channel to a contact, encrypted with the AEAD key of your
private chat. Nobody has to copy 64 characters, and the contact always decides whether to keep the
key.

## Before you start

You and the contact need an AEAD key for your private chat, and **both** of you have to mark it as
verified:

```text
/FiSH.aeadkeyx Bob
/FiSH.aeadverify Bob
/FiSH.aeadverify Bob confirm
```

Compare the 12 digits by voice before you type `confirm`. Without that, the server could read the
channel key or replace it with its own. ReefCrypt refuses to share a key with a contact that is not
verified, and ignores keys from one. There is no way around this.

The mark belongs to one nick. After a [nick change](nick-changes.md), confirm the code for the new nick
too. If you marked a contact as verified with a version before 1.3, do it once more.

## Offer a key

```text
/FiSH.aeadsharekey #channel Bob
/FiSH.aeadsharekey #channel Bob Carol Dave
```

If the channel has no AEAD key yet, create one with `/FiSH.genaeadkey #channel`. You can name up to
20 nicks. The offers leave one every 2 seconds, and ReefCrypt tells you who accepts or declines.

| Message | What to do |
| --- | --- |
| your AEAD key for Bob is not verified | Compare the code of your private chat, then type `/FiSH.aeadverify Bob confirm`. |
| your AEAD key for Bob was marked as verified by a version before 1.3 | Those versions also marked the new nick after a nick change, which the server can invent. Compare the code once more, then type `/FiSH.aeadverify Bob confirm`. |
| The same key is stored for Carol | Bob and Carol may be one person who changed nick. Only confirm the code with the person you mean. |
| the name of the channel cannot be used | See [Names of channels](#names-of-channels). |
| you have no AEAD key for Bob | Type `/FiSH.aeadkeyx Bob` first. |
| your AEAD key for Bob is also stored for a channel or on another network | More people may have this key, or a message for one network could be used on the other. Make a new one with `/FiSH.aeadkeyx Bob`. |
| ReefCrypt cannot encrypt on this connection | WebSocket servers are [not supported](../troubleshooting/known-issues.md#websocket-servers). If you loaded ReefCrypt while connected, reconnect. |
| Bob has not answered | Shown after ten minutes. Bob did not decide, or has an older version. |

ReefCrypt cannot see which version Bob has. Before 1.3, Bob only sees unreadable text that starts
with `+FISH-AEAD1K`. It contains the key in encrypted form, and Bob cannot use it. Give the key to
Bob [by hand](aead.md#set-up-a-key-by-hand) then.

## Accept or decline

When Alice offers you a key, you see:

```text
Alice offers you the AEAD key for #channel on EFNet (code 419 321 591 930). Your AEAD key for Alice is verified. This REPLACES your current AEAD key for #channel.
Type /FiSH.aeadacceptkey Alice #channel 419321591930 replace to save the key or /FiSH.aeaddeclinekey Alice #channel to decline.
```

The sentence with REPLACES and the word `replace` only appear when you already have another AEAD key
for the channel. ReefCrypt never saves a key without your yes. The menu entry *Answer an offered
channel key* asks the same question in a window.

- **The code belongs to the key.** If Alice offers another key in the meantime, the old code is no
  longer accepted, and you see a new question. Everybody in the channel has the same code, so you
  can compare it.
- Look at the name of the channel. ReefCrypt warns you about letters that are not plain ASCII, because
  some look like other letters.
- If you have a key for the same or a similar channel name on another network, ReefCrypt says so. If you
  expected that key to be used here, the server may have changed its network name.
- An offer waits for ten minutes. It is dropped when Alice changes nick, when you disconnect, lock
  the keys or close mIRC. Ask Alice to share the key again.
- Only accept a key from somebody who should decide about the channel. Whoever made the key can
  read what you write with it.
- A Blowfish key of the channel is kept, but your messages use the AEAD key from then on.
- The new channel key is marked as not verified, like every new key.
- If you already have the same key, ReefCrypt tells both of you and changes nothing.

## Change the key of a channel

When somebody leaves who should no longer read the channel, make a new key and offer it to the
others:

```text
/FiSH.aeadrekey #channel Bob Carol
```

ReefCrypt first shows who can and who cannot receive the new key, and asks you to confirm. Your
mIRC then uses the new key at once.

Nothing changes if one of them cannot get an offer now, for example because too many other offers
wait, or if the connection ended while the question was open. Offers of the old key that were not
sent yet are dropped.

!!! warning "Until they accept"
    You and the others cannot read each other until they accept the new key. The messages appear as
    unreadable text marked `[UNAUTHENTICATED]`. Nothing is sent in plain text.

`/FiSH.aeadrekey` does not show the new key. If somebody in the channel has a version before 1.3, use
`/FiSH.genaeadkey #channel` instead, which shows the key once. Give it to them by hand and to the
others with `/FiSH.aeadsharekey`.

When a contact that got the key from you leaves the channel or is kicked, ReefCrypt reminds you once
that they still have the key. It does not remind you when they lose the connection, and it forgets
who got the key when mIRC closes.

## Names of channels

ReefCrypt does not share a key for a channel whose name has invisible characters, spaces of any kind or
characters that change the direction of the text. Two such names can look the same.
It also refuses names such as `&#channel`, because some servers read them as the administrators of
`#channel`.

With `no_legacy=1`, a `blow.ini` that is not saved as Unicode cannot hold every letter. Windows then
uses a similar one, which is the name of another channel. ReefCrypt refuses such a name instead of
replacing the wrong key.

## Limits

- A contact can pass a key on. Nothing can prevent that.
- An old key still opens the old messages that were made with it.
- A contact can send you at most 8 key messages a minute. At most 4 offers of one contact, under
  any nick, and 16 in total wait for you.
- The clocks of both computers have to agree within 10 minutes. ReefCrypt also ignores an offer that
  was made before you started mIRC.
- If you use ReefCrypt on two computers with the same key for a contact, the server can send an
  offer that you made on one of them to the other, where it looks like an offer of the contact. It
  still needs your yes.

The format is described in the [AEAD v1 specification](../fish-aead-v1.md#sharing-a-channel-key).
