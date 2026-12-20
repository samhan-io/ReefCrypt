# First encrypted conversation

This walkthrough sets up an encrypted query with a friend who also runs a FiSH-compatible
client. It uses DH1080 so that you never type a key.

## 1. Check that ReefCrypt is running

Run `/fishdebug` and look at the lines in the status window. `Startup initialized` should be
`yes`. If it is not, see [Common problems](../troubleshooting/common-problems.md).

## 2. Open a query and start the key exchange

Open a query window with your friend and type:

```text
/keyx
```

In any window you can also name the person:

```text
/keyx <nick>
```

ReefCrypt sends a `DH1080_INIT` notice. The other client answers, and both sides compute
the same key. ReefCrypt reports:

```text
ReefCrypt established an CBC key with <nick>.
```

It says `CBC` if both clients support CBC, and `ECB` otherwise.

!!! note
    The exchange expires after 120 seconds. If there is no answer, ReefCrypt tells you the
    key exchange timed out.

## 3. Talk

Type as usual. Messages to this person are encrypted before they leave mIRC, and incoming
messages are decrypted. Nothing else to do.

## 4. Verify the key

!!! warning "Compare the key"
    DH1080 does not protect against a man in the middle. Use a phone call or an in-person
    meeting to compare the **entire** key with your contact. Show your key with
    `/FiSH.showkey <nick>` (or *ReefCrypt > Show the key* in the menu).

## 5. Encrypt a channel

Channels use a key everybody shares. Choose a key and give it to the others over a secure
channel:

```text
/FiSH.setkey #channel cbc:a-long-random-secret
```

The `cbc:` prefix selects CBC mode. See [Keys and modes](../usage/keys-and-modes.md).

For an authenticated format that also rejects replayed and tampered messages, see
[AEAD channels and queries](../usage/aead.md).

## 6. Send one plain message on purpose

Start a message with `+p ` (plus, p, space) and it is sent unencrypted. See
[Plaintext prefix](../usage/plaintext-prefix.md).
