# AEAD channels and queries

AEAD is an opt-in format called `FISH-AEAD1` (ChaCha20-Poly1305). Unlike ECB and CBC, it
**authenticates** every message. A message that was changed, replayed or made with the wrong
key is rejected instead of being shown.

The full technical details are in the [AEAD v1 specification](../fish-aead-v1.md).

## What it protects

- Messages, `/me` actions and notices in private chats and in channels starting with `#` or
  `&`. Actions and notices need ReefCrypt 1.3 or later. See
  [Actions and notices](#actions-and-notices).
- Channel topics, also with ReefCrypt 1.3 or later. See
  [Topics of AEAD channels](topics.md#topics-of-aead-channels).
- Messages are checked for tampering and replays. A receiver also rejects any message whose
  timestamp is more than 600 seconds away from its own clock.

## What it does not protect

!!! warning "Know the limits"
    - **Not a person's identity.** Everyone who holds the shared key can read and create
      messages for the conversation, and IRC can attribute them to any nickname.
    - **Not the age of a topic.** The server can show an old topic again. Look at its date.
    - CTCP requests other than `/me` are not carried. They are blocked.
    - Replies to CTCP requests, which mIRC sends by itself, are not encrypted.
    - For a private chat, use the [key exchange](#exchange-a-key-in-a-private-chat). The key of a
      channel is up to you to distribute. From version 1.3, you can
      [share it in a private chat](sharing-keys.md). DH1080, aliases and legacy sections do **not**
      provision AEAD keys.

## Requirements

- Every participant needs software that implements FiSH AEAD v1, and must configure the
  **same** key.
- ReefCrypt must be loaded and intercepting a native IRC TCP or TLS connection. A connection to a
  WebSocket address (`ws:` or `wss:`) is [not supported](../troubleshooting/known-issues.md#websocket-servers):
  messages for a contact with a key are not sent.
- Everybody's clock must be within about 10 minutes of the others. Messages that are older
  or newer are rejected. Keep Windows time synchronised. For messages from a bouncer, see
  [Old messages from a bouncer](#old-messages-from-a-bouncer).

## Exchange a key in a private chat

With ReefCrypt 1.2 or later on both sides, nobody has to copy a key:

```text
/FiSH.aeadkeyx <nick>
```

In a query you can leave out the nick. The menu entry is *ReefCrypt > AEAD > Start AEAD key
exchange*. After a moment both sides see that the key is established, with a verification code.

!!! warning "Compare the verification code"
    Until you compare the 12 digits, the IRC server or anyone between you could be reading the
    conversation. Compare them by voice or in person, **never over IRC**. If they match, type
    `/FiSH.aeadverify <nick> confirm`. If they differ, remove the key with
    `/FiSH.removeaeadkey <nick>`: someone is interfering.

`/FiSH.aeadverify <nick>` shows the code again. ReefCrypt reminds you once per connection while
a contact's key is not verified. A new key always starts unverified.

`confirm` counts for the code that ReefCrypt last showed you. If the key has changed since then, for
example because a key exchange finished while you were comparing, ReefCrypt marks nothing and shows the
new code. You can also type the code that you compared: `/FiSH.aeadverify <nick> confirm <code>`.
ReefCrypt forgets the code it showed when the contact changes nick or quits. `confirm` then shows it again first.

- If you have no key for a nick, ReefCrypt answers its request by itself. If you already have an
  AEAD or Blowfish key for it, ReefCrypt asks first: type `/FiSH.aeadaccept <nick>` or
  `/FiSH.aeaddecline <nick>`. Change this with [`aead_keyx_accept`](../configuration/blow-ini.md).
- `/FiSH.aeadcancel <nick>` stops a running exchange. A nick change or a disconnect stops it too.
- An older client shows a `DHAEAD1_INIT` notice and does not answer. ReefCrypt then reports a
  timeout and installs nothing. It never falls back to DH1080 by itself.
- If only one side got the key because the last message was lost, run the exchange again.
- Channels are not covered. [Share their key](sharing-keys.md) (1.3 or later) or set it by hand as
  described below.

### Post-quantum exchange

With ReefCrypt 1.3 or later on both sides, the exchange combines X25519 with ML-KEM-768. Somebody
who records it today cannot recover the key later with a quantum computer, unless both methods are
broken. There is nothing to configure. The keys travel in 12 more notices, sent slowly so that the
server does not disconnect you, so the exchange takes about 25 seconds.

ReefCrypt always says which exchange produced the key:

| Message | Meaning |
| --- | --- |
| `X25519 + ML-KEM-768 (post-quantum)` | Both clients used the hybrid exchange. |
| `X25519 only. <nick>'s client did not offer the post-quantum exchange.` | The other side has ReefCrypt 1.2, has turned the option off, or has an OpenSSL without ML-KEM. |
| `X25519 only. The OpenSSL library loaded by mIRC (...) has no ML-KEM.` | mIRC loaded an OpenSSL older than 3.5. `/fishdebug` shows the version. |

- You still have to compare the verification code. The hybrid exchange does not replace it.
- To refuse exchanges with X25519 only, set
  [`aead_keyx_hybrid=require`](../configuration/blow-ini.md). `off` turns the hybrid exchange off.
- If ReefCrypt reports that the post-quantum offer was removed on the way, no key was installed and
  someone may be interfering. ReefCrypt never retries with X25519 by itself.

The protocols are described in the [key exchange specification](../fish-aead-keyx-v1.md) and in
the [hybrid key exchange specification](../fish-aead-keyx-v2.md).

## Set up a key by hand

An AEAD key is exactly 64 hexadecimal characters (a random 32-byte key). Use the command
for the **current network**, with the channel or nick as target.

=== "One person generates the key"

    ```text
    /FiSH.genaeadkey #channel
    ```

    ReefCrypt creates a random key, stores it, and shows it **once** in the active window
    (it is not logged). Copy it and give it to the others through a separate, secure channel. To
    contacts with ReefCrypt 1.3, [send it](sharing-keys.md) with `/FiSH.aeadsharekey`.

=== "The others enter it"

    ```text
    /FiSH.setaeadkey #channel
    ```

    A masked prompt asks for the 64 hexadecimal characters.

=== "Remove it"

    ```text
    /FiSH.removeaeadkey #channel
    ```

    Removes only the AEAD key. The conversation goes back to its configured legacy
    behaviour.

The same actions are in the menu: *ReefCrypt > AEAD > Set AEAD key / Generate AEAD key /
Remove AEAD key*.

!!! tip "Good key hygiene"
    - Generate a fresh key for each conversation. Never reuse one.
    - Give it to others over a different, trusted channel than IRC, or with
      [`/FiSH.aeadsharekey`](sharing-keys.md). Never paste it into a chat.
    - Use a new key when the group changes or when a key may have been exposed. See
      [Change the key of a channel](sharing-keys.md#change-the-key-of-a-channel).
    - An all-zero key is rejected.

## Actions and notices

ReefCrypt 1.3 and later also protects these. Contacts with an older version see:

| You send | ReefCrypt 1.1 and 1.2 show |
| --- | --- |
| `/me waves` | `<you> [AEAD] * waves`, as a normal message |
| `/notice` | Unreadable text that starts with `+FISH-AEAD1N` |

The first time you send a notice to a contact, ReefCrypt reminds you: `NOTICE to Bob is now
encrypted. Bob needs ReefCrypt 1.3 to read it.` To send notices as in version 1.2, set
[`aead_notice=0`](../configuration/blow-ini.md). They are then **not** protected by AEAD.

If a contact also has a Blowfish key and `encrypt_notice` is on, notices keep using that key,
with a warning. Older versions can read them.

!!! note "Messages from an operator"
    On some networks, mIRC sends the notices of a channel operator with the command `CNOTICE`,
    and messages with `CPRIVMSG`. They are encrypted like any other notice or message. Before
    `1.3.0-rc2`, ReefCrypt blocked them, so an operator could not write to a contact with an AEAD
    key in the same channel. EFnet is such a network.

!!! note "Messages to channel operators only"
    `/onotice` and `/omsg` for an AEAD channel are encrypted with the key of the channel. On a
    server that has no messages to operators, mIRC sends them to each operator as a private
    notice or message instead. The key of the channel then does not apply, and a nick without a
    key gets plain text.

## What you see

Incoming lines carry a mark:

| Mark | Meaning | Option |
| --- | --- | --- |
| `[AEAD]` | The message was authenticated and decrypted. Cannot be turned off. | `aead_mark` |
| `[AEAD 2026-12-22 14:03]` | An authentic topic, with the time it was set. See [Topics of AEAD channels](topics.md#topics-of-aead-channels). | `aead_mark` |
| `[AEAD OLD 2026-12-21 23:14]` | An authentic but old message, with the time it was sent. Only with `aead_show_old=1`. | `aead_mark` |
| `[UNAUTHENTICATED]` | In an AEAD conversation, this message, action, notice or topic was not an authenticated AEAD one: plain text, legacy ECB/CBC ciphertext (left encrypted, except in a notice or topic), or an AEAD frame that failed authentication, freshness or replay checks (left encrypted). | `aead_unauthenticated_mark` |

To drop these unauthenticated messages and actions instead of marking them, set
`aead_drop_plaintext=1`. Notices and topics are always marked, never dropped. Key exchange
notices, and CTCP requests and replies other than `/me` and `/sound`, are not marked. A `/sound`
request is shown as a marked action with its file name, and no sound is played. The default marks are shown;
change them in [blow.ini](../configuration/blow-ini.md). The normal crypt mark
(`mark_encrypted` and `mark_position`) does not apply to AEAD messages.

The mark also appears if the AEAD key for this name belongs to another network, because the server
chooses the network name. Such messages are never dropped: they can be from another person or channel
with the same name. So a server that changes its network name can make you see text that
`aead_drop_plaintext=1` would drop, but always with the mark.

Only messages, actions, notices and topics carry a mark. Anything else that mIRC shows is never
authenticated, even if it contains the text `[AEAD]`. For example:

- CTCP requests other than `/me` and `/sound`, and CTCP replies
- DCC chat, and the names of files sent with DCC
- reasons for a part, quit or kick, nick changes, modes and invitations
- away messages, `/whois` and `/list` answers, ban lists, and who set a topic
- `WALLOPS`, and errors and other lines from the server, also when mIRC shows them in a chat window
- lines that the server sends [before mIRC registers](../troubleshooting/known-issues.md#lines-before-the-registration)

## What is refused instead of leaked

When you send to an AEAD target, ReefCrypt blocks anything it cannot protect. Nothing is sent
in plain text.

| You do this | What happens |
| --- | --- |
| `WALLCHOPS`, or a CTCP other than `/me` | Blocked, with a local error. |
| Set a topic that is too long for the server | Blocked, with a local error that says how much fits. A topic is never split. |
| Set a topic when the channel also has a Blowfish key with `encrypt_topic` on | Sent with the Blowfish key. A warning says that AEAD does not protect it. |
| Send a message, action or notice that is too long for one IRC line (about 200 characters) | Sent as several AEAD messages, cut at a space when possible. Nothing is lost. A line that would need more than four messages is blocked. |
| Send with an invalid key, or when the network cannot be matched | Blocked, with a local error. There is no automatic fallback. |

The plaintext prefix (`+p `) does not make a message, notice or topic plain on an AEAD
target.

## Replay and tampering

- A frame that fails authentication stays unreadable, and does not change any replay state.
- The receiver keeps a sliding window of 64 counters per session. Duplicates and older
  counters are rejected.
- Receiver replay state is in memory. After you restart mIRC, a frame sealed within the last
  10 minutes could be accepted again.
- A frame that comes from your own session (for example reflected by a server or bouncer)
  is rejected.

## Old messages from a bouncer

A bouncer such as ZNC plays back what you missed. Messages that are more than 10 minutes old are
rejected, so they stay unreadable by default. To read them, set
[`aead_show_old=1`](../configuration/blow-ini.md):

```text
<Bob> [AEAD OLD 2026-12-21 23:14] see you tomorrow
```

The date is part of the encrypted message, so nobody can change it.

!!! warning "Look at the date"
    With this option, the server or the bouncer can show you any message that was ever sent with
    the current key again, as often as it likes. An old "yes" can then look like the answer to a
    new question. This is why the option is off by default.

- Messages from the last 10 minutes follow the normal rules: each one is accepted once.
- Messages sealed with a key that you have replaced stay unreadable. So do the messages that you
  sent since you started mIRC, if the bouncer plays them back.
- The bouncer must not put a time in front of the text. With ZNC, mIRC normally asks for
  `server-time`, which avoids that. If you still see times such as `[12:34:56]` in front, turn
  off `PrependTimestamp` for the buffer in ZNC.
- The message log of psyBNC is not supported, because psyBNC changes the lines.

## Nick changes and storage

NickTracker copies an AEAD key to a contact's new nick unless that nick already has one. If it cannot
copy the key, [nothing is sent to the new nick](nick-changes.md#if-the-key-was-not-copied). From
version 1.3, the new nick is [not verified](nick-changes.md#why-the-new-nick-is-not-verified) until you
confirm the code for it.
AEAD keys are stored per network, and always in the explicit network section such as
`[EFNet:#channel]`. New AEAD keys are stored as `+OK ` followed by the wrapped key, like
legacy keys, and raw 64-character entries are still read. Treat `blow.ini` and its backups
as secret.
