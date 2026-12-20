# AEAD channels and queries

AEAD is an opt-in format called `FISH-AEAD1` (ChaCha20-Poly1305). Unlike ECB and CBC, it
**authenticates** every message. A message that was changed, replayed or made with the wrong
key is rejected instead of being shown.

The full technical details are in the [AEAD v1 specification](../fish-aead-v1.md).

## What it protects

- The text of regular `PRIVMSG` messages in private chats and in channels starting with `#`
  or `&`.
- Messages are checked for tampering and replays. A receiver also rejects any message whose
  timestamp is more than 600 seconds away from its own clock.

## What it does not protect

!!! warning "Know the limits"
    - **Not a person's identity.** Everyone who holds the shared key can read and create
      messages for the conversation, and IRC can attribute them to any nickname.
    - `NOTICE` is not AEAD-protected. It keeps its existing settings.
    - `TOPIC` is not AEAD-protected. See below.
    - CTCP, including `/me` actions, and `CPRIVMSG` are not carried.
    - Key distribution is up to you. DH1080, aliases and legacy sections do **not** provision AEAD keys.

## Requirements

- Every participant needs software that implements FiSH AEAD v1, and must configure the
  **same** key.
- ReefCrypt must be loaded and intercepting a native IRC TCP or TLS connection.
- Everybody's clock must be within about 10 minutes of the others. Messages that are older
  or newer are rejected. Keep Windows time synchronised.

## Set up an AEAD conversation

An AEAD key is exactly 64 hexadecimal characters (a random 32-byte key). Use the command
for the **current network**, with the channel or nick as target.

=== "One person generates the key"

    ```text
    /FiSH.genaeadkey #channel
    ```

    ReefCrypt creates a random key, stores it, and shows it **once** in the active window
    (it is not logged). Copy it and give it to the others through a separate, secure channel.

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
    - Share it over a different, trusted channel than IRC.
    - Use a new key when the group changes or when a key may have been exposed.
    - An all-zero key is rejected.

## What you see

Incoming lines carry a mark:

| Mark | Meaning | Option |
| --- | --- | --- |
| `[AEAD]` | The message was authenticated and decrypted. Cannot be turned off. | `aead_mark` |
| `[UNAUTHENTICATED]` | In an AEAD conversation, this PRIVMSG or action was not an authenticated AEAD message: plain text, legacy ECB/CBC ciphertext (left encrypted), or an AEAD frame that failed authentication, freshness or replay checks (left encrypted). | `aead_unauthenticated_mark` |

To drop these unauthenticated messages instead of marking them, set `aead_drop_plaintext=1`.
Other CTCP requests, `NOTICE` and `TOPIC` are not affected. The default marks are shown;
change them in [blow.ini](../configuration/blow-ini.md). The normal crypt mark
(`mark_encrypted` and `mark_position`) does not apply to AEAD messages.

## What is refused instead of leaked

When you send to an AEAD target, ReefCrypt blocks anything it cannot protect. Nothing is sent
in plain text.

| You do this | What happens |
| --- | --- |
| `/me`, `/action` or `/describe` | Refused before mIRC shows it: `ReefCrypt AEAD: ... is not supported for <target>. The message was not sent.` |
| `CPRIVMSG` or other CTCP | Blocked. |
| Set a `TOPIC` | Dropped, unless the contact also has a legacy key with `encrypt_topic` on. Then it is sent with legacy encryption and a warning says that AEAD does not protect it. |
| Send a `NOTICE` | Sent according to your NOTICE settings, with a local warning that NOTICE is not AEAD-protected. |
| Send a message that is too long | Blocked. Nothing is truncated or split. |
| Send with an invalid key, or when the network cannot be matched | Blocked, with a local error. There is no automatic fallback. |

The plaintext prefix (`+p `) does not make a message plain on an AEAD target. Regular
messages to a configured AEAD target always use AEAD.

## Replay and tampering

- A frame that fails authentication stays unreadable, and does not change any replay state.
- The receiver keeps a sliding window of 64 counters per session. Duplicates and older
  counters are rejected.
- Receiver replay state is in memory. After you restart mIRC, a frame sealed within the last
  10 minutes could be accepted again.
- A frame that comes from your own session (for example reflected by a server or bouncer)
  is rejected.

## Nick changes and storage

NickTracker copies an AEAD key to a contact's new nick unless that nick already has one.
AEAD keys are stored per network, and always in the explicit network section such as
`[EFNet:#channel]`. New AEAD keys are stored as `+OK ` followed by the wrapped key, like
legacy keys, and raw 64-character entries are still read. Treat `blow.ini` and its backups
as secret.
