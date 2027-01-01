# FiSH AEAD v1

This specification defines an opt-in ChaCha20-Poly1305 format for IRC messages, actions (`/me`) and notices in private conversations and `#` or `&` channels, and for channel topics. It requires FiSH to be loaded and intercepting a native IRC TCP or TLS connection. It builds on the ECB/CBC compatibility work in [PR #83](https://github.com/flakes/mirc_fish_10/pull/83). This repository contains the implementation in `fish_10/src/aead.cpp` and its tests in `tests/`.

## Configuration and compatibility

- Keep existing ECB/CBC settings, wire formats, and defaults. A nonempty `aead_key` in the explicit network/contact section of `blow.ini` selects AEAD for that conversation. It is exactly 64 hexadecimal characters encoding an independently generated 32-byte random key. An all-zero key is rejected. `/FiSH.genaeadkey <target>` generates a key with the OpenSSL CSPRNG, stores it for the target on the current network, and displays it once locally for distribution. Use the same key across participants in one conversation and a different key for every other conversation. Provision it over a separate authenticated channel and rotate it when membership or trust changes.
- Targets containing a square bracket or tilde use a separate INI section whose target is hex-encoded. Reprovision these targets with the AEAD key command after upgrading from the initial v1 implementation. Old entries containing a tilde may represent multiple targets and block sending until a new exact key is configured. Remove the old ambiguous entry manually only after reviewing every affected target.
- AEAD keys are direct and network-scoped. Legacy aliases and DH1080 do not import or derive them. The mIRC script's NickTracker copies a contact's AEAD key to the contact's new nickname unless that nickname already has one. The mark that the key is verified is not copied (since 1.3). Removing the AEAD key restores the conversation's configured legacy behavior. FiSH stores new AEAD keys as `+OK ` followed by the key wrapped with the blow.ini key, like legacy keys, and still reads raw 64-character hexadecimal entries. With the built-in blow.ini key this is obfuscation only. Protect the INI and backups as they contain the AEAD key in recoverable form.
- For configured targets, regular outgoing `PRIVMSG` uses AEAD, including text beginning with the legacy plaintext prefix. Invalid keys, unavailable crypto, disabled outgoing encryption, a missing or mismatched network identity or target spelling for a known AEAD target, and failures to format or encrypt block the send and report a local error. There is no automatic fallback. CTCP requests other than `ACTION`, and `WALLCHOPS`, to these targets are blocked. `CPRIVMSG nick #channel :text`, which arrives as a `PRIVMSG`, is sealed in the same way; ReefCrypt before 1.3 blocks it. [Actions](#actions) are always sealed, and [notices](#notices) are sealed by default. ReefCrypt before 1.3 refuses actions and sends notices with their legacy settings. A new `TOPIC` is sealed or refused, see [Topics](#topics). Unless a legacy key encrypts it, ReefCrypt 1.1.2 to 1.2 refuses it, and 1.1.0 and 1.1.1 send it in plaintext.
- FiSH uses the mIRC-compatible normalized `NETWORK` value for lookup. A known AEAD target without a resolvable key on the current network is blocked even when its spelling matches another configured network or is an IRC case-equivalent. This prevents a server from using a changed `NETWORK` token to make a configured target leak plaintext. Use a distinct target or remove the AEAD configuration explicitly when intentionally sending in legacy mode to an identically named target elsewhere.
- A v1 receiver only opens v1 ciphertext in an AEAD-configured conversation. Unsupported versions, malformed frames, failed authentication, and replays remain opaque. ECB/CBC ciphertext for a regular `PRIVMSG` in an AEAD conversation remains opaque. FiSH prefixes every authenticated and decrypted line with a configurable mark (`aead_mark`, default `[AEAD]`) followed by a space. The mark cannot be disabled. In a conversation with an AEAD key, also one that belongs to another network or to an IRC case-equivalent spelling, every other incoming `PRIVMSG` or action, whether ordinary plaintext, legacy ciphertext, or a rejected frame, is prefixed with `aead_unauthenticated_mark` (default `[UNAUTHENTICATED]`), or dropped when `aead_drop_plaintext` is set and the key belongs to the current network. Every other incoming `NOTICE` gets the same mark, apart from the exceptions listed under [Notices](#notices), and is never dropped. The same holds for a [topic](#topics). This includes lines with extra spaces, a missing colon, or a sender without `user@host`, which IRC clients also display, see [Reading incoming lines](#reading-incoming-lines). CTCP requests other than `ACTION` and `SOUND` are not marked. Such text carries no authentication. A valid tag proves possession of the shared conversation key. Each holder can create a message attributed by IRC to any nickname, so AEAD establishes no individual identity.

## Wire encoding and cryptography

```text
"+FISH-AEAD1 " || base64url(header || ciphertext || tag)
header      = session_id || timestamp || counter   (30 bytes, 40 Base64url characters)
session_id  = 16 bytes
timestamp   = 6 bytes, unsigned, big-endian Unix time in seconds at sealing
counter     = 8 bytes, unsigned, big-endian
tag         = 16 bytes
```

Base64url uses the RFC 4648 URL-safe alphabet with zero unused bits, no padding, and no whitespace. Quoted strings below are ASCII without a terminating NUL.

- Traffic key: HKDF-SHA-256 extract-and-expand, 32-byte output, IKM equal to the conversation key, salt equal to the session ID, info equal to `"FiSH-AEAD1 traffic"`.
- Nonce: four zero bytes followed by the counter as encoded on the wire. AAD: `"+FISH-AEAD1 "` including its trailing space, followed by the raw 30-byte header (session ID, timestamp, and counter as encoded on the wire). The distinct conversation key binds scope. The wire format does not depend on nickname spelling, server prefixes, or IRCv3 tags.
- Plaintext: nonempty message bytes as supplied by the IRC client, preserving significant spaces. NUL, CR, and LF are invalid. CTCP-framed text is never sealed. Verify the full tag before releasing any plaintext to mIRC.
- The non-tag part of an IRC line has a 512-byte v1 budget including CRLF. The sender budgets the command, target, separator, wire marker, exact Base64url expansion, and CRLF, and reserves 128 bytes for the relay prefix. IRCv3 tags use their separate allowance. A sender splits a longer text into consecutive messages, each a complete and independent frame with its own counter, or blocks it entirely. It never truncates. The receiver does not reassemble the parts and shows each one as a message. The split should fall after a space, and must not fall inside a UTF-8 character or directly before a CTCP delimiter (0x01). All parts are sealed before the first is sent. ReefCrypt before 1.2.0 blocks instead of splitting. Multi-target messages that the existing socket layer can split are evaluated per recipient. A list that cannot be split is blocked if it contains an AEAD target.

## Actions

An action (`/me`) is an ordinary v1 `PRIVMSG` frame. Its plaintext starts with an invisible marker:

```text
action plaintext = 0x02 0x02 "* " || action text
```

- A receiver that knows this rule shows a message as an action if its plaintext starts with these four bytes, followed by at least one byte, and contains no 0x01. Any other plaintext is an ordinary message.
- Bold on and bold off print nothing, so ReefCrypt 1.1 and 1.2 show `[AEAD] * waves`. A CTCP `ACTION` inside or outside the frame would show them ciphertext, and outside the frame it would also tell the server that the line is an action.
- The sender accepts exactly `0x01 "ACTION " text 0x01` with a nonempty text without 0x01. A long text is split like a message, and every part gets the marker.
- A user can type the marker. The message is then shown as an action, which any holder of the key can send anyway.

## Notices

A `NOTICE` has its own frame:

```text
"+FISH-AEAD1N " || base64url(header || ciphertext || tag)
```

Everything is as for `PRIVMSG`, except that the HKDF info is `"FiSH-AEAD1 notice"` and that the AAD starts with `"+FISH-AEAD1N "`. The session and counter are those that the sender uses for `PRIVMSG` under the same key, and the receiver keeps one replay window for both. A receiver opens `+FISH-AEAD1N` only in a `NOTICE` and `+FISH-AEAD1` only in a `PRIVMSG`, so a server cannot turn one into the other.

ReefCrypt 1.3 applies these rules, in this order, to a `NOTICE` for an AEAD target:

1. Key exchange lines are public and pass unchanged: a token `DHAEAD1_*` or `DHAEAD2_*` in uppercase letters, one space and only Base64url characters; `+FISH-AEAD1K`, one space and only Base64url characters (see [Sharing a channel key](#sharing-a-channel-key)); or one of the [DH1080 notices](dh1080.md#notices), with a public key of 177 to 181 characters. Other text is not exempt, even if it starts with such a word.
2. Text that starts with 0x01 is a CTCP reply. It is not encrypted, because the other client has to parse it. A local warning is shown.
3. If the target also has a legacy key and `encrypt_notice` is 1, the notice is encrypted with the legacy key, with a local warning. A notice that the legacy settings would send in plaintext, for example because of the plaintext prefix, is sealed instead.
4. Everything else is sealed. If that fails, the notice is dropped with a local error.

With `aead_notice=0`, notices follow the legacy settings, as before 1.3.

A target list that the socket layer cannot split is blocked if it contains an AEAD target. `WALLCHOPS`, `WALLHOPS` and `WALLVOICES` to an AEAD target are blocked. The rules above also apply to `CNOTICE nick #channel :text`. Other forms of `CPRIVMSG` and `CNOTICE`, without a channel that starts with `#` or `&` or without the colon, are blocked, because a part of the text could be sent in their place. `CNOTICE` is the command which mIRC uses by itself for `/notice` and for key exchanges when it is an operator on a server that offers it.

On receipt, a line for more than 20 targets always counts as one of an AEAD conversation, because its names are not looked up. A notice in an AEAD conversation that is not an authenticated frame gets `aead_unauthenticated_mark`, except the lines of rules 1 and 2. Legacy ciphertext is first decrypted as usual.

ReefCrypt 1.1 and 1.2 show `+FISH-AEAD1N ...` as ciphertext. The sender is told so the first time for each contact and connection.

## Topics

A topic is read by people who join days later, so it has no freshness window, and it needs no session or counter:

```text
"+FISH-AEAD1T " || base64url(topic_header || ciphertext || tag)
topic_header = salt || timestamp   (22 bytes)
salt         = 16 random bytes, new for every topic
timestamp    = 6 bytes, as in the header of a message
```

- Traffic key: HKDF-SHA-256 as for messages, with the salt of the topic and info equal to `"FiSH-AEAD1 topic"`. Nonce: 12 zero bytes, because each traffic key seals one topic. AAD: `"+FISH-AEAD1T "` followed by the raw 22-byte header.
- Plaintext: as for messages, and it must not contain 0x01.
- A sender without a representable clock or a working CSPRNG does not seal. Two topics under one key share a salt with a probability of at most `q(q-1)/2^129` for `q` topics.

**Setting.** A topic is never split. Its frame must fit in the `TOPICLEN` that the server announced, if any, and in the 512-byte line with the 128-byte reserve. For a frame of `n` bytes, the text has at most `floor((n - 13) * 3 / 4) - 38` bytes. A longer topic is refused with a local error. If the channel also has a legacy key and `encrypt_topic` is 1, the topic is encrypted with the legacy key, with a local warning. A topic that the legacy settings would send in plaintext, for example because of the plaintext prefix, is sealed instead. `TOPIC` without text (asking) and with an empty text (clearing) passes unchanged. `SATOPIC`, a list of channels and text of several words without a colon are refused.

People edit the topic that they see, so the sender removes one leading mark with exactly the format below, or one leading `aead_unauthenticated_mark`, and refuses a topic that has nothing after it.

**Reading.** A receiver opens a frame in `TOPIC` and in the numeric 332, only if it is the whole text, and only as a topic. The sender's own topic comes back from the server and opens too. In 322 (`/list`) it stays ciphertext: a channel list is not a conversation, and a mark there could not be trusted. An opened topic always shows its authenticated date in local time, inside the final `]` of `aead_mark` or after a mark without one:

| Situation | Shown as |
| --- | --- |
| Opens | `[AEAD 2026-12-22 14:03] text` |
| Older than the newest topic already opened under this key in this process, or a live `TOPIC` more than 600 seconds old | `[AEAD OLD TOPIC 2026-12-01 09:12] text` |
| More than 600 seconds in the future. It does not count as the newest topic. | `[AEAD WRONG DATE 2027-03-04 05:06] text` |
| Anything else in a channel with an AEAD key on this network | `[UNAUTHENTICATED] text`. Legacy ciphertext is first decrypted as usual. |

A date that the system cannot represent is shown as `0000-00-00 00:00`. Clients display a topic line with extra spaces, a missing colon or source, and a numeric such as `0332`, so a receiver has to recognize these too.

**What this does not protect.** The server, or anybody who may set the topic, can put back any topic that was ever set under the current key. They can claim that somebody else set it, hide the current topic, or clear it. The frame does not name the channel, so a topic also opens in another channel with the same key. Only the date shows that a topic is old. The `OLD TOPIC` mark needs a newer topic that this process has already seen, so after a restart only the date remains. A new conversation key makes all old topics unreadable.

ReefCrypt 1.1 and 1.2 show `+FISH-AEAD1T ...` as the topic.

## Sharing a channel key

ReefCrypt 1.3 and later can send the conversation key of a channel to a contact. This uses a `NOTICE` to that nick with a frame of its own, so that a client that does not know it shows ciphertext and never the key:

```text
"+FISH-AEAD1K " || base64url(header || ciphertext || tag)
```

Everything is as for `NOTICE`, except that the HKDF info is `"FiSH-AEAD1 key share"`, that the AAD starts with `"+FISH-AEAD1K "`, and that the plaintext is binary. The conversation key is the one of the **private** conversation with the nick. Session, counter and replay window are shared with the other frames of that key. The plaintext is one of:

```text
OFFER    = 0x01 || 0x01 || share_id (8) || channel key (32) || n (1) || channel name (n)
ACCEPTED = 0x01 || 0x02 || share_id (8)
DECLINED = 0x01 || 0x03 || share_id (8)
```

The first byte is the version and the second one the type. `share_id` is random for each offer. There are no other lengths, and trailing bytes are an error. The channel name has 1 to 128 bytes, starts with `#` or `&`, is valid UTF-8, and has no comma, colon, space of any kind, control, invisible, direction or private use character. It also must not have the form of a status target: `&`, then any of `~&@%+!`, then `#`, `&`, `+` or `!`, such as `&#chan` or `&@#chan`. A receiver MUST refuse any other name, in particular a nick, and a name for which it would store the key under another one, and a channel key of 32 zero bytes. It MUST NOT show the plaintext or pass it to a script.

Both sides:

- MUST have marked the key of the private conversation as verified, after comparing its code.
- MUST refuse if that key is also stored for a channel or for another network. A frame names neither its sender nor its network, so it would not show who made it or where. Other nicks of the same network may have the key, because it follows nick changes. The confirmation then has to be for exactly the nick that sends or receives, since the server can invent a nick change.
- MUST NOT send or accept anything on a connection where they cannot encrypt, or while their keys are locked.

A receiver:

- Stores nothing without the consent of the user. The question names the contact, the channel, the network and the 12-digit code of the channel key, and says if a key gets replaced. It SHOULD warn about a name that is not plain ASCII. The answer applies only to the key with this code. A newer offer of the same contact for the same channel takes the place of the old one and needs a new answer.
- Stores the key only if the channel still has the key, or none, that the question was about, and the private key is still the same and verified.
- Refuses an offer that is older than the newest one it has opened under the same private key, by timestamp, or by counter within one session. The server could otherwise deliver a held back offer of an old key last.
- Refuses an offer with a timestamp before its own start. Its replay windows and its own sessions of an earlier run are forgotten, and the freshness window alone would allow a replay for 10 minutes.
- Wipes an offer after 10 minutes, when the contact changes nick, on a disconnect and when the keys are locked.
- Answers `ACCEPTED` without a question if the channel already has this key.

A sender accepts an answer once, on the same connection, and only under the private key that sealed the offer. Vectors are [below](#reference-vector).

## Reading incoming lines

A client displays more than well-formed lines, and a line that the receiver does not recognize would appear without a mark. mIRC 7.86 displays `PRIVMSG` and `NOTICE` lines in all of these forms, so a receiver has to read them like the normal form:

- spaces in front of the line, several spaces between words, and any case of the command;
- tags followed by several spaces;
- text without a colon;
- `NOTICE` without a source, shown as a notice from the server, and `NOTICE` without a target, shown as a private notice;
- a CR anywhere in the line, which mIRC removes, and a NUL, after which it ignores the rest of the line;
- a line that ends with LF only, or that is longer than 512 bytes (ReefCrypt discards a line without an end after 1 MiB, with a local message);
- private messages to `+nick`, `@nick`, or a list that contains the nick;
- CTCP `ACTION` in any case, and CTCP `SOUND file text`, which mIRC shows as the action `text`. ReefCrypt shows the latter as the action `[UNAUTHENTICATED] file text` and no sound is played.

## Session and replay rules

Sending state is kept separately for each conversation key. The first message a process sends under a conversation key creates a new 128-bit CSPRNG session ID for that key, with a counter starting at zero. Different conversations and networks therefore never share a session ID, so the session ID does not link a user across conversations. The timestamp is the sender's clock when the counter is reserved. A sender without a representable clock (before 1970 or at or beyond 2^48 seconds) does not seal. Allocation is serialized and values are consumed before sealing, even if the send later fails. Reconnects in a running process retain the session and counter. A restart creates new state. At exhaustion, sending under that key stops until fresh process state is created. RNG failures block encryption. Cloning or restoring an already running process can duplicate its live state. Rotate the conversation key before using a restored live snapshot.

For `q` independently generated sessions under the same conversation key, the probability of a repeated session ID is at most `q(q-1)/2^129`. Rotate before `2^32` such sessions under one key, which bounds that probability below `2^-65`. This bound assumes a functioning CSPRNG and fresh session generation.

A receiver rejects any frame whose session ID equals one of its own sending sessions, under any key. Session IDs are random and private to their sender, so such a frame can only be one of the receiver's own messages reflected back by a server, bouncer, or other relay. The AAD does not name a sender or direction. Rejecting own sessions is what prevents a relay from presenting a user's own message as a reply from another participant.

After authentication, the receiver tracks each session under a conversation key in a 64-counter sliding window. It accepts unseen counters within the window and rejects duplicates and older counters. Replay state is kept separately for each conversation key, with at most 256 sessions per key. At capacity, a new session evicts the least recently used session of the same key instead of being refused, so one conversation cannot exhaust the replay state of another, and a participant cannot block new senders. A session whose newest accepted timestamp has left the freshness window is forgotten, because all of its frames are then stale. The receiver remembers the newest timestamp of every session it evicted for a key, and rejects a frame from a session it does not track unless its timestamp is strictly newer. Frames of an evicted session therefore cannot be accepted again. While a key is at capacity, a new session whose first frame is not newer than the evicted sessions is rejected; this only happens after a holder of the key has created hundreds of fresh sessions. Unauthenticated packets do not allocate or advance replay state. Receiver replay state is in memory and resets on process restart.

A receiver rejects any frame whose timestamp differs from its own clock by more than 600 seconds in either direction. It checks this before decryption and again relies on the tag for the timestamp's authenticity. Frames recorded in an earlier session become unacceptable once they leave this window, so a restarted receiver can be made to accept a replay only of frames sealed within the last 10 minutes. Participants need clocks within about 10 minutes of each other, minus IRC delivery delay. A sender or receiver whose clock is off by more than that has its messages rejected as stale, which fails closed. Bouncer playback of older messages also stays opaque, unless [`aead_show_old`](#old-messages) is set. Keep system time synchronized, for example with Windows Time.

### Old messages

A bouncer plays back messages that have left the freshness window. With `aead_show_old=1` (default 0), a receiver shows a `PRIVMSG` or `NOTICE` frame whose timestamp is more than 600 seconds older than its clock, if the frame authenticates and does not come from one of its own sessions:

```text
<Bob> [AEAD OLD 2026-12-21 23:14] text
```

- It never gets the normal mark. The date is the authenticated timestamp in local time. An old action is shown as an action with the same mark.
- Opening it neither reads nor changes the replay windows, so it is shown every time it arrives. Frames inside the freshness window follow the rules above without exception. Frames from the future stay opaque.
- The trade-off is that the server can show any recorded message again, as often as it likes. A reader may overlook the date, which is why the option is off by default.
- The time tag of a bouncer or server (`server-time`) is not authenticated and is never used. A frame with other text in front, such as a timestamp from a bouncer, stays opaque.

## Reference vector

All binary values below are hex. The plaintext bytes spell `FiSH AEAD v1`. A receiver accepts this vector only with its clock within the freshness window of the timestamp. The values were computed with OpenSSL and cross-checked with the Python `cryptography` package.

```text
conversation key  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
session ID        000102030405060708090a0b0c0d0e0f
timestamp         00006955b900 (1767225600, 2026-01-01T00:00:00Z)
counter           000000000000002a
header            000102030405060708090a0b0c0d0e0f00006955b900000000000000002a
traffic key       2e9cf2e06ce23001585cfd2e758eb09d3fac57b34b137bbf0e1c5a6314ecdd45
nonce             00000000000000000000002a
AAD               2b464953482d414541443120000102030405060708090a0b0c0d0e0f00006955b900000000000000002a
plaintext         466953482041454144207631
ciphertext        221f9345955182bb82ec7c1d
tag               333f8f0e475ec96db40600b32f9cd7f2
wire              +FISH-AEAD1 AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqIh-TRZVRgruC7HwdMz-PDkdeyW20BgCzL5zX8g
```

The same key, session, timestamp and counter give these frames for the action `waves` and for a notice with the text `FiSH AEAD v1`:

```text
action plaintext    02022a207761766573
action wire         +FISH-AEAD1 AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqZnTqLcJxsZ-1Q39ROqr_aYypboMoAz74IA
notice traffic key  a47917316bfa9ca3d323d2fed26c20b470f279ad29295c3dc5d89502eac2ee69
notice wire         +FISH-AEAD1N AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqtJVX4CW1lTYzNjOTHsQFXwPnb8fl_hhNz2VqOw
```

The topic `FiSH AEAD v1` with the session ID as salt and the same key and timestamp:

```text
topic traffic key   0ea3edca700935a6f90b3d1e0474343a6b8c8d0c53677d2dd940c6da63d8a479
topic wire          +FISH-AEAD1T AAECAwQFBgcICQoLDA0ODwAAaVW5AMYz2rVPnsQgYx7Z5NgZXzpuQKVo1NFPa9phw0w
```

An offer of the channel key `20 21 ... 3f` for `#reefcrypt` with the share ID `a0 ... a7`, and with the counter 43, the answer:

```text
key share traffic key  2e9fa0cdff89e8b18c0a600ab6d59996a7eeeab2a0ad3dee45117d88feb39409
offer plaintext        0101a0a1a2a3a4a5a6a7202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0a23726565666372797074
offer wire             +FISH-AEAD1K AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqTMBlyHJwPYFhfduXRVBymWhTOrvxWn4zkTM68-eZU_dvhcDpEtw6_Ev3GgdA-QS-12rzvQXY_Y8B4mnthv2IFobZi4xk
accepted plaintext     0102a0a1a2a3a4a5a6a7
accepted wire          +FISH-AEAD1K AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAArO1G0FMi1-89RRCgSBYfVolQyp7Xt52hnVKU
code of the channel    419 321 591 930
```

## Implementation acceptance

- Verify RFC 8439 §2.8.2 and the FiSH vector using independent implementations. Run deterministic crypto tests in Win32 CI.
- Verify parallel sending, fresh process sessions, multiple channel senders, counter exhaustion and RNG failure behavior, valid out-of-order delivery, replay, and rejection without state advancement after authentication failure.
- Verify wrong keys, malformed or truncated frames, altered header/ciphertext/tag, newline and NUL rejection, and line budgets at the boundary. Verify no cleartext or downgrade on a blocked send.
- Run mIRC Win32 loopback tests with AEAD and legacy ECB/CBC conversations, including mixed-mode handling and packet capture to confirm what is emitted. Cover plain IRC and verified TLS where available.

## References

- [Nir and Langley, RFC 8439, June 2018](https://www.rfc-editor.org/rfc/rfc8439#section-2.8)
- [Krawczyk and Eronen, RFC 5869, May 2010](https://www.rfc-editor.org/rfc/rfc5869)
- [Josefsson, RFC 4648, October 2006](https://www.rfc-editor.org/rfc/rfc4648#section-5)
- [Kalt, RFC 2812, April 2000](https://www.rfc-editor.org/rfc/rfc2812#section-2.3) and [IRCv3 Message Tags size limit](https://ircv3.net/specs/extensions/message-tags#size-limit)
- [OpenSSL 3.5 EVP ChaCha20-Poly1305](https://docs.openssl.org/3.5/man3/EVP_chacha20/)
