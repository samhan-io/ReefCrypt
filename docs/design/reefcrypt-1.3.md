# ReefCrypt 1.3 security design

Status: section 1 (`/me`, `NOTICE` and `TOPIC`) and section 5 (`aead_show_old`) are implemented and specified in [AEAD v1](../fish-aead-v1.md). Section 3 (sharing a channel key) is implemented, see [Share a channel key](../usage/sharing-keys.md) and its part *Changes in the implementation*. The master password of section 4 is implemented, see [Master password](../usage/master-password.md) and its part with the same name. The hybrid exchange of section 2 is implemented and specified in [key exchange v2](../fish-aead-keyx-v2.md). The design covers five features: AEAD for `/me`, `NOTICE` and `TOPIC`, a hybrid post-quantum key exchange, sharing a channel key, a master password for `blow.ini`, and old messages replayed by bouncers.

MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Quoted strings are ASCII without a terminating NUL. `||` is concatenation. Binary values are hex. `b64u` is the unpadded Base64url with zero unused bits that AEAD v1 uses. File and line references are to commit 576e771.

## Summary of choices

| Feature | Choice |
| --- | --- |
| `/me` | A normal, unchanged AEAD v1 `PRIVMSG` frame. Its text starts with an invisible marker and `* `. ReefCrypt 1.1 and 1.2 show it as readable text, 1.3 as an action. |
| `NOTICE` | A new frame `+FISH-AEAD1N`, with the v1 header, freshness and replay rules. |
| `TOPIC` | A new frame `+FISH-AEAD1T`, always shown with its authenticated date. It has no freshness check on join, and an old topic can be served again. |
| Post-quantum | X25519 and ML-KEM-768 together. The offer is hidden in the exchange ID of the unchanged `DHAEAD1_INIT`, so 1.2 peers answer as before. The initiator's X25519 key stays committed until the very end, which preserves the strength of the 12-digit code. |
| Channel key | Sent in a separate encrypted `NOTICE` frame, `+FISH-AEAD1K`, never as message text. Both sides need a verified private key, and the receiver must accept. |
| Master password | Argon2id, a random data key, and each stored key sealed separately. The password is typed in a dialog of the DLL and never enters mIRC scripting. |
| Bouncers | No change by default. An opt-in option shows authenticated but old messages with their date. |

## Rules that apply to everything

1. ECB, CBC, DH1080, AEAD v1 messages and `DHAEAD1_*` keep their wire formats. The committed fixtures in `tests/compat` MUST pass unchanged.
2. If something fails while sending to an AEAD target, the line is dropped with a local error, as `DropAeadMessage` does today (`fish-main.cpp:93-98`). There is no fallback to a weaker mode.
3. No secret passes through a mIRC variable, a `$dll` result or an `/echo`. The existing `/FiSH.genaeadkey` display is the only exception.
4. No `$dll` result is longer than 900 bytes, the lower limit the DLL assumes (`mircdll.h`, `MIRC_PARAM_DATA_LENGTH_LOW`).
5. Names that come from the network (channels, nicks) MUST NOT be put in a `.timer` command, because mIRC evaluates timer commands a second time. Timers get a hash-table index or a hash instead.

### OpenSSL versions

`fish_10.dll` imports `libcrypto-3.dll` (`fish_10.vcxproj:103`). mIRC has loaded a DLL of that name before ReefCrypt starts (`inject-main.cpp:444-462`), so ReefCrypt uses mIRC's copy, whatever its 3.x version. The bundled version is 3.5.9 (`scripts/bootstrap-openssl.ps1:3`).

| Primitive | Needs | On an older 3.x |
| --- | --- | --- |
| X25519, HKDF, ChaCha20-Poly1305 | 3.0 | Works. |
| Argon2id | 3.2 | A master password cannot be set. If one is already set, the keys stay locked. |
| ML-KEM-768 | 3.5 | The exchange uses X25519 only, and ReefCrypt says so when it starts. |

- Availability MUST be tested at run time, once, with `EVP_KEM_fetch("ML-KEM-768")` and `EVP_KDF_fetch("ARGON2ID")`, never from the version number.
- The DLL MUST NOT import a function added after OpenSSL 3.0. Otherwise Windows refuses to load it with an older copy, and nothing is encrypted at all. The EVP functions needed here all exist in 3.0. A test checks the import table.
- `/fishdebug` shows `OpenSSL_version` and both results.

## 1. AEAD for /me, NOTICE and TOPIC

### What releases 1.0 to 1.2 do

Release 1.0.0 has no AEAD, so none of this applies to it. The lines below are in 1.2.0. The receive check is the same in the tags v1.1.0 to v1.1.3.

| Incoming line | 1.1.0 to 1.2.0 with the AEAD key |
| --- | --- |
| `PRIVMSG` whose decrypted text starts with 0x01 | **Rejected.** `Open` succeeds, but the condition `l_plaintext.front() != 0x01` fails (`fish-main.cpp:441-443`). The user sees `[UNAUTHENTICATED] +FISH-AEAD1 ...`, or nothing with `aead_drop_plaintext=1` (`fish-main.cpp:458-475`). |
| `PRIVMSG :\x01ACTION +FISH-AEAD1 ...\x01` | Not recognised as a frame, because the text does not start with the marker (`fish-main.cpp:434`). Shown as an action with `[UNAUTHENTICATED]` and the ciphertext. |
| `NOTICE` with an AEAD frame | Never decrypted: AEAD is only opened for `PRIVMSG` (`fish-main.cpp:427`). The line leaves unchanged at `fish-main.cpp:491-492`, so mIRC shows the ciphertext. |
| `TOPIC`, 332 or 322 with an AEAD frame | The same: the ciphertext is shown. |

So `\x01ACTION ...\x01` **cannot** travel inside a v1 frame and be readable by 1.1 and 1.2.

Outgoing today: `/me` is refused by the script (`fish_10.mrc:657-660,686-694`) and by the DLL (`fish-main.cpp:719-721`). `NOTICE` gets a warning and goes out with its legacy settings, which means **in plaintext** by default (`fish-main.cpp:653-680,839-840`). `CNOTICE` goes out the same way, without the warning (`fish-main.cpp:645-646`). A topic is refused unless a legacy key with `encrypt_topic` encrypts it (`fish-main.cpp:591-626`).

### ACTION

```text
action plaintext = 0x02 0x02 "* " || action text
```

- It is sealed as a normal v1 `PRIVMSG` frame. Marker, header, keys and replay rules do not change.
- 1.1 and 1.2 show `<Alice> [AEAD] * waves`. Bold on and bold off print nothing.
- A 1.3 receiver that opens a v1 `PRIVMSG` frame whose text starts with these four bytes, followed by at least one byte and no 0x01, gives mIRC `\x01ACTION [AEAD] waves\x01`. Anything else is an ordinary message.
- A user can type the same four bytes. Their message is then shown as an action. This is harmless: any holder of the key can send actions anyway.
- Sending: the DLL accepts exactly `\x01ACTION ` text `\x01`, with nonempty text without 0x01. It splits long text with `SplitPlaintext`, with the capacity reduced by 4, and puts the four bytes in front of every part. A line needing more than four messages is blocked, like messages today.
- Every other CTCP to an AEAD target stays blocked.
- `encrypt_action` is ignored for AEAD targets. An action to one is always sealed.

Rejected: a new marker for actions (1.1 and 1.2 would show ciphertext for no gain), and `\x01ACTION` outside the frame (it also tells the server that the line is an action).

### NOTICE

```text
"+FISH-AEAD1N " || b64u(header || ciphertext || tag)
```

Everything is as in AEAD v1 (session, timestamp, counter, nonce, tag), except:

- the HKDF info is `"FiSH-AEAD1 notice"`;
- the AAD starts with `"+FISH-AEAD1N "`.

The counter comes from the **same** sending session as `PRIVMSG` for that key, and the receiver uses the same replay window, so there is one state per key. A server cannot turn a notice into a message or back: the marker is authenticated, and a receiver opens `+FISH-AEAD1N` only in a `NOTICE` and `+FISH-AEAD1` only in a `PRIVMSG`. This matters because scripts and bots react differently to the two.

Sending a `NOTICE` to a target with an AEAD key, in this order:

1. Key exchange and key sharing lines pass unencrypted. The text must be a token `DHAEAD1_*` or `DHAEAD2_*`, one space and only Base64url, or `+FISH-AEAD1K ` and only Base64url, or start with `DH1080_`. Today any text starting with `DHAEAD1_` passes (`fish-main.cpp:660`); requiring the full shape stops a typed sentence from slipping through.
2. CTCP replies (text starting with 0x01) are sent as today, unencrypted. mIRC generates them, and the other client must be able to parse them. The local warning stays.
3. If the contact also has a legacy key and `encrypt_notice=1`, the legacy encryption stays in use, with today's warning. This is an existing setup that 1.0 to 1.2 peers can read (scenario S12).
4. Otherwise the notice is sealed. If that fails, it is dropped.

A target list containing an AEAD target is blocked, as for `PRIVMSG`. `CNOTICE` and `CPRIVMSG` of a channel operator are sealed like `NOTICE` and `PRIVMSG` (since 1.3.0-rc2; rc1 blocked them). The implementer MUST check what mIRC's `/onotice` sends on servers with `WALLCHOPS`, and block that form for AEAD channels too.

**Transition.** A 1.1 or 1.2 peer sees `-Alice- +FISH-AEAD1N AAEC...` where it used to see plaintext. The first time per contact and connection, the sender sees: `ReefCrypt AEAD: NOTICE to Bob is now encrypted. Bob needs ReefCrypt 1.3 to read it.` The option `aead_notice=0` restores the 1.2 behaviour.

### TOPIC

A topic is read by people who join days later, so a freshness window cannot apply. It needs no counter either, which leaves more room for text:

```text
"+FISH-AEAD1T " || b64u(topic_header || ciphertext || tag)
topic_header = salt || timestamp            (22 bytes)
salt         = 16 random bytes, new for every topic
timestamp    = 6 bytes, as in AEAD v1
traffic key  = HKDF-SHA-256(IKM = conversation key, salt = salt, info = "FiSH-AEAD1 topic", L = 32)
nonce        = 12 zero bytes (each traffic key seals exactly one topic)
AAD          = "+FISH-AEAD1T " || topic_header
```

Plaintext rules are those of v1 (no NUL, CR or LF), and it must not contain 0x01. The setter's own topic comes back from the server and MUST open, so there is no own-session check.

**Reading.** ReefCrypt opens the frame in `TOPIC` and in 332, only when it is the whole text. In 322 (`/list`) it stays ciphertext: a channel list is not a conversation, and a mark there could not be trusted.

| Situation | Shown as |
| --- | --- |
| Opens | `[AEAD 2026-12-22 14:03] text` (local time, from the authenticated timestamp) |
| Opens, but is older than the newest topic already opened under this key in this process | `[AEAD OLD TOPIC 2026-12-01 09:12] text` |
| Live `TOPIC` line whose timestamp is more than 600 seconds old | `[AEAD OLD TOPIC ...]` |
| Timestamp more than 600 seconds in the future | `[AEAD WRONG DATE ...]`, and it does not count as the newest |
| Anything else in a channel with an AEAD key on this network | `[UNAUTHENTICATED] ...`. Legacy ciphertext is still decrypted as today, then marked. |

`[AEAD` is the configured `aead_mark`, with the date placed before a final `]` or after the mark if it does not end with one.

The last row is new, and it is needed. Once authenticated topics carry a mark, a plaintext topic `[AEAD 2026-12-22 14:03] ...` set by anybody could imitate it. For the same reason a plaintext or legacy `NOTICE` in an AEAD conversation gets `[UNAUTHENTICATED]`, except the lines of rules 1 and 2 above. `aead_drop_plaintext` still concerns only `PRIVMSG`.

**Remaining replay risk.** The server, or a channel operator, can put back any topic that was ever set under the current key. It can claim that somebody else set it, hide the current topic, or clear it. AEAD cannot prevent this. The date shows the reader that the topic is old, and the `OLD TOPIC` mark appears if this mIRC has already seen a newer one. After a restart only the date remains. A new channel key makes all old topics unreadable. The documentation must say this.

**Setting.**

- With a legacy key and `encrypt_topic=1`, today's behaviour stays, with its warning. Otherwise the topic is sealed. In 1.2 it was refused, so no working setup changes.
- A topic is never split. The limit is the smaller of `TOPICLEN` and the 512-byte line with the 128-byte reserve. The DLL reads `TOPICLEN=` from 005 per connection. Today it reads only `NETWORK=` (`fish-main.cpp:172-201`), and the two may be on different 005 lines. Capacity is `floor((TOPICLEN - 13) * 3 / 4) - 38` bytes:

| `TOPICLEN` | 160 | 200 | 300 | 307 | 390 |
| --- | --- | --- | --- | --- | --- |
| Bytes of text | 72 | 102 | 177 | 182 | 244 |

- A longer topic is refused: `topic not sent: 95 bytes, but only 72 fit on this server.` If the server sent no `TOPICLEN`, only the line limit applies. If the server then cuts the topic, it cannot be authenticated, and the setter sees that at once in the echoed line.
- People edit the topic they see, including the mark. The sender removes one leading mark if it has exactly the format above, so the mark does not pile up.
- `TOPIC #chan` (asking) and `TOPIC #chan :` (clearing) pass, as today (`fish-main.cpp:597-606`).
- If the network does not match the key, the topic is refused, as for messages.

**Transition.** 1.1 and 1.2 show the ciphertext as the topic. It reveals nothing, but those users cannot read it.

### Configuration

| `[FiSH]` option | Default | Meaning |
| --- | --- | --- |
| `aead_notice` | 1 | Seal `NOTICE` to AEAD targets. With 0, `NOTICE` behaves as in 1.2. |

Topics and actions need no option.

### Code

- `aead.h`: an `enum class Kind { Message, Notice, KeyShare }` with a marker and an HKDF info per kind, used by `Seal`, `Open`, `DeriveTrafficKey` and `InitCipher`. The existing two-argument-key calls stay as wrappers for `Message`. New `SealTopic`, `OpenTopic` (which also returns the timestamp) and `TopicCapacity`.
- `fish-main.cpp`: the incoming quick exit (lines 203-207) and the type check (line 279) must also let `NOTICE`, `TOPIC` and 332 through.
- `fish_10.mrc`: `fish10.aead.ctcp` and its use in `on INPUT` go away.

### Test vectors

Conversation key, session ID or salt, timestamp and counter are those of the AEAD v1 reference vector.

```text
ACTION "waves"
plaintext    02022a207761766573
wire         +FISH-AEAD1 AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqZnTqLcJxsZ-1Q39ROqr_aYypboMoAz74IA

NOTICE "FiSH AEAD v1"
traffic key  a47917316bfa9ca3d323d2fed26c20b470f279ad29295c3dc5d89502eac2ee69
wire         +FISH-AEAD1N AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqtJVX4CW1lTYzNjOTHsQFXwPnb8fl_hhNz2VqOw

TOPIC "FiSH AEAD v1"
traffic key  0ea3edca700935a6f90b3d1e0474343a6b8c8d0c53677d2dd940c6da63d8a479
wire         +FISH-AEAD1T AAECAwQFBgcICQoLDA0ODwAAaVW5AMYz2rVPnsQgYx7Z5NgZXzpuQKVo1NFPa9phw0w
```

## 2. Hybrid post-quantum key exchange

### Goal

Somebody who records an exchange today and has a quantum computer later could break X25519 and read the conversation. Combining X25519 with ML-KEM-768 prevents that unless both are broken. The code comparison protects against an active attacker, exactly as before.

### Why the message order matters

The strength of the 12-digit code rests on one rule: nobody may choose a value after learning everything else that goes into the code. Otherwise an attacker in the middle tries about 2^40 values offline until both users see the same code.

ML-KEM makes this easy to break by accident, because whoever encapsulates chooses fresh randomness after seeing the other side's key. The obvious extension of the 1.2 exchange, with an ML-KEM key in `REVEAL` or `REPLY` and a ciphertext in the next message, lets the attacker search through ciphertexts. It is therefore insecure.

The design keeps the initiator's X25519 key, already committed in `INIT`, hidden until every other value is fixed.

```text
Initiator I                                              Responder R
INIT: sid (marked), commit to X_I
          -- DHAEAD1_INIT  {sid, commit} ------------------->
          <- DHAEAD2_REPLY {sid, X_R} -----------------------
generate the ML-KEM key pair (ek, dk)
          -- DHAEAD2_EK    {sid, ref, i, part of ek} x 6 ---->
                                                         (ct, s_kem) = Encaps(ek)
          <- DHAEAD2_CT    {sid, ref, i, part of ct} x 6 ----
s_kem = Decaps(dk, ct); s_x, TH, K, mac_I
          -- DHAEAD2_REVEAL {sid, ref, X_I, mac_I} --------->
                                                         check commit, compute K, check mac_I,
                                                         install K
          <- DHAEAD2_CONFIRM {sid, mac_R} -------------------
check mac_R, install K
both show the code of K
```

- **Attacker as responder towards I:** must fix `X_R` and `ct` before seeing `X_I`. `K` depends on `X_I`, both directly and through the shared secret.
- **Attacker as initiator towards R:** has committed to `X_I` before seeing `X_R`. It can still choose `ek`, but R's encapsulation adds fresh randomness afterwards, and then only the committed `X_I` can be revealed.

In both cases the code is unpredictable at the last moment the attacker can choose anything. The chance of a match stays about 2^-40 per visible attempt.

### Offer and compatibility

`DHAEAD1_INIT` does not change. When hybrid is possible, the initiator builds the exchange ID like this:

```text
sid = r || first 8 bytes of SHA-256("FiSH-AEAD-KX hybrid offer" || r)       r = 8 random bytes
```

A 1.2 client treats `sid` as 16 opaque bytes (`aead_keyx.cpp:738-745`) and answers with `DHAEAD1_REPLY`. A 1.3 client recognises the offer and answers with `DHAEAD2_REPLY`. An ordinary random `sid` looks like an offer with probability 2^-64. The exchange ID only has to be unique among a few running exchanges. Freshness comes from the ephemeral keys, so 64 random bits are enough.

| Initiator | Responder | Exchange |
| --- | --- | --- |
| 1.3 | 1.3 | Hybrid |
| 1.3 | 1.2, or 1.3 without ML-KEM | X25519 (`DHAEAD1_*`), and the initiator is told |
| 1.2, or 1.3 without ML-KEM | 1.3 | X25519, and the responder is told |
| 1.3 | 1.1 or older | No answer, timeout, as in 1.2 |

Both users always see one of:

```text
Key exchange used: X25519 + ML-KEM-768 (post-quantum).
Key exchange used: X25519 only. Bob's client did not offer the post-quantum exchange.
Key exchange used: X25519 only. The OpenSSL library loaded by mIRC (3.4.1) has no ML-KEM.
```

The first line says "exchange" on purpose: it describes the exchange, not the client of the other person.

**Removing the offer.**

- The attacker changes `sid` so that R does not see the offer: the commitment covers `sid`, so R's check of `REVEAL` fails. Nothing is installed.
- The attacker turns `DHAEAD2_REPLY` into `DHAEAD1_REPLY`: I continues with X25519, but R is waiting for `DHAEAD2_EK` and receives `DHAEAD1_REVEAL`. R aborts and reports that the post-quantum offer may have been removed on the way, or another client answered.
- The attacker runs two complete exchanges, one with each user: both get a key, but the codes differ. Only comparing the code detects this.

There is no automatic second attempt with X25519 after a failed hybrid exchange.

Rejected: a new `DHAEAD2_INIT` with fallback after a timeout. It adds a long wait with every 1.2 peer, shows them an unknown notice, and dropping one line would cause the downgrade.

### Wire format

Transport rules are those of [the 1.2 exchange](../fish-aead-keyx-v1.md#transport). The header is the same 18 bytes with `version = 0x02`.

```text
DHAEAD2_REPLY    header(type 0x02) || X_R                        50 bytes,  81 characters of text
DHAEAD2_EK       header(type 0x06) || ref || index || data       27 + n bytes, at most 311 characters
DHAEAD2_CT       header(type 0x07) || ref || index || data       27 + n bytes, at most 311 characters
DHAEAD2_REVEAL   header(type 0x03) || ref || X_I || mac_I        74 bytes, 114 characters
DHAEAD2_CONFIRM  header(type 0x04) || mac_R                      34 bytes,  62 characters

ref    = first 8 bytes of SHA-256(DHAEAD2_REPLY body)
index  = 1 byte, 0 to 5
data   = 198 bytes, except index 5: 194 bytes for EK (1184 in total), 98 bytes for CT (1088 in total)
```

- `ABORT` stays `DHAEAD1_ABORT` in both exchanges. It is already matched by `sid` alone, and stays unauthenticated.
- Every length is fixed by type and index. Any other length is invalid.
- With 311 characters, the 128-byte reserve and `NOTICE nick :`, nicks of up to 62 bytes fit in 512. The sender still checks the budget and aborts instead of cutting.
- `ref` in every part makes the other clients on the same nick behind a bouncer drop out before they answer.

### Key schedule

```text
s_x    = X25519(x_I, X_R)                                          (32 bytes, all-zero check as in 1.2)
s_kem  = ML-KEM-768 shared secret                                  (32 bytes)
TH     = SHA-256("FiSH-AEAD-KX2 transcript" || INIT || REPLY || ek || ct || X_I)
PRK    = HKDF-Extract(salt = TH, IKM = s_x || s_kem)
K      = HKDF-Expand(PRK, "FiSH-AEAD-KX2 conversation key", 32)
k_I    = HKDF-Expand(PRK, "FiSH-AEAD-KX2 initiator confirmation", 32)
k_R    = HKDF-Expand(PRK, "FiSH-AEAD-KX2 responder confirmation", 32)
mac_I  = first 16 bytes of HMAC-SHA-256(k_I, TH)
mac_R  = first 16 bytes of HMAC-SHA-256(k_R, TH || mac_I)
commit and code: unchanged from the 1.2 exchange
```

`INIT` and `REPLY` are the decoded bodies (50 bytes each). All inputs have fixed lengths. Everything sent before `mac_I` is in `TH`, including `sid` with the offer. `K` is stored like any AEAD key.

OpenSSL rejects an `ek` with coefficients out of range on import; ReefCrypt then aborts with `confirmation_failed`. A changed `ct` does not make decapsulation fail: ML-KEM returns an unrelated secret, and the MAC check fails.

### State, loss and pacing

- New states: initiator `wait_ct` and then `wait_confirm`; responder `wait_ek` and then `wait_reveal`. The tie-break for crossing starts compares the commitments, as today.
- Parts may arrive in any order. Each index is stored once. An identical duplicate is ignored, and so is a different one: if the first was forged, the exchange fails at the MAC check. A part is accepted only from the peer, for the right `sid` and `ref`, and in the right state.
- There is no retransmission. IRC runs over TCP, so parts get lost only when a server drops lines. The exchange then times out, and the user runs it again.
- Memory: at most one 1184-byte buffer per exchange, allocated on the first valid part, and at most 16 exchanges (`aead_keyx.h:27`). ML-KEM keys are created only after a valid `DHAEAD2_REPLY`.
- The DLL returns one line per call. A new export `FiSH_AeadKx_Next "<cid> <nick>"` returns `part <left> <text>` or `none -`. A script timer calls it every 2 seconds, the rate of RFC 1459 flood control. Six parts take 10 seconds, and the whole exchange about 25 seconds.
- Per connection, at most two hybrid exchanges send parts at the same time. Others get `ABORT busy`. A stranger can therefore not make the client flood itself off the server.
- The deadline is extended to at least 90 seconds from `DHAEAD2_REPLY`, because `aead_keyx_timeout` can be as low as 30.
- Cancel, timeout, nick change, disconnect and unload also stop the timer and wipe the ML-KEM key, `s_kem` and the buffers.

### Configuration

| `[FiSH]` option | Default | Meaning |
| --- | --- | --- |
| `aead_keyx_hybrid` | `auto` | `auto`: hybrid when both sides can. `require`: abort instead of using X25519 only. `off`: never offer or answer hybrid. |

### Test vectors

X25519 private keys are those of the 1.2 vectors. ML-KEM key generation uses the 64-byte seed `d || z` = `00 01 ... 3f`, encapsulation the randomness `m` = `40 41 ... 5f`. In OpenSSL these are the parameters `seed` and `ikme`, which only test builds may set. `r` = `0001020304050607`. The values were computed with OpenSSL 3.5.9 (x86) and an independent Python implementation, which opened the same ciphertext.

```text
sid            000102030405060716bf362ecdbb1481
commit         de2f4d4a2dff41a9e0caa9b58523d9c0acecc85c9474991c4dd5e825d2fe2253
SHA-256(ek)    0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9
SHA-256(ct)    dbf4e9aa48b078ad46ec1c9c47bda8c2d2fec9d0e7a21bd48d2238a2abedb856
s_x            4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
s_kem          9cddd089ffe70e3996e76f7c8d06746df34d07e8657bc0fcf2bb0e1c3084aea1
ref            e75251a3f7ed900e
TH             08c3a45b9d913c97cead69b2ab3ff6366cd62d0f5a41f5c5057a641994413cae
PRK            aac9de3fd5e0a0d3f21125c324ff845585db0893376be1dba3a1a0f7fc8701ae
K              ea638bce90fa4db75523a445154f0df02dcabb532c41448a607c837ef39888fb
k_I            37f7534eb486443de4d3c610ffc68c82f81ce9d431a27c6f48fc25c657ef8ca8
k_R            1e368a3948aeaeb465b8edb27529f69fe66f139b669646bfbbe0a3a267174a0f
mac_I          c704ea221bfeadc35e6bd0dfc2a9cb8b
mac_R          3e32408f3a49a202bf9e12e10e452a5d
code           960 374 258 627

DHAEAD1_INIT AQEAAQIDBAUGBxa_Ni7NuxSB3i9NSi3_Qangyqm1hSPZwKzsyFyUdJkcTdXoJdL-IlM
DHAEAD2_REPLY AgIAAQIDBAUGBxa_Ni7NuxSB3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08
DHAEAD2_REVEAL AgMAAQIDBAUGBxa_Ni7NuxSB51JRo_ftkA6FIPAJiTCnVHSLfdy0PvdaDb86DSY4GvTrpKmOqptOascE6iIb_q3DXmvQ38Kpy4s
DHAEAD2_CONFIRM AgQAAQIDBAUGBxa_Ni7NuxSBPjJAjzpJogK_nhLhDkUqXQ
SHA-256 of the six DHAEAD2_EK texts joined by LF  6af69da9fda1eafcda7dce770f8324e668a1a290b52ab0a7068855aca0922d68
SHA-256 of the six DHAEAD2_CT texts joined by LF  245a553ab303966c44dead1f7ac9b403a1176646a377e6a0366d406cc580bbd0
```

## 3. Sharing a channel key

### Frame

The key must never appear as chat text, not even with an old client. A v1 `PRIVMSG` frame would be opened and displayed by 1.1 and 1.2, so it cannot carry a key. Key sharing uses a `NOTICE` with its own marker, which old clients show as ciphertext:

```text
"+FISH-AEAD1K " || b64u(header || ciphertext || tag)
```

Session, counter, freshness and replay rules are those of `NOTICE` (section 1), with the HKDF info `"FiSH-AEAD1 key share"` and this marker in the AAD. The key is the AEAD key of the **private** conversation with that nick. The plaintext is binary and is opened by a separate function that never returns text to mIRC:

```text
OFFER    = 0x01 || 0x01 || share_id (8 random bytes) || channel key (32) || n (1) || channel name (n bytes)
ACCEPTED = 0x01 || 0x02 || share_id
DECLINED = 0x01 || 0x03 || share_id
```

The first byte is the version. The channel name has 1 to 128 bytes, starts with `#` or `&`, and contains no space, comma, colon or control character. A receiver MUST reject any other name. In particular a **nick** is refused: otherwise a contact could replace the key of your conversation with somebody else. An all-zero key is refused.

### Sending

`/FiSH.aeadsharekey <#channel> <nick> [nick ...]` offers the current AEAD key of the channel. For each nick the DLL requires an AEAD key on this network that is **marked as verified** (`fish-main.cpp:1337`). Without verification, the server may be in the middle of the private conversation and would receive the channel key. The command then refuses and points to `/FiSH.aeadverify`. There is no override: comparing the code takes a minute and has to happen only once per key.

Offers leave one every 2 seconds. The sender sees the 12-digit code of the channel key, and later who accepted or declined. If a nick does not answer within 10 minutes: `Bob has not answered. Bob may use a version before 1.3, which shows the offer as unreadable text.`

### Receiving

1. The hook leaves `+FISH-AEAD1K` notices alone. The script handles them with `on ^*:NOTICE:+FISH-AEAD1K *:?:`, suppresses the display and passes the text to the DLL.
2. The DLL opens the frame. If the private key is not verified here, the offer is discarded: a forged channel key would make the user encrypt for the attacker. The user is told to verify and to ask again.
3. If the channel already has the same key, the DLL only says so and sends `ACCEPTED`.
4. Otherwise the DLL keeps the offer in memory and the user sees:

```text
Bob offers you the AEAD key for #reefcrypt on EFNet (code 419 321 591 930).
This REPLACES your current AEAD key for #reefcrypt.                        (only if there is one)
Type /FiSH.aeadacceptkey Bob #reefcrypt <code> [replace] or /FiSH.aeaddeclinekey Bob #reefcrypt.
```

- When an AEAD key exists, accepting without the word `replace` does nothing and explains why. At acceptance the DLL checks that the stored key is still the one the user was told about (the same compare-and-set as the key exchange, `aead_keyx.cpp:719-728`).
- A legacy key of the channel is kept. The user is told that AEAD takes over for messages.
- Pending offers: at most 4 per nick and 16 in total, for 10 minutes. A new offer from the same nick for the same channel replaces the old one. They are wiped on expiry, disconnect, lock and unload, and dropped when the nick changes.
- The key is installed for the network of the connection the offer came in on. Channel keys accepted this way start as unverified, like every new key.

### New channel key

`/FiSH.aeadrekey <#channel> <nick> [nick ...]`:

1. The script lists who will receive the new key and which of the given nicks cannot (no key, or not verified), and asks for confirmation.
2. The DLL generates the key and stores it. The old key is not used from that moment on. This is the point of the command when somebody has left.
3. The key is offered to each nick as above.

Until a member accepts, they and the others see each other's messages as unreadable frames marked `[UNAUTHENTICATED]`. Nothing goes out in plaintext. The confirmation says so. Rejected: a period in which both keys work, because the person who left could keep writing.

### When somebody leaves

The script remembers, in a hash table and only until mIRC closes, to whom it sent which channel key. When such a nick is kicked or parts: `Bob left #reefcrypt and still has its key. To replace the key: /FiSH.aeadrekey #reefcrypt <nicks>`. It is shown once per nick and channel. It is not shown on `QUIT`, because a lost connection is not a departure and the reminder would soon be ignored. The table follows nick changes. Nothing happens automatically.

### Threats

| Threat | Result |
| --- | --- |
| Server reads or changes an offer | Impossible with a verified private key. |
| Server replays an old offer (an old key) | Rejected by the replay window and the 600-second limit. Accepting would also need the user. |
| Server sends the user's own offer back | Rejected: own session (`aead.cpp:228-231`). |
| A contact offers a bad key | Needs the user's consent, and `replace` for an existing key. |
| Somebody takes over the nick | Cannot open or create the frame without the private key. |
| A member gives the key to others | Cannot be prevented. |

### Changes in the implementation

The frame, the plaintext and the vectors are unchanged. The text above had gaps that a hostile server could use, so these points differ:

- **Consent is tied to the key.** `/FiSH.aeadacceptkey <nick> <#channel> <code> [replace]` takes the 12-digit code that the question shows. As designed first, a newer offer could take the place of the one in the question just before the user answered it. The menu asks in a window and uses the code from that question. Without a code, the command only shows the question again.
- **Stale and reordered offers.** Under one private key, an offer that is older than the newest opened one is refused. Otherwise the server could hold back an offer and deliver it after the one that replaced it. The replay windows and own sessions are lost when mIRC restarts, so offers with a timestamp before the start are refused too. The 600 seconds alone would leave a gap. A contact whose clock is behind may have to share the key again.
- **One private key for one contact.** Sharing is refused on both sides if the private key is also stored for a channel or on another network. The frame names neither sender nor network. With a reused key, members of that channel could read or forge offers, and an offer could be moved to the other network. Other nicks on the same network are allowed, because NickTracker makes such copies.
- **Connection.** Sending, receiving and new keys need a connection that ReefCrypt encrypts. If one of several connections to a network is a WebSocket, sharing is refused for that network. A `+FISH-AEAD1K` notice is also blocked on a WebSocket connection by the hook.
- **At acceptance**, the private key must still be the same and verified. The comparison with the stored channel key and the write happen under the `blow.ini` mutex, so two mIRC cannot overwrite each other's key. After a conflict, the question is shown again with the new situation.
- **The sender** passes the code of the key that the user saw. If the key has changed since, for example in another mIRC, nothing is sent. The same goes for a new key.
- **Answers** count once, on the connection of the offer, and only under the private key that sealed the offer. They still count after a nick change, also while the new nick is not verified: an answer stores nothing.
- **A quit does not drop an offer.** The code and the check of the private key protect the user. A nick change does drop it, and the user is told.
- **Verified means verified for this nick.** NickTracker copied the verified mark with the key. A server that invents Bob -> Carol -> Bob would have made "Carol" a verified contact with the key of Bob. The mark is no longer copied, and `confirm` also stores `aead_verified_nick`, which depends on the key and the nick. Sharing needs it in both directions. A mark of 1.2 is not enough, even if no other nick has the key any more: Bob may have a new key by now, while the copy with the old one stayed. The refusal names another nick with the same key. One person with two nicks confirms each of them once.
- **A confirmation names a code.** `/FiSH.aeadverify <nick> confirm` read the key again, so a key exchange that finished while the question was open got the mark without a comparison. This was so since 1.2. The code that was shown is forgotten when the contact changes nick or quits, when somebody else takes the nick, and with the connection. Menu and command now pass the code that the user saw, and `FiSH_AeadVerifyMark` compares it and writes both marks under one lock of `blow.ini`.
- **Names.** Offers for names with invisible, control, space, direction or private use characters, or that are not UTF-8, are refused. The question warns about names that are not plain ASCII. Names that an ANSI `blow.ini` cannot hold are refused, because Windows would replace the key of a similar name. The window of the menu shows the same lines as the text. Names such as `&#chan` are refused, because the hooks read them as a status target of `#chan`. The question also says if the name has a key on another network.
- **A new key needs room.** `/FiSH.aeadrekey` checks that all offers can be queued and sent, before the question and again before the key is replaced, and that connection and receivers are still the same. Offers of the old key are dropped.
- **Limits:** 4 waiting offers per private key, not per nick, 8 authentic frames per contact and minute, 64 sent offers per connection that wait for an answer, 256 remembered receivers, and 20 nicks per command. Every problem gives one line per nick, reason and minute. In total, nicks without a key cause at most 4 lines per minute, and frames that only claim to come from a contact 8. They do not count against the lines about authentic frames. A timer wipes expired offers.
- **Who has a key** is remembered in the DLL and not in a script table. It keeps a one-way tag of the key, so there is no reminder about a key that is no longer in use. The reminder is not repeated.
- **Locked keys:** the hook passes key notices to the script without `[LOCKED]`, and the script says why the offer cannot be taken.
- `/FiSH.aeadrekey` does nothing if nobody can receive the new key. It does not show the key, so members with an older version need `/FiSH.genaeadkey`.
- The scenarios are S45 to S51 in `tests/mirc`.

Known limit: a user with the same private key on two computers has two sessions that do not know each other. The server can send the offer of one computer to the other, where it looks like an offer of the contact. It names the user's own channel key and still needs consent.

### Exports

```text
FiSH_AeadShare_Check       "<network> <nick>"                                 ok | error <reason>
FiSH_AeadShare_Offer       "<cid> <network> <nick> <channel> <code>"          offer <notice text> | error <reason>
FiSH_AeadShare_Receive     "<cid> <network> <nick> <notice text>"             offered <new|legacy|replace> <first|again|newer> <code> <channel> |
                                                                              same <code> <channel> <notice text> |
                                                                              accepted|declined <channel> | ignore | error <reason>
FiSH_AeadShare_Pending     "<cid> <network> <nick> <0|number|channel>"        <count> | <channel> | <new|legacy|replace> <code> <channel> | error <reason>
FiSH_AeadShare_Accept      "<cid> <network> <nick> <channel> <code> <0|1>"    ok [<notice text>] | error <reason>
FiSH_AeadShare_Decline     "<cid> <network> <nick> <channel>"                 ok [<notice text>] | error none
FiSH_AeadShare_Room        "<cid> <network> <channel> <offers>"               ok | error <reason>
FiSH_AeadShare_Rekey       "<cid> <network> <channel> <code|none> <offers>"   ok <new code> | error <reason>
FiSH_AeadShare_Unanswered  "<cid>"                                            late <nick> <channel> | wait <seconds> | none
FiSH_AeadShare_Nick        "<cid> <network> <old nick> <new nick>"            ok | dropped <count>
FiSH_AeadShare_Left        "<network> <nick> <channel>"                       1 | 0
FiSH_AeadShare_Reset       "<cid>|all"                                        ok
```

The reasons are listed in `aead_share.h`. After `unverified` and `unconfirmed` follows another nick with the same key, if there is one. No result contains a key.

### Test vectors

Private key, session, timestamp and counter 42 as in section 1; `ACCEPTED` uses counter 43. Channel key = `20 21 ... 3f`, `share_id` = `a0 ... a7`.

```text
traffic key  2e9fa0cdff89e8b18c0a600ab6d59996a7eeeab2a0ad3dee45117d88feb39409
OFFER        0101a0a1a2a3a4a5a6a7202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0a23726565666372797074
wire         +FISH-AEAD1K AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqTMBlyHJwPYFhfduXRVBymWhTOrvxWn4zkTM68-eZU_dvhcDpEtw6_Ev3GgdA-QS-12rzvQXY_Y8B4mnthv2IFobZi4xk
ACCEPTED     0102a0a1a2a3a4a5a6a7
wire         +FISH-AEAD1K AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAArO1G0FMi1-89RRCgSBYfVolQyp7Xt52hnVKU
channel code 419 321 591 930
```

## 4. Master password

### What it protects

Today stored keys are wrapped with a key built into the DLL (`blowini.cpp:123`), so anybody who copies `blow.ini` has the keys. With a master password, a copy of the file or a backup is useless without the password.

It does not protect against malware running as the user, somebody at the unlocked computer, or somebody who can change files next to mIRC (they could replace the DLL). Networks, contacts, modes and options stay readable.

It is off by default. While it is off, ReefCrypt MUST write exactly what 1.2 writes.

### File format

One item in `[FiSH]` holds everything needed to unlock:

```text
master = "1," m "," t "," p "," b64u(salt) "," b64u(wrapped)

salt    = 16 random bytes, new every time a password is set or changed
KEK     = Argon2id(password, salt, m = 65536 KiB, t = 3, p = 4, version 0x13, 32 bytes)
wrapped = ChaCha20-Poly1305(KEK, nonce = 12 zero bytes,
                            AAD = "ReefCrypt master v1 " || the item up to and including b64u(salt),
                            plaintext = DEK)                               (48 bytes)
DEK     = 32 random bytes
```

These are the second recommended parameters of RFC 9106. In a 32-bit process with OpenSSL 3.5.9 on the development machine they took 0.19 seconds with one thread. 128 MiB also worked, but a 32-bit mIRC may not always find that much contiguous memory. A reader accepts `m` from 8192 to 262144, `t` from 1 to 10 and `p` from 1 to 16, and treats anything else as damaged.

`key=` and `aead_key=` in every section become:

```text
"+MP1 " || b64u(entry_salt || ciphertext || tag)
entry_salt = 16 random bytes, new for every write
entry key  = HKDF-SHA-256(IKM = DEK, salt = entry_salt, info = "ReefCrypt master entry", L = 32)
nonce      = 12 zero bytes
AAD        = "+MP1 " || "key" or "aead_key"
plaintext  = the same bytes that are wrapped today
```

- The random DEK makes a password change a single-line change.
- The contact is deliberately **not** in the AAD. Somebody who can write to the file is outside the threat model, and section names have several spellings (ANSI or UTF-8, `[` stored as `~`). It also lets a user rename a section by hand, and lets NickTracker copy a stored value while the keys are locked.
- A value that was wrapped once more with the built-in key (`+OK ` around `+MP1 `) is also read. Older versions create this when they copy a legacy key to a new nick.

### Entering the password

The DLL shows its own Windows dialog with a password field. The password goes from the field to the DLL: it is never a mIRC variable, a `$dll` parameter, an alias argument, an `$input` result or a line in an edit box history. This is better than the masked `$input` used for AEAD keys (`fish_10.mrc:174-177`), which does put the value in a variable.

- `/FiSH.unlock`, `/FiSH.lock` and `/FiSH.masterpassword [set|change|remove]`, also in the menu. Any other argument is refused with a warning, in case somebody types a password there.
- The password is normalised to Unicode NFC and encoded as UTF-8. It needs 8 to 256 characters when set. The dialog suggests several random words. Setting it asks twice, and requires ticking *I understand that a lost password cannot be recovered*.
- The script opens the dialog from a timer after start, never inside an event, because mIRC does not allow modal dialogs there. No lock of the DLL is held while the dialog is open, because mIRC keeps handling the network meanwhile.
- All buffers are cleansed, and the field is overwritten before the dialog closes. Only the DEK stays in memory while unlocked.
- A wrong password fails the authentication of `wrapped`: `Wrong password.` Nothing changes, and the user can try again.

### Locked state

After mIRC starts, or after `/FiSH.lock`, a target counts as having a key if a non-empty `key`, `aead_key` or `Alias` exists in any section that the normal lookup would read, or if `HasAeadKeyForTarget` is true (`blowini.cpp:461-500`). Presence needs no password.

| Situation | While locked |
| --- | --- |
| `PRIVMSG`, `/me`, `NOTICE`, `CPRIVMSG`, `CNOTICE`, or a new topic to a target with a key | **Blocked**, also with the `+p ` prefix, with `encrypt_notice=0` or with `process_outgoing=0`. `*** ReefCrypt: message to Bob NOT sent: the keys are locked. Type /FiSH.unlock.` |
| No network name is known and the target has a key on any network | Blocked. |
| `blow.ini` cannot be read, or the enumeration is incomplete | Blocked for every target. |
| Target without any key | Sent, as today. |
| Incoming encrypted message, notice or topic | Left as ciphertext, marked `[LOCKED]`. Never dropped, even with `aead_drop_plaintext=1`. |
| Setting, removing or generating a key, DH1080, AEAD exchange, key sharing | Refused with the same hint. A `DH1080_INIT` or `DHAEAD1_INIT` from somebody else gets no answer and one local line. |
| Nick change | The stored value is copied unchanged to the new nick, unless that nick has a key. |

Details that are easy to miss:

- `FiSH_GetKey10` returns nothing while locked. The script uses it to ask "is there a key?" in `on OPEN` with Auto-KeyXchange (`fish_10.mrc:629`) and in NickTracker (`fish_10.mrc:647`). Both would draw the wrong conclusion, and a new exchange would start or the new nick would have no key and get plaintext. A new export `FiSH_KeyKinds10` answers this question instead.
- `SetAeadKey` and `WriteBlowKey` MUST refuse to write while a `master` item exists and the DEK is missing. They must never fall back to the built-in key.
- The self-test of `/fishdebug` writes a key (`fish_10.mrc:769`). It must report "locked" instead of failing.
- `on INPUT` checks the state first, so that mIRC does not show a line that was not sent. The DLL check is the one that counts.
- mIRC sends CTCP replies as `NOTICE`. They are blocked for targets with a key as well, with at most one local line per minute.

### Setting, changing and removing

1. Copy `blow.ini` to `blow.ini.new` in the same folder. This keeps the encoding, comments and unknown items.
2. Rewrite the entries in the copy with the profile API, and flush its cache.
3. Read every entry back from the copy and compare it with the original.
4. Flush the copy to disk and swap it in with `ReplaceFileW`, which keeps the permissions of the file.

If anything fails, the copy is deleted and the original stays. After a crash either the old or the new file is in place, both complete. A leftover `blow.ini.new` is deleted at the next start if `blow.ini` exists.

- No unprotected copy is kept. The user is told to delete old backups, which still contain readable keys, and that deleted data may survive on the disk.
- **Change** asks for the old and the new password, and replaces only the `master` item. Somebody who has an old copy *and* the old password can still open newer copies, because the DEK is the same. After a leak: remove the password, set a new one, and replace the keys.
- **Remove** asks for the password and writes all entries as 1.2 does.
- Entries that cannot be read are left alone and reported.

### Manual edits

A key added by hand (`key=text`, or `+OK ` with the built-in key) is protected at the next unlock: `ReefCrypt protected 2 keys that were stored without the master password.` Until then the locked rules apply to it too.

If the `master` item is missing or damaged but `+MP1` entries exist, nothing can be decrypted. Sends to those contacts are blocked, no key can be written, and the user is told to restore the `master` line from a backup.

### Lost password

The keys are gone. There is no recovery and no hint. The user deletes the `master` item and the affected `key` and `aead_key` items, and sets up new keys. A backup made with a known password still works, because the file contains everything.

### Older versions reading such a file

| Version | Legacy key (`key=+MP1 ...`) | AEAD key (`aead_key=+MP1 ...`) |
| --- | --- | --- |
| 1.0.0, FiSH 10 | Taken as a plain-text key, because it does not start with `+OK `. Messages are encrypted with a wrong key: nobody can read them, but they are **not plaintext**. | Not known to these versions, as today. |
| 1.1 and 1.2 | The same. | Not valid hexadecimal, so sends are blocked. |

A value starting with `+OK ` would have been worse: 1.0.0 treats a `+OK ` key it cannot decode as "no key" and sends plaintext.

One gap remains. NickTracker of 1.1 and 1.2 cannot copy a `+MP1` AEAD key, so after a nick change the new nick has no key. The documentation must say: **remove the master password before going back to an older version.**

### Exports

```text
FiSH_Master_Status   (nothing)                      off | locked | unlocked | damaged | unavailable | orphaned
FiSH_Master_Dialog   "<unlock|set|change|remove>"   ok <number of newly protected keys> | cancelled | error <reason>
FiSH_Master_Lock     (nothing)                      ok
FiSH_KeyKinds10      "<network> <contact>"          none | legacy | aead | both | unknown
```

### Changes in the implementation

The file format is unchanged. These points differ from the text above:

- The copy replaces `blow.ini` with `MoveFileExW` (`MOVEFILE_REPLACE_EXISTING`, `MOVEFILE_WRITE_THROUGH`) after its access rights were copied. `ReplaceFileW` can fail in a way that leaves no file called `blow.ini` (errors 1176 and 1177).
- **Remove** refuses to work while a `+MP1` entry cannot be opened. The data key goes away with the `master` item, and the entry would be lost for good.
- The copy is called `blow.ini.reefcrypt-<process>-<16 hexadecimal digits>.tmp`, so two rewrites never use the same one and no file of the user has its name. At the start, a leftover copy is deleted only if its name has exactly this form, `blow.ini` exists, and `blow.ini` has a valid `master` item or the copy has neither a `master` item nor protected keys.
- The keys are replaced in the text in memory, and the copy is written once. The profile API writes the `master` item, changes lines that it reads in another way than ReefCrypt, and reads everything back for the comparison. Just before the swap, the copy is compared with the bytes that were checked.
- Before the swap, the state of the copy is determined in the same way as at the next start. It must be `locked` after setting or changing the password and after protecting keys, and `off` after removing it. Otherwise the operation fails and `blow.ini` stays as it was.
- Section headers follow one rule, the one of Windows: the name goes from `[` to the first `]` or to the end of the line. Blanks and control characters around the line and the name, text after `]`, and upper or lower case do not count.
- A value without a key in it, such as `key=cbc:`, stays as it is and counts as a key that could not be protected.
- `FiSH_DelKey10` returns `ok` when the contact has no Blowfish key any more, or `error`.
- Every write to `blow.ini` holds a named mutex, see below.
- `FiSH_Master_Dialog` returns `ok <newly protected keys> <keys that could not be protected>`, and `FiSH_Master_Status` with `argon2id` returns `available` or `unavailable`.
- A damaged `master` item blocks every target with a key, not only those with a `+MP1` entry.
- A missing or empty `master` item next to `+MP1` entries is a state of its own (`orphaned`). Keys without protection stay usable. Targets with a `+MP1` entry are blocked, whatever the settings. No key can be stored, no key exchange starts, and no password can be set, because the new keys would not have the protection that the file had. A nick change copies stored values unchanged. Keys can be removed: that is one of the two remedies, next to restoring the line. The script names the affected contacts.
- `FiSH_Master_Status` with `blocked <network> <contact>` returns 1 if the state of the file blocks messages to the contact.
- While locked, key exchange notices to a contact with a key are blocked like any notice. Locking ends all running exchanges.

### Several mIRC with one `blow.ini`

A named mutex keeps two copies of mIRC from writing at the same time. It is held from the reading of the state to the end of the write, for single settings and keys as well as for the four operations.

- **Name:** `Global\ReefCrypt-ini-` and the SHA-256 of the real path in upper case. The path of the folder comes from the file system, so short names, junctions, symbolic links, and `subst` letters lead to the same name. A path over the network does not: `\\localhost\C$\...`, `\\127.0.0.1\C$\...` and `C:\...` have three names, although they are one file.
- **Access:** everybody may wait for it, so that mIRC in another session, of another user or running as administrator can take part.
- **Order:** the mutex comes first, then the lock of the process. Reading only needs the second one, so incoming and outgoing lines do not wait for another mIRC. The mutex is not held while the dialog waits or while Argon2id tests the typed password.
- **Time limit:** 3 seconds for one key or setting, 5 seconds for an operation. After that nothing is written, and the user is told. Unlocking works without the mutex. Only the protection of keys added by hand waits for the next unlock.
- **Abandoned mutex:** the other mIRC ended while it was writing. It counts as free, because a rewrite leaves `blow.ini` complete at every moment and everything is read again.

Not covered: ReefCrypt before 1.3, FiSH 10, `/writeini` and text editors, which do not know the mutex; mIRC on **other computers** with the same network share, because each computer has its own mutexes; mIRC on one computer that reach the file by different network names, or by a network name and the local path; a file with several hard links; and a program that keeps the mutex on purpose, which stops all writes. A rewrite still notices a change by such a program until just before the swap, and stops. A lock file next to `blow.ini` would cover the network, but it would stop every write in a folder where only `blow.ini` itself may be changed, and could be left behind.

Known limit: the associated data names the item (`key` or `aead_key`) but not the contact, so that a nick change can copy a value while locked. Two contacts' entries that were swapped in the file are therefore not noticed.

### Test vectors

Password `correct horse battery staple`, salt = `00 ... 0f`, DEK = `60 ... 7f`, `entry_salt` = `10 ... 1f`. The KEK was computed with OpenSSL 3.5.9 and with a second implementation.

```text
KEK        853b272a44db1421c02962669a55eb0994f3cab385ed1c4c79253eee19bab49e
master     1,65536,3,4,AAECAwQFBgcICQoLDA0ODw,yRoqtHM27kEccSe1CEgZXC5rRpFM5ReEAGDItQVlfsukobWAZVxI-UQGwA5wPEUs
entry key  6b817c3061b82bc6e8f692cf057890f161ad327f32ba1786044fff2cd696cf27
key        "test-key"
           +MP1 EBESExQVFhcYGRobHB0eH_gtKNExrz1C2H1R-gXy4sNeyhcU7McUVQ
aead_key   000102...1e1f (64 characters)
           +MP1 EBESExQVFhcYGRobHB0eH7x4a5Qs9mgIhebOQWV5-pqEHDgGCv-uHRNshCIRxuw6_2vZUXQz4gZ93ZQOSXZ3KYTFJoxvtFads-CmcWkxvzAF2GXnngYj7eBNnZe1apcz
```

Rejected: Windows DPAPI (ties the file to one Windows account and breaks portable installations), encrypting the whole file (mIRC and users read and edit it), and passing the password with `$input`.

## 5. Bouncers

### Today

| Played back | ECB and CBC | AEAD |
| --- | --- | --- |
| ZNC to a client with `server-time` | Decrypted. The line is an ordinary `PRIVMSG` with a time tag. | Up to 600 seconds old and not yet seen: opened. Older: ciphertext marked `[UNAUTHENTICATED]`, or dropped with `aead_drop_plaintext=1`. |
| ZNC to a client without `server-time` | **Not decrypted.** ZNC puts `[12:34:56] ` in front by default, and ReefCrypt needs `+OK ` at the start (`fish-main.cpp:487-492`). A timestamp *after* the text works (lines 494-499). | Not opened: the text does not start with the marker. |
| psyBNC message log | Decrypted by a special case (`fish-main.cpp:342-379`). | Not opened: `l_leading.empty()` is required (line 441). |

According to its changelog, mIRC has asked for `server-time` automatically since 7.33. ReefCrypt needs 7.73, so ZNC normally sends unmodified text. The option can be turned off in recent versions.

A channel topic replayed by a bouncer works with section 1. Key exchange and key sharing notices that are replayed late are harmless: an old `INIT` ends in a timeout, and an old `+FISH-AEAD1K` is stale.

### Can server-time help?

No. The tag is written by the bouncer or the server and is not authenticated. If the freshness window followed it, whoever writes it could replay any recorded message as new. It is also not needed: every AEAD frame carries its own authenticated time.

### Proposal

An opt-in option, and nothing else:

| `[FiSH]` option | Default | Meaning |
| --- | --- | --- |
| `aead_show_old` | 0 | Show authenticated `PRIVMSG` and `NOTICE` frames that are more than 600 seconds old, with their date. |

With 1, a frame that is too **old** (not one from the future), authenticates, and does not come from an own session of this process is shown as:

```text
<Bob> [AEAD OLD 2026-12-21 23:14] text
```

- It never touches the replay state, and never gets the normal `[AEAD]` mark. Old actions are shown as actions with the same mark.
- Frames inside the 600 seconds follow today's rules without exception.
- Trade-off: the server can show any message recorded under the current key again, as often as it likes. The authenticated date shows that it is old, but a reader may overlook it. That is why it is off by default.
- Messages sealed under a replaced key stay unreadable.

ReefCrypt SHOULD NOT parse timestamps that a bouncer puts in front of a frame: that would mix unauthenticated text with an authenticated line. The documentation should instead recommend `server-time`, or `PrependTimestamp = false` in ZNC. psyBNC stays without AEAD playback.

## Test plan

### Unit tests

- `tests/aead-test.cpp`: all vectors of sections 1 and 3. Every kind opened as every other kind fails. Shared counter and replay window for messages and notices. Topic: own topic opens, tampering, dates (older, future, borders of 600 seconds), capacity at the limit. Action marker: exact, truncated, with 0x01. `aead_show_old`: no change of the replay state.
- `tests/aead-keyx-test.cpp`: the hybrid vectors. Every 1.2 test unchanged. Offer recognised or not. Parts in every order, duplicated, conflicting, missing, wrong `ref`, wrong length. Changed `ek`, `ct`, `sid` and `X_I`. Both ways of removing the offer. `ek` out of range. Limits, deadline, `require` and `off`. ML-KEM reported as unavailable.
- New `tests/aead-share-test.cpp`: parser and limits, a nick as channel name, consent, `replace`, compare-and-set, unverified on each side, replay, no key in any result.
- New `tests/master-test.cpp`: vectors, wrong password, parameters out of range, locked state for every kind of target, copy while locked, manual keys, missing `master`, nested `+OK `, ANSI and UTF-8 files, failure injected at every step of the rewrite, and a byte comparison with 1.2 output while the feature is off.
- Import table check: no function newer than OpenSSL 3.0.

### Compatibility

- All committed fixtures pass unchanged.
- `compat.cpp` gets the records `action`, `anotice` and `atopic`, "not applicable" for older releases. The fixture of 1.3.0 is generated after its release, as documented.
- This build to old releases: an action is shown by 1.1.0 to 1.2.0 as `[AEAD]` text with `* `. Notice, topic and key frames stay ciphertext, and nothing in them is shown as `[AEAD]`.
- A `blow.ini` with a master password read by 1.0.0 to 1.2.0: no outgoing line contains the plaintext.

### mIRC scenarios

`ircd.py` needs 332 on join, `TOPICLEN` in 005, optional `server-time` tags and playback of recorded lines. S7 changes: `/me` is no longer refused, and the topic is sealed. S12 stays, with the new mark on the notice.

| # | Covers |
| --- | --- |
| S19 | `/me` and `/describe` to an AEAD channel and query, both ways, also long ones. With a 1.1.3 or 1.2.0 peer they arrive as readable text. |
| S20 | AEAD `NOTICE` both ways. The legacy setup of S12 still works. A plaintext notice with a fake `[AEAD]` is marked `[UNAUTHENTICATED]`. |
| S21 | AEAD topic: live, after a rejoin, too long, cleared, an old topic served again, a fake plaintext topic. |
| S22 | Hybrid exchange: same code, the message names ML-KEM, paced parts, nothing encrypted by Blowfish. |
| S23 | Hybrid with a 1.2.0 peer in both directions: X25519, and the user is told. |
| S24 | Hybrid under attack: part dropped, part changed, `DHAEAD2_REPLY` turned into `DHAEAD1_REPLY`. Nothing is installed. |
| S45 | Sharing a channel key: accept, decline, `replace`, unverified. No key in `wire.log`, `events.log` or a mIRC log. With a 1.2.0 peer only ciphertext is visible. |
| S46 | `/FiSH.aeadrekey` with two receivers, and the reminder after a part and a kick, but not after a quit. |
| S27 | Master password: set, restart, blocked sends (`/msg`, `/me`, `/notice`, `/topic`, `+p `), nick change while locked, unlock, wrong password, change, remove. |
| S28 | Playback of old AEAD messages with `aead_show_old` 0 and 1. |

The harness fills in the password dialog through fixed control IDs, as it already clicks other dialogs.

## Implementation order

Each piece is one pull request with its tests and user documentation. All touch `fish_10.mrc`, and all but the first two touch `fish_10.def`.

| Piece | Depends on | Files |
| --- | --- | --- |
| A. Frame kinds, `/me`, `NOTICE` | none | `aead.{h,cpp}`, `fish-main.cpp`, `tests/aead-test.cpp`, `tests/compat/compat.cpp`, S19, S20, S7 |
| B. `TOPIC` and `aead_show_old` | A | `aead.{h,cpp}`, `fish-main.cpp`, `tests/aead-test.cpp`, `tests/mirc/ircd.py`, S21, S28 |
| C. Hybrid exchange | none | `aead_keyx.{h,cpp}`, `fish-main.cpp` (exports, notice exemption), `tests/aead-keyx-test.cpp`, S22 to S24 |
| D. Master password | A, B | new `master.{h,cpp}` and dialog resource, `blowini.cpp`, `fish-internal.h`, `fish-main.cpp`, `fish_10.rc`, `fish_10.vcxproj`, new `tests/master-test.cpp`, `win32.yml`, S27 |
| E. Channel key sharing | A, D | new `aead_share.{h,cpp}`, `fish-main.cpp`, `fish_10.vcxproj`, new `tests/aead-share-test.cpp`, `win32.yml`, S45 to S51 |
| F. Specifications and release | all | `docs/fish-aead-v1.md` (sections for notice, topic and key frames), new `docs/fish-aead-keyx-v2.md`, `docs/usage/`, `docs/configuration/blow-ini.md`, `README.BLOWINI`, `SECURITY.md`, `NEWS`, `mkdocs.yml` |

A and C can be done in parallel. D changes how every key is read, so it needs the most careful review. E comes after D so that the locked state is handled from the start.

## Open decisions

| Question | Recommendation |
| --- | --- |
| Encrypt `NOTICE` to AEAD targets by default, although 1.1 and 1.2 peers then see ciphertext? | **Decided: yes.** Today it is plaintext in a protected conversation. `aead_notice=0` restores it. |
| Refuse to share a channel key when the private key is not verified, without an override? | **Implemented: yes**, on both sides. |
| Accept that an old topic can be served again, with only the date as protection? | Yes. The alternative is no AEAD topic. |
| Show old AEAD messages from bouncers by default? | No, opt-in. |
| No recovery at all for a lost master password? | Yes. Any recovery is a way around the password. |
| Remind on part and kick, but not on quit? | **Implemented: yes.** |

## References

- [AEAD v1](../fish-aead-v1.md) and [the 1.2 key exchange](../fish-aead-keyx-v1.md)
- [FIPS 203, ML-KEM, August 2024](https://csrc.nist.gov/pubs/fips/203/final) and [OpenSSL 3.5 EVP_KEM-ML-KEM](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/)
- [RFC 9106, Argon2](https://www.rfc-editor.org/rfc/rfc9106) and [OpenSSL EVP_KDF-ARGON2](https://docs.openssl.org/3.5/man7/EVP_KDF-ARGON2/)
- [RFC 5869, HKDF](https://www.rfc-editor.org/rfc/rfc5869) and [RFC 6189, ZRTP](https://www.rfc-editor.org/rfc/rfc6189) (commitment and short authentication strings)
- [RFC 1459, section 8.10](https://www.rfc-editor.org/rfc/rfc1459#section-8.10) (flood control)
- [IRCv3 server-time](https://ircv3.net/specs/extensions/server-time), [mIRC changelog](https://www.mirc.com/versions.txt) and [ZNC configuration](https://wiki.znc.in/Configuration)
