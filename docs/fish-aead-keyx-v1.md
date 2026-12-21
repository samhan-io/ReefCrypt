# FiSH AEAD key exchange v1

Status: draft for ReefCrypt 1.2. This specification defines `FiSH-AEAD-KX1`, an interactive key exchange for private IRC conversations (nick to nick) that produces a FiSH AEAD v1 conversation key. It uses ephemeral X25519 on both sides, a hash commitment, HKDF-SHA-256 with a transcript hash, explicit key confirmation, and a short verification code that the two users compare outside IRC. The resulting key is stored and used exactly like a key set with `/FiSH.setaeadkey`, and the [AEAD v1 specification](fish-aead-v1.md) applies to it unchanged.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119. Quoted strings are ASCII without a terminating NUL. `||` is concatenation. Binary values in examples are hex.

## Goals and scope

- Make an AEAD v1 query key as easy to obtain as a DH1080 key: one command on one side, no key material typed or copied by hand.
- Change nothing in ECB, CBC, DH1080 or AEAD v1 behaviour, wire formats or `blow.ini` entries. Older clients keep working with ReefCrypt 1.2 exactly as before.
- Private queries only. Channels keep manually distributed keys in v1 of the exchange (see [Channels](#channels)).
- Out of scope: identity, long-term keys, trust on first use, multi-device synchronisation, and any change to the AEAD v1 frame.

## Current behaviour this design relies on

These facts about ReefCrypt 1.1.3 (`master` at f7bdc00) constrain the wire format.

- DH1080 runs entirely in the mIRC script over `NOTICE`. `/keyx` is an alias of `FiSH.DH1080_INIT` (`fish_10.mrc:261`). The initiator sends `DH1080_INIT <pub>` with an optional ` CBC` suffix (`fish_10.mrc:284`). The private key is kept in the script hash table `reefcrypt.fish.pending` for 120 seconds (`fish_10.mrc:281-283`) and handed back to the DLL as text (`fish_10.mrc:312,321`, `fish-main.cpp:972-1008`).
- The incoming handler is `on ^*:NOTICE:DH1080_*:?:` (`fish_10.mrc:288`). It returns early unless the first word is exactly `DH1080_INIT` or `DH1080_FINISH` (`fish_10.mrc:289`) and checks the full line against `^DH1080_(?:INIT|FINISH) [A-Za-z0-9+\/]+(?: CBC)?\z` (`fish_10.mrc:291`). Any other notice falls through to mIRC's default display. A responder writes the derived key over any existing legacy key without asking (`fish_10.mrc:321-330`). Simultaneous initiation is resolved by sorted nick order (`fish_10.mrc:316`).
- The DLL's incoming hook returns an unchanged line unless it contains `+OK `, `mcps `, `+FISH-AEAD1 ` or ` PRIVMSG ` (`fish-main.cpp:201-205`). A `NOTICE` without a legacy or AEAD marker is returned to mIRC untouched (`fish-main.cpp:276-278`).
- Outgoing: a `NOTICE` is Blowfish-encrypted only when `encrypt_notice` is on (`fish-main.cpp:815-817`) and a legacy key exists. A `NOTICE` whose text starts with `DH` is never encrypted (`fish-main.cpp:875-877`). This prefix was shortened from `DH1080_` to `DH` in the 2023-07-08 FiSH 10 release precisely so that other `DH` handshakes pass (`NEWS:6`). Before the legacy path, `OnOutgoingAead` prints a warning for every `NOTICE` to an AEAD target, and then lets it through unchanged (`fish-main.cpp:651-670`).
- AEAD keys are stored with `CBlowIni::SetAeadKey` in the `network:contact` section, or a hex-encoded `:aead:` section for targets containing `[`, `]` or `~` (`blowini.cpp:56-70`). They are wrapped with the blow.ini key (`blowini.cpp:512-522`). Malformed and all-zero keys are rejected (`blowini.cpp:505-507`). The network name passes through `AeadNetworkName` (`fish-main.cpp:47-58`). The script uses `$network` for AEAD commands (`fish_10.mrc:158-174`), not the raw `NETWORK` token used for legacy keys (`fish_10.mrc:55-68`).
- NickTracker copies a contact's AEAD key to the new nick unless the new nick already has one (`fish_10.mrc:351`, `fish-main.cpp:1090-1113`).

## Design overview

```text
Initiator I                                         Responder R
generate x_I, X_I, sid
c = H(commit label || sid || X_I)
            -- NOTICE R :DHAEAD1_INIT    {sid, c} ------------------>
                                                     accept policy (auto / ask)
                                                     generate x_R, X_R
            <- NOTICE I :DHAEAD1_REPLY   {sid, X_R} -----------------
compute s, TH, K, mac_I
            -- NOTICE R :DHAEAD1_REVEAL  {sid, ref, X_I, mac_I} ---->
                                                     check c, compute s, TH, K
                                                     verify mac_I, install K
            <- NOTICE I :DHAEAD1_CONFIRM {sid, mac_R} ---------------
verify mac_R, install K
both sides display SAS(K) = "ddd ddd ddd ddd"
```

The initiator commits to its public key before it sees the responder's key, and the responder reveals its key before it sees the initiator's. A man in the middle therefore fixes its own contribution on each leg before it learns the value that makes the verification code random, so it cannot search for a key that makes both users see the same code. Without the commitment, a 12-digit code could be matched by trying about 2^40 keys offline.

## Wire format

### Transport

- Every message is one IRC `NOTICE` addressed to a single nick, never a channel, a status-prefixed channel or a comma list. The text is exactly one ASCII line:

```text
message   = token SP payload
token     = "DHAEAD1_INIT" / "DHAEAD1_REPLY" / "DHAEAD1_REVEAL" / "DHAEAD1_CONFIRM" / "DHAEAD1_ABORT"
payload   = base64url(body)          ; RFC 4648 section 5, no padding, zero unused bits
SP        = %x20                     ; exactly one
```

- Base64url is the alphabet already used by AEAD v1 (`aead.cpp:35`, `fish-aead-v1.md:25`). Receivers MUST reject padding, whitespace, non-canonical trailing bits, any character outside the alphabet, a second space, leading or trailing text, a lower-case or unknown token, and lines longer than 128 bytes of text.
- The token starts with `DH` so that every ReefCrypt and FiSH 10 build since 2023-07-08 sends it unencrypted even with `encrypt_notice` on and a legacy key for the peer (`fish-main.cpp:875-877`). It does not start with `DH1080_`, so no existing DH1080 handler treats it as DH1080 (`fish_10.mrc:288-289`).
- A sender MUST NOT send these messages as `PRIVMSG`, CTCP or `CNOTICE`. A receiver MUST ignore them unless they arrive as a private `NOTICE` from a nick other than its own (`fish10.dh.peer.valid`, `fish_10.mrc:245-250`). This also drops IRCv3 `echo-message` copies of its own notices.

### Binary bodies

All bodies start with the same 18-byte header. Lengths are fixed per type, and a body of any other length MUST be rejected.

```text
header    = version || type || sid                (18 bytes)
version   = 0x01
type      = 0x01 INIT | 0x02 REPLY | 0x03 REVEAL | 0x04 CONFIRM | 0x05 ABORT
sid       = 16 bytes, exchange ID chosen by the initiator with the CSPRNG

INIT      = header || commit                       50 bytes, 67 Base64url characters
REPLY     = header || X_R                          50 bytes, 67 characters
REVEAL    = header || ref || X_I || mac_I          74 bytes, 99 characters
CONFIRM   = header || mac_R                        34 bytes, 46 characters
ABORT     = header || reason                       19 bytes, 26 characters

commit    = 32 bytes   (see Key schedule)
X_I, X_R  = 32 bytes, X25519 public keys (RFC 7748 u-coordinate, little-endian)
ref       = first 8 bytes of SHA-256(REPLY body as received by the initiator)
mac_I     = 16 bytes,  mac_R = 16 bytes
reason    = 1 byte, see Abort reasons
```

- The `type` byte MUST equal the token. A body whose `version` is not 0x01 is answered with `ABORT` reason `unsupported_version` when it is an `INIT`, and ignored otherwise. This version of the exchange has no negotiation: a future incompatible exchange uses a new token prefix such as `DHAEAD2_`, and MUST NOT fall back to `DHAEAD1_` without telling the user.
- `ref` lets a responder recognise a `REVEAL` meant for another client attached to the same nick through a bouncer (see [Multiple clients](#multiple-clients-and-reflection)).

### Line length

The longest message text is the `REVEAL` at 114 bytes (`"DHAEAD1_REVEAL "` plus 99 characters). With the 128-byte relay prefix allowance that AEAD v1 uses (`fish-main.cpp:721-725`), `"NOTICE "`, a nick, `" :"` and CRLF, a line stays below 512 bytes for nicks up to 250 bytes, far beyond any `NICKLEN`. Senders MUST still check the 512-byte budget with the same formula as AEAD v1 and abort with a local error instead of sending a truncated line. IRCv3 tags use their own budget. Receivers that see a truncated line reject it by the fixed length check.

### Abort reasons

```text
0x01 declined              the user or the accept policy refused
0x02 busy                  an exchange with this peer is already running, or the pending table is full
0x03 confirmation_failed   mac_I or the commitment did not verify
0x04 unsupported_version
0x05 timeout
0x06 cancelled             the user cancelled, or the peer changed nick or disconnected
0x07 key_conflict          the stored key changed while the exchange was running
0x08 invalid               the message was malformed or not expected in this state
other values               shown as "unknown reason"
```

`ABORT` is unauthenticated. A receiver acts on it only for an exchange it is running with that peer and that `sid`, wipes that state, and tells the user that the peer reported the reason, with a note that the report is not authenticated. `ABORT` never deletes or changes a stored key. A client MUST NOT answer an `ABORT` with an `ABORT`.

## Key schedule

```text
commit    = SHA-256("FiSH-AEAD-KX1 commit" || sid || X_I)
s         = X25519(x_I, X_R) = X25519(x_R, X_I)                 (32 bytes)
TH        = SHA-256("FiSH-AEAD-KX1 transcript" || INIT || REPLY || X_I)
PRK       = HKDF-Extract(salt = TH, IKM = s)                   (SHA-256)
K         = HKDF-Expand(PRK, "FiSH-AEAD-KX1 conversation key", 32)
k_I       = HKDF-Expand(PRK, "FiSH-AEAD-KX1 initiator confirmation", 32)
k_R       = HKDF-Expand(PRK, "FiSH-AEAD-KX1 responder confirmation", 32)
mac_I     = first 16 bytes of HMAC-SHA-256(k_I, TH)
mac_R     = first 16 bytes of HMAC-SHA-256(k_R, TH || mac_I)
SAS bytes = HKDF-SHA-256(IKM = K, salt = empty, info = "FiSH-AEAD1 key verification", L = 8)
SAS       = (SAS bytes as unsigned 64-bit big-endian) mod 10^12,
            12 decimal digits with leading zeros, shown as four groups of three: "850 382 085 019"
```

- `INIT` and `REPLY` are the complete decoded bodies (50 bytes each). All transcript inputs have fixed lengths, so the concatenation is unambiguous.
- `K` is the AEAD v1 conversation key. It is stored as 64 lowercase hexadecimal characters through the same function as `/FiSH.setaeadkey` (`fish-main.cpp:1033-1045`, `blowini.cpp:500-525`).
- The SAS depends only on `K`, so it can be recomputed at any time from the stored key, and also works as a check value for manually distributed AEAD keys. The label differs from the AEAD v1 traffic label `"FiSH-AEAD1 traffic"` (`fish-aead-v1.md:27`), so the code reveals nothing about traffic keys. It reveals 40 bits of a one-way function of `K`, which does not help an attacker against a 256-bit key.
- Each party generates a fresh X25519 key pair for every exchange with the OpenSSL CSPRNG (`EVP_PKEY_X25519` keygen). Private keys MUST NOT leave the DLL and MUST NOT be reused across exchanges.
- A party MUST abort with `confirmation_failed` locally (and send `ABORT` where the state table says so) if `s` is all zero, checked in constant time (RFC 7748 section 6.1). This rejects all low-order and small-subgroup inputs, including the u-coordinates 0 and 1. A party MUST also abort if the peer's public key equals its own public key, and if `K` is all zero.
- `mac_I`, `mac_R` and `commit` MUST be compared in constant time (`CRYPTO_memcmp`).

### What is and is not bound

- Bound: the protocol label and version, the exchange ID, both public keys, the commitment, and the message roles (separate confirmation keys for initiator and responder).
- Not bound: nicks, user and host names, the IRC network name and server names. Nicks change during an exchange, are chosen by the peer and can be rewritten by the server, and case mapping differs between servers. The network token comes from the server and may be normalised differently by bouncers. Binding them would cause spurious failures and add no authentication, because the server controls all of them. Freshness comes from the ephemeral keys and the random `sid`: no two exchanges produce the same transcript. The local scope of the result is decided locally: the key is stored for the network and nick under which this client ran the exchange.

## State machine

All state lives in the DLL, keyed by `(cid, peer)` where `cid` is the mIRC connection ID and `peer` is the nick folded to lower case with the RFC 1459 mapping (`[]\~` equal `{}|^`). The script never sees private keys, shared secrets or `K`. Each entry also records the network name at start, its role, `sid`, a creation time from a monotonic clock, and the replacement consent (see [Existing keys](#existing-keys)).

```text
Initiator
  IDLE         --start-------------------------> I_WAIT_REPLY    send INIT
  I_WAIT_REPLY --REPLY(sid ok, X_R valid)------> I_WAIT_CONFIRM  send REVEAL
  I_WAIT_REPLY --INIT from same peer-----------> tie-break (below)
  I_WAIT_CONFIRM --CONFIRM(mac_R ok)-----------> IDLE            install K, show SAS
  I_WAIT_CONFIRM --CONFIRM(mac_R bad)----------> IDLE            send ABORT confirmation_failed, nothing installed
  any          --ABORT(sid ok)-----------------> IDLE            report reason
  any          --timeout / cancel / peer NICK / DISCONNECT --> IDLE, send ABORT where possible

Responder
  IDLE         --INIT, policy auto-------------> R_WAIT_REVEAL   send REPLY
  IDLE         --INIT, policy ask--------------> R_WAIT_ACCEPT   tell the user
  IDLE         --INIT, policy off--------------> IDLE            local notice only, send nothing
  R_WAIT_ACCEPT --user accepts-----------------> R_WAIT_REVEAL   send REPLY
  R_WAIT_ACCEPT --user declines----------------> IDLE            send ABORT declined
  R_WAIT_REVEAL --REVEAL(ref ok, commit ok, mac_I ok)--> IDLE    install K, send CONFIRM, show SAS
  R_WAIT_REVEAL --REVEAL(ref differs)----------> IDLE            local note "answered by another client", send nothing
  R_WAIT_REVEAL --REVEAL(commit or mac_I bad)--> IDLE            send ABORT confirmation_failed, nothing installed
  any          --ABORT(sid ok)-----------------> IDLE            report reason
  any          --timeout / cancel / peer NICK / DISCONNECT --> IDLE, send ABORT where possible
```

- Install order: the responder installs after it has verified `mac_I`, then sends `CONFIRM`. The initiator installs after it has verified `mac_R`. Each side therefore knows, before installing, that the other side derived the same `K`. If the `CONFIRM` is lost or stripped, the responder has the key and the initiator does not, and the initiator reports a timeout. This last-message problem cannot be avoided. The timeout text tells the user to rerun the exchange. If the responder receives `ABORT` for an exchange it completed less than 600 seconds earlier (the completed-ID window, which covers the largest timeout), it tells the user that the peer reported a failure and that the key should be verified or the exchange rerun. It does not delete the key, because `ABORT` is unauthenticated.
- Messages that do not match an entry `(cid, peer, sid, expected type)` are ignored silently, except that a malformed message from a valid peer produces one local line `ReefCrypt ignored an invalid AEAD key exchange message from <nick>.` per peer per minute.
- Timeouts: an entry expires 180 seconds after creation, measured with `GetTickCount64`, on both sides and in every state. The DLL checks expiry on every call, and the script runs one timer per peer to report it, like the DH1080 timer (`fish_10.mrc:252-259,283`). `aead_keyx_timeout` changes the value (30 to 600 seconds).
- Duplicates and replays: an `INIT` whose `sid` matches a running entry or one completed in the last 600 seconds is ignored. A completed-ID cache keeps up to 64 entries. A replayed old `INIT` can at most start a responder entry that times out, because only the holder of `x_I` can produce a matching `REVEAL`.
- Limits: at most one entry per `(cid, peer)`, and at most 16 entries in total. When the table is full, a new `INIT` gets `ABORT busy` and one local line per minute.
- Simultaneous initiation: when an initiator in `I_WAIT_REPLY` receives an `INIT` from the same peer, it compares the two 32-byte commitments as unsigned big-endian numbers. If its own commitment is smaller, it ignores the peer's `INIT` and keeps waiting. If its own is larger, it wipes its initiator entry, cancels its timer and handles the peer's `INIT` as responder. Its own `/keyx` command counts as acceptance, with the same replacement consent the user gave at start. Both sides compare the same two values, so exactly one exchange survives regardless of nick order or case mapping. Equal commitments mean a reflected `INIT`, which is ignored.
- Nick changes: if the peer changes nick while an entry is open, the script cancels the entry and reports it. The exchange is not renamed. The local user's own nick changes do not matter, since nicks are not bound.
- Disconnect and unload: `on DISCONNECT` cancels all entries of that `cid`, like the existing pending cleanup (`fish_10.mrc:60-63`). `on UNLOAD` and `UnloadDll` wipe the whole table.
- Zeroisation: private keys are held as `EVP_PKEY` and freed with `EVP_PKEY_free`. `s`, `PRK`, `K`, `k_I`, `k_R`, the hex form of `K` and every temporary buffer are cleared with `OPENSSL_cleanse` (or the existing `SensitiveBytes` helper, `aead.cpp:58-61`) as soon as they are no longer needed and on every error path. `K` is never returned to the script.

## Existing keys

The exchange MUST NOT replace an existing AEAD key without explicit consent, and MUST NOT silently change how an existing conversation is protected.

- Initiator with an AEAD key for the peer on this network: `/keyx -aead` asks for confirmation in a dialog before anything is sent ("Replace the current AEAD key for Bob?"). Without a yes, nothing is sent.
- Responder with an AEAD key or a legacy ECB/CBC key for the peer on this network: the `INIT` is never auto-accepted, whatever `aead_keyx_accept` says. The user is told who asked and that the current key would be replaced (AEAD) or superseded for messages (legacy), and must run `/FiSH.aeadaccept <nick>` before the timeout. The step is a command because mIRC does not allow a modal `$input` dialog inside a remote event.
- Compare-and-set: at start (initiator) or acceptance (responder), the DLL records SHA-256 of the currently stored `aead_key` value, or "none". At install time it re-reads the entry and installs only if it still matches. Otherwise it aborts with `key_conflict`.
- A legacy key is kept. AEAD then takes precedence for regular `PRIVMSG` (`fish-main.cpp:425-476`, `fish-aead-v1.md:10,12`), while `NOTICE` and `TOPIC` keep their legacy settings. The install message says so. A later `/FiSH.removeaeadkey` returns to the legacy key, as today (`fish-aead-v1.md:9`).
- An AEAD key for the same nick on another network does not count as an existing key here. Today it blocks sends to that nick on this network (`fish-main.cpp:687-691`). Installing an exchanged key for this network removes that block.
- On rekey, AEAD v1 creates a new sending session for the new key (`fish-aead-v1.md:34`). Between the responder's install and the initiator's install, about one round trip, messages sealed under the new key reach a client still using the old one and are shown as unauthenticated. The script SHOULD suggest waiting for the confirmation message before typing.

## Accept policy

`aead_keyx_accept` in `[FiSH]`:

- `auto` (default): answer an `INIT` without asking, but only when no AEAD and no legacy key exists for the peer on this network. A stranger gains nothing from this. The stranger can only obtain a key for conversations with its own nick, and incoming plaintext from that nick is then marked as unauthenticated.
- `ask`: always require `/FiSH.aeadaccept`.
- `off`: never answer. The notice is hidden, and one local line says that a request from `<nick>` was ignored.

## Compatibility

New messages, as seen by each kind of receiver:

| Receiver | What happens with `DHAEAD1_*` |
| --- | --- |
| ReefCrypt 1.0.0 to 1.1.3 and FiSH 10 (mIRC) | The DLL returns the line unchanged (`fish-main.cpp:201-205,276-278`). The script's DH1080 handler returns without `haltdef` (`fish_10.mrc:289`), so mIRC shows an ordinary notice `-Alice- DHAEAD1_INIT AQEA...`. Nothing is stored and nothing is sent back. DH1080 state is untouched. |
| Mircryption, blowcrypt, FiSH-irssi, other DH1080 clients | Their handlers look for `DH1080_INIT` or `DH1080_FINISH`. The message is shown as an unknown notice or ignored. This was not tested against every client. The e2e matrix SHOULD cover the ones available. |
| ReefCrypt 1.2 with `aead_keyx_accept=off` | Hidden, one local line. |

- The notices carry only a random exchange ID, public keys, a hash and MACs. They contain no plaintext, no key material and no identifiers beyond what IRC already shows. They do show the peer that the sender runs ReefCrypt 1.2 or later.
- Only clients that implement this specification send these messages, so older senders are unaffected. ReefCrypt 1.2 sends them in clear even with `encrypt_notice=1` and a legacy key (`fish-main.cpp:875-877`). The AEAD-target `NOTICE` warning (`fish-main.cpp:651-670`) MUST skip text starting with `DHAEAD1_`, and SHOULD also skip `DH1080_` (see [Risks found](#risks-found-in-the-existing-code)).
- DH1080 is unchanged: tokens, ` CBC` suffix, regex, timers and tie-break (`fish_10.mrc:263-335`). An incoming `DH1080_INIT` for a peer with an AEAD key still writes a legacy key, as today. AEAD keeps precedence for `PRIVMSG`, so this does not weaken the AEAD conversation.
- `/keyx <nick>` keeps meaning DH1080. The AEAD exchange is `/keyx -aead <nick>` or `/FiSH.aeadkeyx <nick>`. On a pre-1.2 script, `/keyx -aead Bob` sends a DH1080 notice to the invalid nick `-aead`, which the server rejects with 401. Documentation SHOULD show `/FiSH.aeadkeyx` first for that reason.
- Stored keys: identical to `/FiSH.setaeadkey`. A `blow.ini` with an exchanged key works with ReefCrypt 1.1.x, which reads wrapped AEAD keys. The 1.1.0 initial AEAD release reads only raw hex if it predates wrapping (the compat fixtures decide this). The exchange adds no per-contact `blow.ini` items.
- A peer without support: the initiator reports after the timeout `Bob did not answer the AEAD key exchange. Bob's client may not support it, or the messages were blocked. No key was installed, and the conversation is still <plaintext | protected by the ECB/CBC key>.` Nothing falls back to DH1080.

## Downgrade and discovery

- No automatic fallback: an AEAD key exchange never starts DH1080, never installs a legacy key and never sends plaintext. Stripping, delaying or corrupting any message ends in a timeout or an abort that the user sees, with the current protection level stated. An existing AEAD key keeps blocking any fallback for `PRIVMSG` (`fish-aead-v1.md:10`).
- Forged `ABORT` messages (`declined`, `unsupported_version`, `busy`) are labelled as unauthenticated reports. The client MUST NOT suggest DH1080 as an automatic next step. It MAY mention `/keyx` as a manual, weaker alternative, with the warning that DH1080 gives no integrity and no verification code.
- No advertisement: v1 adds no capability flag to DH1080 notices, CTCP `VERSION`, `USERINFO` or message tags. Adding a token to `DH1080_INIT` would break the strict regex in every released ReefCrypt script (`fish_10.mrc:291`) and therefore DH1080 with them. An advertisement could also be stripped or forged by the same party that could strip the exchange, so it cannot protect against downgrade, and it would fingerprint users to anyone. Support is discovered only by an explicit user request, answered or not.
- Version: there is exactly one version, with no negotiation, so there is nothing to downgrade.

## Security considerations

- Man in the middle: without comparing the verification code, the exchange is as open to a man in the middle as DH1080 (`SECURITY.md:82-93`). This includes the IRC server, network operators, bouncers, and anyone able to read and change the traffic between a client and its server, for example on a plaintext connection. TLS to the server does not help against the server itself. The two users MUST compare all 12 digits by voice, in person or over another authenticated channel. Then a man in the middle is detected except with probability about 2^-40 per attempted exchange. Every attempt is a visible exchange. The commitment makes offline search for a matching code impossible: on the leg where the attacker is responder, it chooses its key before the initiator's key is revealed. On the leg where it is initiator, it commits before the responder's key is sent.
- The verification code is not secret and can be read out in public. Comparing it over IRC proves nothing.
- Identity: a verified code proves that both clients hold the same `K`. It says nothing about nicks. As in AEAD v1, each holder can create messages attributed to any nick (`fish-aead-v1.md:12`).
- Key confirmation (`mac_I`, `mac_R`) detects accidental corruption and an attacker who changes only some messages. It does not detect a full man in the middle, which knows both keys.
- Forward secrecy: X25519 keys are ephemeral and wiped, so recorded exchange messages cannot be decrypted later. `K` itself is stored in `blow.ini` in recoverable form (`fish-aead-v1.md:9`) and protects all messages until it is replaced. Rekeying and removing old keys is the only form of forward secrecy for messages.
- Denial of service: anyone can send `INIT`, which costs one X25519 key generation, one stored entry and one `REPLY` under `auto`. The table limit and the per-peer limit bound the cost, and the timer bounds its lifetime. Unauthenticated `ABORT` can cancel a running exchange, which a party able to drop messages can do anyway.
- Nick takeover: someone who takes a peer's nick can run an exchange under that nick. Under `auto` this only works for nicks without keys. For nicks with keys it needs the local user's explicit acceptance, and the code comparison then fails. DH1080 today overwrites a legacy key silently in this case (`fish_10.mrc:321-330`). This specification does not change DH1080.
- Randomness: key pairs, `sid` and nothing else come from `RAND_bytes` or OpenSSL keygen. On RNG or keygen failure the exchange does not start, or is aborted.
- Side channels: X25519 comes from OpenSSL. Comparisons of commitments, MACs and the all-zero check are constant time. The verification code is shown only in the local window, never sent.

## Multiple clients and reflection

- A bouncer may attach several clients to the responder's nick. All of them receive `INIT`, and each may send a `REPLY`. The initiator accepts the first valid `REPLY` for the `sid` and ignores later ones. Its `REVEAL` carries `ref`, so the other clients see that it does not answer their `REPLY`, drop their entry with a local note, and send nothing. Only one of the responder's clients gets the key. The user can rerun the exchange from the client they use, or copy the key with `/FiSH.setaeadkey` after checking the verification code.
- Several clients attached to the initiator's nick all see `REPLY` and `CONFIRM`. Only the one with an entry for the `sid` acts.
- Reflection: an `INIT` reflected back to its sender has an equal commitment and is ignored. Separate confirmation keys for the two roles mean a reflected MAC never verifies.

## User interface (mIRC script)

Commands:

```text
/keyx -aead [nick]          start an AEAD key exchange (the query nick when omitted)
/FiSH.aeadkeyx [nick]       same
/FiSH.aeadaccept <nick>     accept a pending request (needed when a key already exists or the policy is ask)
/FiSH.aeaddecline <nick>    decline it, sends ABORT declined
/FiSH.aeadcancel [nick]     cancel an exchange you started or accepted
/FiSH.aeadverify [target]   show the verification code of the stored AEAD key (query or channel)
/FiSH.verify [target]       alias of /FiSH.aeadverify
```

Messages (wording indicative):

```text
ReefCrypt started an AEAD key exchange with Bob.
Bob wants to set up an AEAD key with you. It would replace your current AEAD key.
  Type /FiSH.aeadaccept Bob within 3 minutes to accept, or ignore this request.
ReefCrypt established an AEAD key with Bob. Verification code: 850 382 085 019
  Compare all 12 digits with Bob by voice or in person. Until you do, the IRC server or
  anyone between you could be reading this conversation.
  Your ECB/CBC key for Bob is kept for NOTICE. Messages now use AEAD.
ReefCrypt: Bob did not answer the AEAD key exchange. ... No key was installed. ...
ReefCrypt: Bob reported that the AEAD key exchange failed (confirmation_failed). This report is not authenticated. No key was installed.
```

Menus: *ReefCrypt > AEAD > Start AEAD key exchange* (queries and nicklist only) and *ReefCrypt > AEAD > Show verification code*.

`blow.ini` options in `[FiSH]`:

| Option | Values | Default | Meaning |
| --- | --- | --- | --- |
| `aead_keyx_accept` | `auto`, `ask`, `off` | `auto` | Responder policy, see [Accept policy](#accept-policy). |
| `aead_keyx_timeout` | 30 to 600 | 180 | Seconds before a running exchange expires. Mainly for tests. |

No per-contact items are added.

## Test vectors

Computed with an independent Python implementation (standard-library `hashlib` and `hmac`, and an RFC 7748 Montgomery ladder). That implementation was first checked against the RFC 7748 section 6.1 X25519 vectors, RFC 5869 test case 1, and the AEAD v1 reference traffic key (`fish-aead-v1.md:54`). The implementation MUST reproduce these with OpenSSL in `tests/`. The private keys are the RFC 7748 section 6.1 Alice (initiator) and Bob (responder) keys.

```text
initiator private   77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
responder private   5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb
X_I                 8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
X_R                 de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
sid                 000102030405060708090a0b0c0d0e0f
commit              3a1d74db1619c7cf1b8a5ccd9e22267e4c90189e14c6198ed530411854d51399
INIT body           0101000102030405060708090a0b0c0d0e0f3a1d74db1619c7cf1b8a5ccd9e22267e4c90189e14c6198ed530411854d51399
REPLY body          0102000102030405060708090a0b0c0d0e0fde9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
s                   4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
TH                  00183441d8b0cd6a75747ae3162624a82aadfe65ecfe5364403e87f7153bc3c9
PRK                 ffa12491ba2dcd3b6d8aa738ae655b7beae71e40b089a1dc5dcb5b4f033bed1c
K                   e189247eb15d06a5fa25b7179c0f9a182d7737f0675e54147b50adc00d7e0965
k_I                 8263a6944e8c493818bf1acd49fd9e3b18a758e8d33227f3c018952df58c9adc
k_R                 6106a78e227a3728656a38492d96d3cfd215e87d13ed40900f5c203a9aaa9f52
mac_I               b3e2254bd3e06917d279a3a5c07a75ee
mac_R               e5090011b5f3500366e736c528eeff36
ref                 f9a3fde090dd3ac0
REVEAL body         0103000102030405060708090a0b0c0d0e0ff9a3fde090dd3ac08520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6ab3e2254bd3e06917d279a3a5c07a75ee
CONFIRM body        0104000102030405060708090a0b0c0d0e0fe5090011b5f3500366e736c528eeff36
ABORT body          0105000102030405060708090a0b0c0d0e0f03   (confirmation_failed)

DHAEAD1_INIT AQEAAQIDBAUGBwgJCgsMDQ4POh102xYZx88bilzNniImfkyQGJ4UxhmO1TBBGFTVE5k
DHAEAD1_REPLY AQIAAQIDBAUGBwgJCgsMDQ4P3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08
DHAEAD1_REVEAL AQMAAQIDBAUGBwgJCgsMDQ4P-aP94JDdOsCFIPAJiTCnVHSLfdy0PvdaDb86DSY4GvTrpKmOqptOarPiJUvT4GkX0nmjpcB6de4
DHAEAD1_CONFIRM AQQAAQIDBAUGBwgJCgsMDQ4P5QkAEbXzUANm5zbFKO7_Ng
DHAEAD1_ABORT AQUAAQIDBAUGBwgJCgsMDQ4PAw

SAS bytes (K)       3c19e3ad5a963b9b
SAS (K)             850 382 085 019

AEAD v1 reference conversation key 000102...1f (fish-aead-v1.md:49):
SAS bytes           40bc7211cdcf931a
SAS                 734 841 934 618
```

Negative vectors the tests MUST include, with the expected result "abort, nothing installed, no key material in any output":

- `X_R` or `X_I` equal to the u-coordinates 0, 1, `e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800` and the other RFC 7748 low-order points. With the initiator private key above, all of them give an all-zero `s`.
- `X_R` equal to `X_I`.
- One flipped bit in each of `commit`, `X_I` in `REVEAL` (commitment mismatch), `ref`, `mac_I`, `mac_R`, `sid` and `type`.
- Every body length plus or minus one, padded Base64url, non-canonical final character, `+` or `/` instead of `-` or `_`, a lower-case token, two spaces, trailing text, a 129-byte line, and version 0x02 (which must produce `ABORT unsupported_version` for `INIT` only).
- Simultaneous `INIT` in both orders, including equal commitments.
- Replayed `INIT` (same `sid`) during and after an exchange, a second `REPLY` for the same `sid`, a `REVEAL` with another `ref`, and an `ABORT` with an unknown `sid`.

## Implementation acceptance

- Deterministic unit tests reproduce every vector above with OpenSSL. They use injectable RNG and clock hooks, as the AEAD v1 tests do for the clock.
- State-machine tests cover every transition in the tables, timeouts at the boundary, table limits, compare-and-set conflicts, and wiping (a debug build checks that freed buffers were cleared).
- mIRC loopback tests capture the wire and confirm that no `DHAEAD1_` line is ever Blowfish-encrypted, that no line contains key material, and that a stripped or tampered exchange never installs a key or changes the conversation's mode.

## Channels

Channels are out of scope for v1 of the exchange. A group key needs a decision about who belongs to the group. IRC membership is controlled by the server and changes all the time. A pairwise exchange per member would give each pair a different key, while AEAD v1 needs one shared key per channel (`fish-aead-v1.md:7`). A sound later design is key transport: one member generates the channel key with `/FiSH.genaeadkey` and sends it to each member inside an AEAD v1 query that was set up by this exchange and verified with its code. That needs a new authenticated payload type inside AEAD v1 queries, a decision about who may rotate the key, and handling for members who leave. It should be specified separately.

## Implementation plan

Order of work. Each step lands with its tests.

1. New module `fish_10/src/aead_keyx.cpp` and `aead_keyx.h`, with no mIRC dependency: Base64url codec (reuse or share the codec in `aead.cpp:35` and the code around it), body encode and parse, key schedule, SAS, and a state table with injectable RNG and clock. It uses OpenSSL 3.5 `EVP_PKEY_X25519`, `EVP_PKEY_derive`, `EVP_KDF` HKDF (as `aead.cpp:285-303` already does), `EVP_Q_digest`, `EVP_Q_mac` or `HMAC`, `CRYPTO_memcmp` and `OPENSSL_cleanse`.
2. Unit tests: `tests/aead-keyx-test.cpp` and `tests/test-aead-keyx.ps1`, modelled on `tests/test-aead.ps1` and `tests/aead-test.cpp`, covering all vectors and negative cases above. Add them to `.github/workflows/win32.yml` next to the AEAD tests.
3. DLL exports in `fish_10/src/fish-main.cpp`. Each takes and returns space-separated tokens, never key material, and checks `s_engineRegistered` like `FiSH_WriteAeadKey10` (`fish-main.cpp:1040`):
   - `FiSH_AeadKx_Start <cid> <network> <nick> <replace 0|1>` returns `send <text>` or `error <reason>` (`has_aead_key`, `busy`, `rng`, `network`).
   - `FiSH_AeadKx_Receive <cid> <network> <nick> <text>` returns `ignore`, `send <text>`, `ask <aead|legacy|policy>`, `refused`, `installed <sas> [<text>]`, `failed <reason> [<text>]`, `peer_abort <reason>`, `other_client` or `invalid`.
   - `FiSH_AeadKx_Accept <cid> <network> <nick>` returns `send <text>` or `error`. `FiSH_AeadKx_Decline` and `FiSH_AeadKx_Cancel <cid> <nick> <reason>` return `send <ABORT text>` or `none`. `FiSH_AeadKx_Expired <cid> <nick>` returns `expired` or `running`. `FiSH_AeadKx_Reset <cid>` clears all entries of a connection.
   - `FiSH_AeadVerify <network> <target>` returns the 12-digit code or `none`. It reads the key with `GetAeadKey` and wipes it.
   - Install goes through `CBlowIni::SetAeadKey` (`blowini.cpp:500-525`) after the compare-and-set check. No change to `blowini.cpp` is required. A small `GetAeadKeyHash` helper is optional.
   - In `OnOutgoingAead`, skip the NOTICE warning for text starting with `DHAEAD1_` (and `DH1080_`) (`fish-main.cpp:651-670`). Keep the legacy `DH` exemption (`fish-main.cpp:875-877`) unchanged. `UnloadDll` wipes the table.
4. `fish_10.mrc`:
   - Change `alias keyx` (`fish_10.mrc:261`) to route `-aead` to `FiSH.aeadkeyx`, and leave everything else on `FiSH.DH1080_INIT`.
   - Add `FiSH.aeadkeyx`, `FiSH.aeadaccept`, `FiSH.aeaddecline`, `FiSH.aeadcancel`, `FiSH.aeadverify` and `FiSH.verify`. Reuse `fish10.dh.peer.valid` (`fish_10.mrc:245-250`), `fish10.aead.ready` and `$network` (`fish_10.mrc:158-163`).
   - Add a new `on ^*:NOTICE:DHAEAD1_*:?:` handler that does `haltdef` for well-formed tokens from valid peers and calls `FiSH_AeadKx_Receive`. Send replies with `.notice`.
   - Add timers named like `fish10.dh.timer` with an `aeadkx.` prefix, cancellation in `on NICK` (`fish_10.mrc:343-352`), `on DISCONNECT` (`fish_10.mrc:60-63`) and `on UNLOAD` (`fish_10.mrc:48-52`), plus the menu entries (`fish_10.mrc:564-568`).
   - The existing DH1080 aliases and handler stay byte-for-byte unchanged.
5. mIRC e2e (`tests/mirc/run-mirc-e2e.ps1`, after S9):
   - S10 AEAD key exchange in a query: the same verification code on both sides, `[AEAD]` messages both ways, a wire check that the four notices are plaintext `DHAEAD1_` lines and nothing else.
   - S11 an existing AEAD key: an `INIT` is not auto-accepted, `/FiSH.aeadaccept` completes, and the key changes on both sides.
   - S12 a legacy key with `encrypt_notice=1`: the notices go out unencrypted, and afterwards `PRIVMSG` is AEAD while `NOTICE` stays `+OK`.
   - S13 stripping: an `ircd.py` option drops `DHAEAD1_` lines (or only `CONFIRM`). The initiator reports a timeout, no key is installed on the initiator side, DH1080 is not started, and the mode is unchanged.
   - S14 tampering: flip a byte in `REPLY` or `REVEAL`. `confirmation_failed`, nothing installed.
   - S15 simultaneous `/keyx -aead` from both sides: one key results.
   - S16 cross-version with `-PeerBuild` 1.1.2: Bob shows a plain notice and stores nothing, Alice times out, and a following DH1080 `/keyx` still succeeds.
   - `ircd.py` needs a small filter hook for S13 and S14. Use `aead_keyx_timeout=30` to keep the run short.
6. Compatibility matrix (`tests/compat`, `docs/development/tests.md:64-75`): the frame and fixture formats are unchanged, so existing fixtures stay valid and are not regenerated. Add a record that a `blow.ini` key installed by the exchange is read by each listed release that supports wrapped AEAD keys, and add the 1.2.0 row when it is released.
7. Documentation: publish this file as `docs/fish-aead-keyx-v1.md` and add it to the `mkdocs.yml` nav. Update `docs/usage/key-exchange.md:60` and `docs/usage/aead.md:24`, which say that no exchange provisions AEAD keys. Update `docs/usage/commands.md`, `docs/configuration/blow-ini.md`, `README.md` and the MITM section of `SECURITY.md`, and add a NEWS entry.

## Risks found in the existing code

- The DH1080 private key passes through mIRC script variables and a hash table as text (`fish_10.mrc:281-282,312,321`, `fish-main.cpp:972-1008`). Any other loaded script can read it, and it is not wiped. The AEAD exchange keeps its secrets in the DLL for this reason.
- `/keyx` to a contact that has an AEAD key prints "NOTICE is not protected by AEAD" for the `DH1080_INIT` notice itself (`fish-main.cpp:651-670`), which is misleading.
- A DH1080 responder overwrites an existing legacy key without asking (`fish_10.mrc:321-330`). Whoever holds the peer's nick can replace it.
- The DH1080 tie-break uses `$sorttok` on nicks (`fish_10.mrc:316`), and pending items use `$lower` (`fish_10.mrc:231-233`). Neither follows RFC 1459 case mapping. This is a minor edge case.
- `FiSH_DelAeadKey10` does not check `s_engineRegistered`, unlike the write and generate exports (`fish-main.cpp:1040,1055,1064-1072`).
- AEAD commands use `$network` (`fish_10.mrc:158-174`) while legacy keys use the raw `NETWORK` token (`fish_10.mrc:55-68`). The DLL assumes that its `AeadNetworkName` filter matches mIRC's `$network` filtering (`fish-main.cpp:47-58`). If they ever differ, keys installed by the script would not be found by the socket hook. The exchange inherits this assumption and should be tested on a network whose `NETWORK` token contains filtered characters.

## References

- [Langley, Hamburg and Turner, RFC 7748, January 2016](https://www.rfc-editor.org/rfc/rfc7748) (X25519 and section 6.1 checks)
- [Krawczyk and Eronen, RFC 5869, May 2010](https://www.rfc-editor.org/rfc/rfc5869)
- [Josefsson, RFC 4648, October 2006](https://www.rfc-editor.org/rfc/rfc4648#section-5)
- [Zimmermann, Johnston and Callas, RFC 6189 (ZRTP), April 2011](https://www.rfc-editor.org/rfc/rfc6189) (hash commitment and short authentication strings)
- [Kalt, RFC 2812, April 2000](https://www.rfc-editor.org/rfc/rfc2812#section-2.3)
- [OpenSSL 3.5 EVP_PKEY-X25519](https://docs.openssl.org/3.5/man7/EVP_PKEY-X25519/) and [EVP_KDF-HKDF](https://docs.openssl.org/3.5/man7/EVP_KDF-HKDF/)
- [FiSH AEAD v1](fish-aead-v1.md)
