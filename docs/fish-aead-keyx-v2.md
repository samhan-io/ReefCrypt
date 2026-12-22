# FiSH AEAD key exchange v2 (hybrid)

Status: implemented in ReefCrypt 1.3. This specification defines `FiSH-AEAD-KX2`, which adds ML-KEM-768 to the X25519 exchange [`FiSH-AEAD-KX1`](fish-aead-keyx-v1.md). It produces a FiSH AEAD v1 conversation key for a private chat, stored and used like any other. Everything that this document does not mention is as in version 1: transport, Base64url, header, commitment, verification code, abort reasons, consent for existing keys, accept policy, nick handling and limits.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

## Purpose

Somebody who records a version 1 exchange today and has a large quantum computer later could break X25519 and read the conversation. The hybrid key stays secret unless both X25519 and ML-KEM-768 are broken.

It does not protect against an active attacker who has such a computer during the exchange, and it does not replace the comparison of the verification code. An attacker in the middle can still run one exchange with each user. Only the comparison shows it.

## Message order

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

The 12-digit code is only strong if nobody can choose a value after learning everything else that goes into it. Whoever encapsulates chooses fresh randomness after seeing the ML-KEM key, so an ML-KEM key or ciphertext next to `REVEAL` would let an attacker search offline for a matching code. Therefore the initiator's X25519 key, committed in `INIT`, stays hidden until every other value is fixed:

- An attacker who answers the initiator must fix `X_R` and `ct` before seeing `X_I`.
- An attacker who starts with the responder has committed to `X_I` before seeing `X_R`, and the responder adds fresh randomness in `ct` after `ek`.

An implementation MUST NOT send `DHAEAD2_REVEAL` before it holds all six ciphertext parts.

## Offer

`DHAEAD1_INIT` is unchanged. An initiator that can run this exchange builds the exchange ID like this:

```text
sid = r || first 8 bytes of SHA-256("FiSH-AEAD-KX hybrid offer" || r)       r = 8 random bytes
```

A version 1 client treats `sid` as 16 opaque bytes and answers with `DHAEAD1_REPLY`. A client that recognises the offer and can run this exchange answers with `DHAEAD2_REPLY`. An ordinary random `sid` looks like an offer with probability 2^-64.

| Initiator | Responder | Exchange |
| --- | --- | --- |
| Hybrid | Hybrid | Hybrid |
| Hybrid | Version 1, or without ML-KEM | X25519 (`DHAEAD1_*`) |
| Version 1, or without ML-KEM | Hybrid | X25519 (`DHAEAD1_*`) |
| Hybrid | No key exchange | No answer, timeout |

A client MUST tell its user which exchange produced the key. ReefCrypt shows one of:

```text
Key exchange used: X25519 + ML-KEM-768 (post-quantum).
Key exchange used: X25519 only. Bob's client did not offer the post-quantum exchange.
Key exchange used: X25519 only. The OpenSSL library loaded by mIRC (3.4.1) has no ML-KEM.
Key exchange used: X25519 only. The post-quantum exchange is turned off here (aead_keyx_hybrid).
```

A client MUST NOT start a second attempt with X25519 by itself after a failed hybrid exchange.

### If the offer is removed

- An attacker changes `sid` in `INIT`, so that the responder does not see the offer. The commitment covers `sid`, so the check of `REVEAL` fails and nothing is installed.
- An attacker turns `DHAEAD2_REPLY` into `DHAEAD1_REPLY`. The initiator goes on with X25519, but the responder waits for `DHAEAD2_EK` and receives `DHAEAD1_REVEAL`. It MUST end the exchange, install nothing and warn the user.

In the second case `ref` in `DHAEAD1_REVEAL` tells what happened. If it is the hash of the responder's own `REPLY` body with the version byte 0x01, that `REPLY` was rewritten on the way: the responder sends `ABORT confirmation_failed`. Otherwise another client on the same nick may have answered first, for example behind a bouncer. The responder then ends its exchange without sending anything, because an `ABORT` would break the exchange of the other client.

## Wire format

The [transport rules of version 1](fish-aead-keyx-v1.md#transport) apply. The header is the same 18 bytes with `version = 0x02`.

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

- `ABORT` is `DHAEAD1_ABORT` in both exchanges.
- Every length is fixed by type and index. Any other length, version, type or index is invalid.
- With 311 characters, a reserve of 128 bytes for the relay prefix and `NOTICE nick :`, nicks of up to 62 bytes fit in 512 bytes. A sender MUST check this before the first part and end the exchange instead of cutting a line.
- `ref` in every part makes the other clients on the same nick drop out before they answer.

## Key schedule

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

`INIT` and `REPLY` are the decoded bodies (50 bytes each). All inputs have fixed lengths. `commit` and the verification code are computed as in version 1.

- An all-zero `s_x` ends the exchange.
- An `ek` with coefficients out of range is refused on import. The exchange ends with `confirmation_failed`.
- A changed `ct` does not make decapsulation fail. ML-KEM returns an unrelated secret, and the MAC check fails.
- MACs and the commitment are compared in constant time. Nothing is stored before they match.

## States, loss and pacing

| Role | State | Accepts | Then |
| --- | --- | --- | --- |
| Initiator | `wait_reply` | `DHAEAD2_REPLY` | Creates the ML-KEM key, sends six `EK`, goes to `wait_ct`. |
| Responder | `wait_ek` | six `DHAEAD2_EK` | Encapsulates, sends six `CT`, goes to `wait_reveal`. |
| Initiator | `wait_ct` | six `DHAEAD2_CT` | Decapsulates, sends `REVEAL`, goes to `wait_confirm`. |
| Responder | `wait_reveal` | `DHAEAD2_REVEAL` | Checks, installs, sends `CONFIRM`. |
| Initiator | `wait_confirm` | `DHAEAD2_CONFIRM` | Checks, installs. |

- Parts may arrive in any order. The first part with an index is kept. Later parts with that index are ignored, identical or not: if the first one was forged, the MAC check fails.
- A part is accepted only from the peer, with the right `sid` and `ref`, and in the right state. `CT` is ignored until all `EK` parts have been sent, and `REVEAL` until all `CT` parts have been sent.
- An `EK` with another `ref` means that the initiator goes on with another client. The responder drops out and sends nothing. A `CT` with another `ref` is ignored.
- There is no retransmission. If a server drops a line, the exchange times out and the user runs it again.
- The first part leaves at once and the next ones every 2 seconds, the rate of RFC 1459 flood control. Six parts take 10 seconds.
- At most two exchanges per connection send parts at the same time. One more ends with `ABORT busy`, so that a stranger cannot make the client flood itself off the server.
- From `DHAEAD2_REPLY` on, the deadline is at least 90 seconds away, even with a shorter `aead_keyx_timeout`.
- Every end of an exchange wipes the private keys, the shared secrets and the buffers, and stops the parts. This includes cancel, timeout, nick change, disconnect and unload.

## Configuration

| `[FiSH]` option | Default | Meaning |
| --- | --- | --- |
| `aead_keyx_hybrid` | `auto` | `auto`: hybrid when both sides can. `require`: end the exchange instead of using X25519 only. `off`: never offer or answer hybrid. Any other value counts as `require`. |

With `require`, a client that gets a version 1 answer or request sends `ABORT declined` and tells its user why.

ReefCrypt uses the OpenSSL library that mIRC has loaded. ML-KEM needs OpenSSL 3.5 or later, and ReefCrypt looks for it when it runs. With an older 3.x library, exchanges use X25519 only. `/fishdebug` shows the version and whether ML-KEM is available.

## Limits

- `DHAEAD2_*` messages are public. Everyone who relays them sees that a hybrid exchange takes place.
- The parts are not authenticated by themselves. Somebody who can send notices with the peer's nick, and who sees `sid` and `ref`, can make an exchange fail, but not make it succeed with another key unnoticed.
- A version 1 client on the same nick, for example behind the same bouncer, shows the `DHAEAD2_*` notices as ordinary text.
- Messages encrypted with the key use AEAD v1 as before. The exchange protects the key, and a key kept in `blow.ini` can be read by whoever gets that file.

## Test vectors

The X25519 private keys are those of the [version 1 vectors](fish-aead-keyx-v1.md#test-vectors). ML-KEM key generation uses the 64-byte seed `d || z` = `00 01 ... 3f`, encapsulation the randomness `m` = `40 41 ... 5f`. In OpenSSL these are the parameters `seed` and `ikme`. `r` = `0001020304050607`. The initiator has nick `Alice`, the responder `Bob`.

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
