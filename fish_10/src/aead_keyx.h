#pragma once

// FiSH-AEAD-KX1: interactive X25519 key exchange that provisions FiSH AEAD v1 query keys.
// See docs/fish-aead-keyx-v1.md. FiSH-AEAD-KX2 adds ML-KEM-768 to it when both sides can, see
// docs/fish-aead-keyx-v2.md. This module has no mIRC dependency. Private keys, shared
// secrets and the conversation key never leave it, except through KeyStore::InstallAeadKey.

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace fish_aead_kx
{
using Bytes32 = std::array<unsigned char, 32>;
using Sid = std::array<unsigned char, 16>;

inline constexpr std::string_view TokenPrefix = "DHAEAD1_";
inline constexpr std::string_view HybridTokenPrefix = "DHAEAD2_";
// Receivers reject longer message texts.
inline constexpr std::size_t MaxTextLength = 128;
inline constexpr std::size_t MaxHybridTextLength = 311;
inline constexpr unsigned DefaultTimeoutSeconds = 180;
inline constexpr unsigned MinTimeoutSeconds = 30;
inline constexpr unsigned MaxTimeoutSeconds = 600;
// Running exchanges in one process, over all connections.
inline constexpr std::size_t MaxEntries = 16;
// Completed exchange IDs remembered to ignore duplicated INIT messages.
inline constexpr std::size_t MaxCompleted = 64;
inline constexpr unsigned CompletedSeconds = 600;
// A responder that receives ABORT up to this long after installing tells the user. It covers
// the largest exchange timeout, after which an initiator that lost CONFIRM sends ABORT.
inline constexpr unsigned AbortAfterInstallSeconds = CompletedSeconds;
// The ML-KEM key and ciphertext are sent in this many parts, paced by the script.
inline constexpr unsigned HybridParts = 6;
// Hybrid exchanges that may send their parts at the same time on one connection.
inline constexpr std::size_t MaxHybridSenders = 2;
// Time left at least once a hybrid REPLY has been sent or received.
inline constexpr unsigned HybridMinSeconds = 90;

enum class Policy { Auto, Ask, Off };
// Auto: X25519 and ML-KEM-768 when both sides can. Require: never X25519 alone. Off: never hybrid.
enum class Hybrid { Auto, Require, Off };

struct Config
{
	Policy policy = Policy::Auto;
	unsigned timeoutSeconds = DefaultTimeoutSeconds;
	// Off here so that an engine without configuration runs the plain 1.2 exchange. The
	// default of aead_keyx_hybrid is auto.
	Hybrid hybrid = Hybrid::Off;
};

// The stored AEAD key of a contact, compared before installing (compare-and-set).
struct KeyState
{
	bool present = false;
	// SHA-256 of the stored value when present.
	Bytes32 digest{};

	bool operator==(const KeyState& other) const;
};

// Storage of AEAD and legacy keys. Calls are made with the engine lock held.
class KeyStore
{
public:
	virtual ~KeyStore() = default;
	// Returns false if the stored state cannot be determined.
	virtual bool ReadAeadKeyState(const std::string& network, const std::string& nick, KeyState& state) = 0;
	virtual bool HasLegacyKey(const std::string& legacyNetwork, const std::string& nick) = 0;
	// Another network has a key for this name, or a contact with a key changed nick to it. The server
	// chooses the network name, so that alone must not make this look like a contact without a key.
	virtual bool HasKeyElsewhere(const std::string&) { return false; }
	// Stores 64 lowercase hexadecimal characters, exactly like /FiSH.setaeadkey.
	virtual bool InstallAeadKey(const std::string& network, const std::string& nick, const std::string& hex) = 0;
};

// Fills a KeyState for a stored key value (empty means no key).
bool StateOfStoredValue(std::string_view value, KeyState& state);

// Every engine call answers "<event> <detail> [<notice text>]". The optional notice text
// must be sent to the peer as one NOTICE. detail is a single token, "-" when unused.
struct Result
{
	std::string event;
	std::string detail = "-";
	std::string text;

	std::string Format() const;
};

class Engine
{
public:
	explicit Engine(KeyStore& store);
	~Engine();
	Engine(const Engine&) = delete;
	Engine& operator=(const Engine&) = delete;

	// "send - <INIT>" or "error <has_aead_key|busy|pending|full|network|invalid|rng|no_hybrid>".
	Result Start(const std::string& cid, const std::string& network, const std::string& nick, bool replace,
		const Config& config);
	// See the specification for the events.
	Result Receive(const std::string& cid, const std::string& network, const std::string& legacyNetwork,
		const std::string& nick, std::string_view text, const Config& config);
	// "send - <REPLY>" or "error <none|rng>".
	Result Accept(const std::string& cid, const std::string& nick);
	// "send - <ABORT declined>" or "none".
	Result Decline(const std::string& cid, const std::string& nick);
	// reason: "cancelled" or "timeout". "send <state> <ABORT>" or "none".
	Result Cancel(const std::string& cid, const std::string& nick, const std::string& reason);
	// "expired <state> <ABORT timeout>", "running <seconds left>" or "none".
	Result Expired(const std::string& cid, const std::string& nick);
	// "part <parts left after this one> <EK or CT>" or "none". Called at a steady pace after
	// Receive answered "parts".
	Result Next(const std::string& cid, const std::string& nick);
	// What the last completed exchange with this peer used: "hybrid", "x25519 <peer|off>",
	// "x25519 openssl <version>" or "none".
	Result Method(const std::string& cid, const std::string& nick);
	// "none", "wait_reply", "wait_ct", "wait_confirm", "wait_accept", "wait_ek" or "wait_reveal".
	std::string Status(const std::string& cid, const std::string& nick);
	// Wipes every exchange of a connection, or all of them.
	void Reset(const std::string& cid);
	void ResetAll();
	// Number of live exchanges (tests and diagnostics).
	std::size_t Running();

private:
	struct Impl;
	std::unique_ptr<Impl> m_impl;
};

// True if the OpenSSL library in this process has ML-KEM-768. Tested once.
bool HybridAvailable();
// Version of the OpenSSL library in this process, for example "3.5.9".
std::string OpenSslVersion();
// True for a complete key exchange notice: a known token, one space and only Base64url.
bool IsExchangeNotice(std::string_view text);

// RFC 1459 case folding of a nick ([]\~ equal {}|^).
std::string FoldNick(std::string_view nick);

// 12 decimal digits (FiSH-AEAD1 key verification) of a 64-character hexadecimal key.
bool VerificationCode(std::string_view keyHex, std::string& digits);
// 16 hexadecimal characters stored as aead_verified: identifies the verified key without revealing it.
bool VerifiedTag(std::string_view keyHex, std::string& tag);
// 16 hexadecimal characters stored as aead_verified_nick: the same for one nick only.
bool VerifiedNickTag(std::string_view keyHex, std::string_view nick, std::string& tag);

// Building blocks, exposed for the test vectors.
namespace protocol
{
// EncapsulationKey and Ciphertext exist in the hybrid exchange only.
enum Type : unsigned char { Init = 1, Reply = 2, Reveal = 3, Confirm = 4, Abort = 5, EncapsulationKey = 6, Ciphertext = 7 };
enum Reason : unsigned char
{
	Declined = 1, Busy, ConfirmationFailed, UnsupportedVersion, Timeout, Cancelled, KeyConflict, Invalid
};

bool PublicKey(const Bytes32& privateKey, Bytes32& publicKey);
// Fails for an all-zero shared secret (low-order or small-subgroup input).
bool SharedSecret(const Bytes32& privateKey, const Bytes32& peerPublic, Bytes32& secret);
bool Commitment(const Sid& sid, const Bytes32& initiatorPublic, Bytes32& commitment);
bool TranscriptHash(const unsigned char* init, const unsigned char* reply, const Bytes32& initiatorPublic,
	Bytes32& transcript);
// PRK, K, k_I, k_R from the shared secret and the transcript hash.
bool Schedule(const Bytes32& secret, const Bytes32& transcript, Bytes32& prk, Bytes32& key,
	Bytes32& initiatorKey, Bytes32& responderKey);
// First 16 bytes of HMAC-SHA-256.
bool Mac16(const Bytes32& key, const unsigned char* data, std::size_t size, std::array<unsigned char, 16>& mac);
bool CodeBytes(const Bytes32& key, std::array<unsigned char, 8>& bytes);
std::string Encode(Type type, const unsigned char* body, std::size_t size);
// Strict parse of a message text. On success, type is the token's type and body the decoded payload.
bool Parse(std::string_view text, Type& type, std::string& body);
const char* ReasonName(unsigned char reason);

// Hybrid exchange (X25519 and ML-KEM-768).
inline constexpr std::size_t EncapsulationKeySize = 1184;
inline constexpr std::size_t CiphertextSize = 1088;
inline constexpr std::size_t PartSize = 198;

// Replaces the last 8 bytes of an exchange ID with the hybrid offer for the first 8.
bool MarkOffer(Sid& sid);
bool IsOffer(const Sid& sid);
// ek has EncapsulationKeySize bytes and ct CiphertextSize bytes.
bool HybridTranscriptHash(const unsigned char* init, const unsigned char* reply, const unsigned char* ek,
	const unsigned char* ct, const Bytes32& initiatorPublic, Bytes32& transcript);
bool HybridSchedule(const Bytes32& secret, const Bytes32& kemSecret, const Bytes32& transcript, Bytes32& prk,
	Bytes32& key, Bytes32& initiatorKey, Bytes32& responderKey);
std::string EncodeHybrid(Type type, const unsigned char* body, std::size_t size);
// Strict parse of a DHAEAD2_ text, including the header and the length.
bool ParseHybrid(std::string_view text, Type& type, std::string& body);
}

#ifdef FISH_AEAD_KX_TEST
namespace test
{
// The next key pair generated in this process uses this private key.
void QueuePrivateKey(const Bytes32& privateKey);
// The next exchange ID generated in this process.
void QueueSid(const Sid& sid);
// Fixed monotonic clock in milliseconds, or 0 for GetTickCount64.
void SetClock(std::uint64_t milliseconds);
// The next ML-KEM key pair is generated from this seed (d || z).
void QueueKemSeed(const std::array<unsigned char, 64>& seed);
// The next encapsulation uses this randomness (m).
void QueueKemRandomness(const Bytes32& randomness);
// 1 or 0 replaces the result of the ML-KEM check, -1 restores it.
void SetHybridAvailable(int available);
}
#endif
}
