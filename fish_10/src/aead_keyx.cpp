#include "aead_keyx.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

namespace fish_aead_kx
{
namespace
{
constexpr std::size_t HeaderSize = 18;
constexpr std::size_t InitSize = HeaderSize + 32;
constexpr std::size_t ReplySize = HeaderSize + 32;
constexpr std::size_t RevealSize = HeaderSize + 8 + 32 + 16;
constexpr std::size_t ConfirmSize = HeaderSize + 16;
constexpr std::size_t AbortSize = HeaderSize + 1;
constexpr std::size_t RefSize = 8;
constexpr std::size_t PartHeaderSize = HeaderSize + RefSize + 1;
constexpr unsigned char Version = 1;
constexpr unsigned char HybridVersion = 2;
constexpr std::string_view Base64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr std::string_view Tokens[] = {
	"", "DHAEAD1_INIT", "DHAEAD1_REPLY", "DHAEAD1_REVEAL", "DHAEAD1_CONFIRM", "DHAEAD1_ABORT"
};
constexpr std::pair<std::string_view, protocol::Type> HybridTokens[] = {
	{"DHAEAD2_REPLY", protocol::Reply}, {"DHAEAD2_EK", protocol::EncapsulationKey}, {"DHAEAD2_CT", protocol::Ciphertext},
	{"DHAEAD2_REVEAL", protocol::Reveal}, {"DHAEAD2_CONFIRM", protocol::Confirm}
};
constexpr const char* KemName = "ML-KEM-768";
constexpr std::string_view CommitLabel = "FiSH-AEAD-KX1 commit";
constexpr std::string_view TranscriptLabel = "FiSH-AEAD-KX1 transcript";
constexpr std::string_view KeyLabel = "FiSH-AEAD-KX1 conversation key";
constexpr std::string_view InitiatorLabel = "FiSH-AEAD-KX1 initiator confirmation";
constexpr std::string_view ResponderLabel = "FiSH-AEAD-KX1 responder confirmation";
constexpr std::string_view OfferLabel = "FiSH-AEAD-KX hybrid offer";
constexpr std::string_view HybridTranscriptLabel = "FiSH-AEAD-KX2 transcript";
constexpr std::string_view HybridKeyLabel = "FiSH-AEAD-KX2 conversation key";
constexpr std::string_view HybridInitiatorLabel = "FiSH-AEAD-KX2 initiator confirmation";
constexpr std::string_view HybridResponderLabel = "FiSH-AEAD-KX2 responder confirmation";
constexpr std::string_view CodeLabel = "FiSH-AEAD1 key verification";
constexpr std::string_view VerifiedLabel = "FiSH-AEAD1 verified";
constexpr std::string_view VerifiedNickLabel = "FiSH-AEAD1 verified nick ";
// Expired exchanges are kept without key material until the script collects them.
constexpr std::uint64_t TombstoneMilliseconds = 120000;
constexpr std::uint64_t NoticeIntervalMilliseconds = 60000;

using Mac = std::array<unsigned char, 16>;
using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using DigestContext = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using Kdf = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
using KdfContext = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;
using KemPublic = std::array<unsigned char, protocol::EncapsulationKeySize>;
using KemCiphertext = std::array<unsigned char, protocol::CiphertextSize>;

struct ErrorQueueScope
{
	const bool marked = ERR_set_mark() == 1;

	~ErrorQueueScope()
	{
		// mIRC uses the same libcrypto and may have its own thread-local errors.
		if (marked)
			ERR_pop_to_mark();
		else
			ERR_clear_error();
	}
};

template <std::size_t N>
struct Secret
{
	std::array<unsigned char, N> bytes{};
	~Secret() { Wipe(); }
	void Wipe() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

struct SecretString
{
	std::string value;
	~SecretString()
	{
		if (!value.empty())
			OPENSSL_cleanse(value.data(), value.size());
	}
};

// Parts of an ML-KEM key or ciphertext, wiped before the memory is released.
struct SecretBuffer
{
	std::vector<unsigned char> bytes;
	~SecretBuffer() { Wipe(); }
	void Wipe()
	{
		if (!bytes.empty())
			OPENSSL_cleanse(bytes.data(), bytes.size());
		std::vector<unsigned char>().swap(bytes);
	}
};

#ifdef FISH_AEAD_KX_TEST
std::mutex testMutex;
std::deque<Bytes32> testPrivateKeys;
std::deque<Sid> testSids;
std::deque<std::array<unsigned char, 64>> testKemSeeds;
std::deque<Bytes32> testKemRandomness;
std::atomic<int> testHybridAvailable = -1;
std::atomic<std::uint64_t> testClock = 0;
#endif

std::uint64_t NowMilliseconds()
{
#ifdef FISH_AEAD_KX_TEST
	if (const auto fixed = testClock.load(); fixed != 0)
		return fixed;
#endif
	return ::GetTickCount64();
}

bool AllZero(const unsigned char* data, std::size_t size)
{
	// Constant time: every byte is read whatever the values.
	unsigned char any = 0;
	for (std::size_t i = 0; i < size; ++i)
		any |= data[i];
	return any == 0;
}

std::string EncodeBase64url(const unsigned char* data, std::size_t size)
{
	std::string text;
	text.reserve((4 * size + 2) / 3);
	std::uint32_t bits = 0;
	unsigned int count = 0;
	for (std::size_t i = 0; i < size; ++i)
	{
		bits = (bits << 8) | data[i];
		count += 8;
		while (count >= 6)
		{
			count -= 6;
			text += Base64url[(bits >> count) & 63];
		}
	}
	if (count != 0)
		text += Base64url[(bits << (6 - count)) & 63];
	return text;
}

bool DecodeBase64url(std::string_view text, std::string& bytes)
{
	// No padding, so a length of 1 modulo 4 can never be produced.
	if (text.empty() || text.size() % 4 == 1)
		return false;
	bytes.clear();
	std::uint32_t bits = 0;
	unsigned int count = 0;
	for (const char character : text)
	{
		const auto value = Base64url.find(character);
		if (value == std::string_view::npos)
			return false;
		bits = (bits << 6) | static_cast<std::uint32_t>(value);
		count += 6;
		if (count >= 8)
		{
			count -= 8;
			bytes += static_cast<char>((bits >> count) & 0xff);
		}
	}
	// RFC 4648 canonical encoding: the unused bits of the last character are zero.
	return (bits & ((std::uint32_t{1} << count) - 1)) == 0;
}

std::size_t BodySize(protocol::Type type)
{
	switch (type)
	{
	case protocol::Init: return InitSize;
	case protocol::Reply: return ReplySize;
	case protocol::Reveal: return RevealSize;
	case protocol::Confirm: return ConfirmSize;
	case protocol::Abort: return AbortSize;
	default: return 0;
	}
}

// Bytes of ek or ct carried by one part.
std::size_t PartDataSize(protocol::Type type, unsigned index)
{
	if (index >= HybridParts)
		return 0;
	if (index < HybridParts - 1)
		return protocol::PartSize;
	const auto total = type == protocol::EncapsulationKey ? protocol::EncapsulationKeySize : protocol::CiphertextSize;
	return total - (HybridParts - 1) * protocol::PartSize;
}

bool Sha256(std::initializer_list<std::pair<const unsigned char*, std::size_t>> parts, Bytes32& digest)
{
	const DigestContext context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	if (!context || EVP_DigestInit_ex2(context.get(), EVP_sha256(), nullptr) != 1)
		return false;
	for (const auto& part : parts)
	{
		if (EVP_DigestUpdate(context.get(), part.first, part.second) != 1)
			return false;
	}
	unsigned int size = 0;
	return EVP_DigestFinal_ex(context.get(), digest.data(), &size) == 1 && size == digest.size();
}

const unsigned char* Bytes(std::string_view text)
{
	return reinterpret_cast<const unsigned char*>(text.data());
}

bool Hkdf(int mode, const unsigned char* key, std::size_t keySize, const unsigned char* salt, std::size_t saltSize,
	std::string_view info, unsigned char* out, std::size_t outSize)
{
	const Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
	if (!kdf)
		return false;
	const KdfContext context(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
	if (!context)
		return false;
	char digest[] = "SHA256";
	OSSL_PARAM params[6];
	std::size_t count = 0;
	params[count++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
	params[count++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
	params[count++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<unsigned char*>(key), keySize);
	if (salt)
		params[count++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<unsigned char*>(salt), saltSize);
	if (!info.empty())
		params[count++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char*>(info.data()), info.size());
	params[count] = OSSL_PARAM_construct_end();
	return EVP_KDF_derive(context.get(), out, outSize, params) == 1;
}

// HKDF-SHA-256 with an empty salt (RFC 5869: HashLen zero bytes), as used for the codes.
bool HkdfNoSalt(const Bytes32& key, std::string_view info, unsigned char* out, std::size_t outSize)
{
	const Bytes32 zeros{};
	return Hkdf(EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND, key.data(), key.size(), zeros.data(), zeros.size(), info,
		out, outSize);
}

bool ParseHexKey(std::string_view hex, Bytes32& key)
{
	if (hex.size() != 64)
		return false;
	for (std::size_t i = 0; i < 32; ++i)
	{
		int value = 0;
		for (std::size_t j = 0; j < 2; ++j)
		{
			const char c = hex[i * 2 + j];
			int digit;
			if (c >= '0' && c <= '9')
				digit = c - '0';
			else if (c >= 'a' && c <= 'f')
				digit = c - 'a' + 10;
			else if (c >= 'A' && c <= 'F')
				digit = c - 'A' + 10;
			else
				return false;
			value = (value << 4) | digit;
		}
		key[i] = static_cast<unsigned char>(value);
	}
	return true;
}

void HexEncode(const unsigned char* data, std::size_t size, std::string& hex)
{
	constexpr std::string_view Digits = "0123456789abcdef";
	hex.assign(size * 2, '0');
	for (std::size_t i = 0; i < size; ++i)
	{
		hex[i * 2] = Digits[data[i] >> 4];
		hex[i * 2 + 1] = Digits[data[i] & 15];
	}
}

Pkey PrivateKeyFromRaw(const Bytes32& raw)
{
	return Pkey(EVP_PKEY_new_raw_private_key_ex(nullptr, "X25519", nullptr, raw.data(), raw.size()), EVP_PKEY_free);
}

// A fresh X25519 key pair from the OpenSSL CSPRNG. Never reused across exchanges.
Pkey GenerateKeyPair(Bytes32& publicKey)
{
	Pkey key(nullptr, EVP_PKEY_free);
#ifdef FISH_AEAD_KX_TEST
	{
		std::lock_guard lock(testMutex);
		if (!testPrivateKeys.empty())
		{
			Secret<32> raw;
			raw.bytes = testPrivateKeys.front();
			testPrivateKeys.pop_front();
			key = PrivateKeyFromRaw(raw.bytes);
		}
	}
#endif
	if (!key)
		key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
	std::size_t size = publicKey.size();
	if (!key || EVP_PKEY_get_raw_public_key(key.get(), publicKey.data(), &size) != 1 || size != publicKey.size())
		return Pkey(nullptr, EVP_PKEY_free);
	return key;
}

bool RandomSid(Sid& sid)
{
#ifdef FISH_AEAD_KX_TEST
	{
		std::lock_guard lock(testMutex);
		if (!testSids.empty())
		{
			sid = testSids.front();
			testSids.pop_front();
			return true;
		}
	}
#endif
	return RAND_bytes(sid.data(), static_cast<int>(sid.size())) == 1;
}

bool GenerateSid(Sid& sid, bool offerHybrid)
{
	return RandomSid(sid) && (!offerHybrid || protocol::MarkOffer(sid));
}

// Only functions of OpenSSL 3.0 below: the DLL must also load with an older 3.x library.

// A fresh ML-KEM-768 key pair. Never reused across exchanges.
Pkey GenerateKemKey(KemPublic& ek)
{
	const PkeyContext context(EVP_PKEY_CTX_new_from_name(nullptr, KemName, nullptr), EVP_PKEY_CTX_free);
	if (!context || EVP_PKEY_keygen_init(context.get()) != 1)
		return Pkey(nullptr, EVP_PKEY_free);
#ifdef FISH_AEAD_KX_TEST
	{
		std::lock_guard lock(testMutex);
		if (!testKemSeeds.empty())
		{
			OSSL_PARAM params[] = {
				OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, testKemSeeds.front().data(), 64),
				OSSL_PARAM_construct_end()
			};
			if (EVP_PKEY_CTX_set_params(context.get(), params) != 1)
				return Pkey(nullptr, EVP_PKEY_free);
			testKemSeeds.pop_front();
		}
	}
#endif
	EVP_PKEY* generated = nullptr;
	if (EVP_PKEY_generate(context.get(), &generated) != 1)
		return Pkey(nullptr, EVP_PKEY_free);
	Pkey key(generated, EVP_PKEY_free);
	std::size_t size = ek.size();
	if (EVP_PKEY_get_raw_public_key(key.get(), ek.data(), &size) != 1 || size != ek.size())
		key.reset();
	return key;
}

bool Encapsulate(EVP_PKEY* ek, KemCiphertext& ct, Bytes32& secret)
{
	const PkeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, ek, nullptr), EVP_PKEY_CTX_free);
	if (!context)
		return false;
	OSSL_PARAM params[2] = {OSSL_PARAM_construct_end(), OSSL_PARAM_construct_end()};
#ifdef FISH_AEAD_KX_TEST
	Bytes32 randomness;
	{
		std::lock_guard lock(testMutex);
		if (!testKemRandomness.empty())
		{
			randomness = testKemRandomness.front();
			testKemRandomness.pop_front();
			params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, randomness.data(), randomness.size());
		}
	}
#endif
	std::size_t ctSize = ct.size(), secretSize = secret.size();
	if (EVP_PKEY_encapsulate_init(context.get(), params) == 1
		&& EVP_PKEY_encapsulate(context.get(), ct.data(), &ctSize, secret.data(), &secretSize) == 1
		&& ctSize == ct.size() && secretSize == secret.size())
		return true;
	OPENSSL_cleanse(secret.data(), secret.size());
	return false;
}

// A changed ciphertext does not fail here: ML-KEM returns an unrelated secret, and the MAC fails.
bool Decapsulate(EVP_PKEY* key, const unsigned char* ct, Bytes32& secret)
{
	const PkeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr), EVP_PKEY_CTX_free);
	std::size_t size = secret.size();
	if (context && EVP_PKEY_decapsulate_init(context.get(), nullptr) == 1
		&& EVP_PKEY_decapsulate(context.get(), secret.data(), &size, ct, protocol::CiphertextSize) == 1
		&& size == secret.size())
		return true;
	OPENSSL_cleanse(secret.data(), secret.size());
	return false;
}

// The hybrid transcript without X_I, which the responder only learns at the end.
DigestContext StartHybridTranscript(const unsigned char* init, const unsigned char* reply, const unsigned char* ek,
	const unsigned char* ct)
{
	DigestContext context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	if (!context || EVP_DigestInit_ex2(context.get(), EVP_sha256(), nullptr) != 1
		|| EVP_DigestUpdate(context.get(), HybridTranscriptLabel.data(), HybridTranscriptLabel.size()) != 1
		|| EVP_DigestUpdate(context.get(), init, InitSize) != 1
		|| EVP_DigestUpdate(context.get(), reply, ReplySize) != 1
		|| EVP_DigestUpdate(context.get(), ek, protocol::EncapsulationKeySize) != 1
		|| EVP_DigestUpdate(context.get(), ct, protocol::CiphertextSize) != 1)
		context.reset();
	return context;
}

bool FinishHybridTranscript(EVP_MD_CTX* context, const Bytes32& initiatorPublic, Bytes32& transcript)
{
	unsigned int size = 0;
	return context && EVP_DigestUpdate(context, initiatorPublic.data(), initiatorPublic.size()) == 1
		&& EVP_DigestFinal_ex(context, transcript.data(), &size) == 1 && size == transcript.size();
}

// PRK, K, k_I and k_R from the shared secrets and the transcript hash.
bool DeriveKeys(const unsigned char* secret, std::size_t secretSize, const Bytes32& transcript,
	std::string_view keyLabel, std::string_view initiatorLabel, std::string_view responderLabel,
	Bytes32& prk, Bytes32& key, Bytes32& initiatorKey, Bytes32& responderKey)
{
	return Hkdf(EVP_KDF_HKDF_MODE_EXTRACT_ONLY, secret, secretSize, transcript.data(), transcript.size(),
			{}, prk.data(), prk.size())
		&& Hkdf(EVP_KDF_HKDF_MODE_EXPAND_ONLY, prk.data(), prk.size(), nullptr, 0, keyLabel, key.data(), key.size())
		&& Hkdf(EVP_KDF_HKDF_MODE_EXPAND_ONLY, prk.data(), prk.size(), nullptr, 0, initiatorLabel,
			initiatorKey.data(), initiatorKey.size())
		&& Hkdf(EVP_KDF_HKDF_MODE_EXPAND_ONLY, prk.data(), prk.size(), nullptr, 0, responderLabel,
			responderKey.data(), responderKey.size());
}

bool Derive(EVP_PKEY* privateKey, const Bytes32& peerPublic, Bytes32& secret)
{
	const Pkey peer(EVP_PKEY_new_raw_public_key_ex(nullptr, "X25519", nullptr, peerPublic.data(), peerPublic.size()),
		EVP_PKEY_free);
	if (!peer || !privateKey)
		return false;
	const PkeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, privateKey, nullptr), EVP_PKEY_CTX_free);
	std::size_t size = secret.size();
	const bool derived = context && EVP_PKEY_derive_init(context.get()) == 1
		&& EVP_PKEY_derive_set_peer_ex(context.get(), peer.get(), 0) == 1
		&& EVP_PKEY_derive(context.get(), secret.data(), &size) == 1 && size == secret.size();
	// RFC 7748 section 6.1: an all-zero result means a low-order or small-subgroup input.
	if (!derived || AllZero(secret.data(), secret.size()))
	{
		OPENSSL_cleanse(secret.data(), secret.size());
		return false;
	}
	return true;
}

void WriteHeader(unsigned char* body, protocol::Type type, const Sid& sid, unsigned char version = Version)
{
	body[0] = version;
	body[1] = type;
	std::copy(sid.begin(), sid.end(), body + 2);
}

std::string AbortText(const Sid& sid, protocol::Reason reason)
{
	std::array<unsigned char, AbortSize> body{};
	WriteHeader(body.data(), protocol::Abort, sid);
	body[HeaderSize] = reason;
	return protocol::Encode(protocol::Abort, body.data(), body.size());
}

bool ValidCid(const std::string& cid)
{
	return !cid.empty() && cid.size() <= 10 && cid.find_first_not_of("0123456789") == std::string::npos;
}

bool ValidName(const std::string& name)
{
	if (name.empty() || name.size() > 255)
		return false;
	for (const unsigned char c : name)
	{
		if (c <= ' ' || c == 127 || c == ',' || c == ':' || c == '!' || c == '@')
			return false;
	}
	return true;
}

bool ValidNetwork(const std::string& network)
{
	return !network.empty() && network.find_first_not_of(
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == std::string::npos;
}

Result Make(std::string event, std::string detail = "-", std::string text = {})
{
	Result result;
	result.event = std::move(event);
	result.detail = std::move(detail);
	result.text = std::move(text);
	return result;
}
}

bool KeyState::operator==(const KeyState& other) const
{
	return present == other.present && CRYPTO_memcmp(digest.data(), other.digest.data(), digest.size()) == 0;
}

bool StateOfStoredValue(std::string_view value, KeyState& state)
{
	state = KeyState{};
	if (value.empty())
		return true;
	state.present = true;
	return Sha256({{Bytes(value), value.size()}}, state.digest);
}

std::string Result::Format() const
{
	std::string formatted = event + " " + (detail.empty() ? std::string("-") : detail);
	if (!text.empty())
		formatted += " " + text;
	return formatted;
}

bool HybridAvailable()
{
#ifdef FISH_AEAD_KX_TEST
	if (const int forced = testHybridAvailable.load(); forced >= 0)
		return forced == 1;
#endif
	// mIRC may have loaded any 3.x library, so ask for the algorithm and not for the version.
	static const bool available = [] {
		const ErrorQueueScope errors;
		EVP_KEM* const kem = EVP_KEM_fetch(nullptr, KemName, nullptr);
		EVP_KEM_free(kem);
		return kem != nullptr;
	}();
	return available;
}

std::string OpenSslVersion()
{
	return OpenSSL_version(OPENSSL_VERSION_STRING);
}

bool IsExchangeNotice(std::string_view text)
{
	const auto space = text.find(' ');
	if (space == std::string_view::npos || space + 1 == text.size()
		|| text.find_first_not_of(Base64url, space + 1) != std::string_view::npos)
		return false;
	const auto token = text.substr(0, space);
	return std::find(std::begin(Tokens) + 1, std::end(Tokens), token) != std::end(Tokens)
		|| std::any_of(std::begin(HybridTokens), std::end(HybridTokens),
			[token](const auto& known) { return known.first == token; });
}

std::string FoldNick(std::string_view nick)
{
	std::string folded(nick);
	for (char& c : folded)
	{
		if (c >= 'A' && c <= 'Z')
			c = static_cast<char>(c - 'A' + 'a');
		else if (c == '[')
			c = '{';
		else if (c == ']')
			c = '}';
		else if (c == '\\')
			c = '|';
		else if (c == '~')
			c = '^';
	}
	return folded;
}

namespace protocol
{
bool PublicKey(const Bytes32& privateKey, Bytes32& publicKey)
{
	const ErrorQueueScope errors;
	const Pkey key = PrivateKeyFromRaw(privateKey);
	std::size_t size = publicKey.size();
	return key && EVP_PKEY_get_raw_public_key(key.get(), publicKey.data(), &size) == 1 && size == publicKey.size();
}

bool SharedSecret(const Bytes32& privateKey, const Bytes32& peerPublic, Bytes32& secret)
{
	const ErrorQueueScope errors;
	const Pkey key = PrivateKeyFromRaw(privateKey);
	return key && Derive(key.get(), peerPublic, secret);
}

bool Commitment(const Sid& sid, const Bytes32& initiatorPublic, Bytes32& commitment)
{
	return Sha256({{Bytes(CommitLabel), CommitLabel.size()}, {sid.data(), sid.size()},
		{initiatorPublic.data(), initiatorPublic.size()}}, commitment);
}

bool TranscriptHash(const unsigned char* init, const unsigned char* reply, const Bytes32& initiatorPublic,
	Bytes32& transcript)
{
	return Sha256({{Bytes(TranscriptLabel), TranscriptLabel.size()}, {init, InitSize}, {reply, ReplySize},
		{initiatorPublic.data(), initiatorPublic.size()}}, transcript);
}

bool Schedule(const Bytes32& secret, const Bytes32& transcript, Bytes32& prk, Bytes32& key,
	Bytes32& initiatorKey, Bytes32& responderKey)
{
	const ErrorQueueScope errors;
	return DeriveKeys(secret.data(), secret.size(), transcript, KeyLabel, InitiatorLabel, ResponderLabel,
		prk, key, initiatorKey, responderKey);
}

bool Mac16(const Bytes32& key, const unsigned char* data, std::size_t size, Mac& mac)
{
	const ErrorQueueScope errors;
	Secret<32> full;
	std::size_t written = 0;
	if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(), data, size,
		full.bytes.data(), full.bytes.size(), &written) || written != full.bytes.size())
		return false;
	std::copy_n(full.bytes.begin(), mac.size(), mac.begin());
	return true;
}

bool CodeBytes(const Bytes32& key, std::array<unsigned char, 8>& bytes)
{
	const ErrorQueueScope errors;
	return HkdfNoSalt(key, CodeLabel, bytes.data(), bytes.size());
}

std::string Encode(Type type, const unsigned char* body, std::size_t size)
{
	return std::string(Tokens[type]) + " " + EncodeBase64url(body, size);
}

bool Parse(std::string_view text, Type& type, std::string& body)
{
	if (text.size() > MaxTextLength)
		return false;
	const auto space = text.find(' ');
	if (space == std::string_view::npos)
		return false;
	const auto token = text.substr(0, space);
	for (unsigned char candidate = Init; candidate <= Abort; ++candidate)
	{
		if (token == Tokens[candidate])
		{
			// The decoder rejects a second space and anything outside the alphabet.
			if (!DecodeBase64url(text.substr(space + 1), body))
				return false;
			type = static_cast<Type>(candidate);
			return true;
		}
	}
	return false;
}

const char* ReasonName(unsigned char reason)
{
	switch (reason)
	{
	case Declined: return "declined";
	case Busy: return "busy";
	case ConfirmationFailed: return "confirmation_failed";
	case UnsupportedVersion: return "unsupported_version";
	case Timeout: return "timeout";
	case Cancelled: return "cancelled";
	case KeyConflict: return "key_conflict";
	case Invalid: return "invalid";
	}
	return "unknown";
}

namespace
{
bool OfferMark(const Sid& sid, Bytes32& digest)
{
	return Sha256({{Bytes(OfferLabel), OfferLabel.size()}, {sid.data(), 8}}, digest);
}
}

bool MarkOffer(Sid& sid)
{
	Bytes32 digest;
	if (!OfferMark(sid, digest))
		return false;
	std::copy_n(digest.begin(), 8, sid.begin() + 8);
	return true;
}

bool IsOffer(const Sid& sid)
{
	Bytes32 digest;
	return OfferMark(sid, digest) && std::equal(sid.begin() + 8, sid.end(), digest.begin());
}

bool HybridTranscriptHash(const unsigned char* init, const unsigned char* reply, const unsigned char* ek,
	const unsigned char* ct, const Bytes32& initiatorPublic, Bytes32& transcript)
{
	return FinishHybridTranscript(StartHybridTranscript(init, reply, ek, ct).get(), initiatorPublic, transcript);
}

bool HybridSchedule(const Bytes32& secret, const Bytes32& kemSecret, const Bytes32& transcript, Bytes32& prk,
	Bytes32& key, Bytes32& initiatorKey, Bytes32& responderKey)
{
	const ErrorQueueScope errors;
	Secret<64> both;
	std::copy(secret.begin(), secret.end(), both.bytes.begin());
	std::copy(kemSecret.begin(), kemSecret.end(), both.bytes.begin() + secret.size());
	return DeriveKeys(both.bytes.data(), both.bytes.size(), transcript, HybridKeyLabel, HybridInitiatorLabel,
		HybridResponderLabel, prk, key, initiatorKey, responderKey);
}

std::string EncodeHybrid(Type type, const unsigned char* body, std::size_t size)
{
	for (const auto& token : HybridTokens)
	{
		if (token.second == type)
			return std::string(token.first) + " " + EncodeBase64url(body, size);
	}
	return {};
}

bool ParseHybrid(std::string_view text, Type& type, std::string& body)
{
	const auto space = text.find(' ');
	if (text.size() > MaxHybridTextLength || space == std::string_view::npos)
		return false;
	const auto token = std::find_if(std::begin(HybridTokens), std::end(HybridTokens),
		[name = text.substr(0, space)](const auto& known) { return known.first == name; });
	if (token == std::end(HybridTokens) || !DecodeBase64url(text.substr(space + 1), body))
		return false;
	type = token->second;
	std::size_t expected = BodySize(type);
	if (type == EncapsulationKey || type == Ciphertext)
	{
		if (body.size() < PartHeaderSize)
			return false;
		const auto data = PartDataSize(type, static_cast<unsigned char>(body[PartHeaderSize - 1]));
		if (data == 0)
			return false;
		expected = PartHeaderSize + data;
	}
	return body.size() == expected && static_cast<unsigned char>(body[0]) == HybridVersion
		&& static_cast<unsigned char>(body[1]) == type;
}
}

bool VerificationCode(std::string_view keyHex, std::string& digits)
{
	Secret<32> key;
	std::array<unsigned char, 8> bytes{};
	if (!ParseHexKey(keyHex, key.bytes) || !protocol::CodeBytes(key.bytes, bytes))
		return false;
	std::uint64_t value = 0;
	for (const auto byte : bytes)
		value = (value << 8) | byte;
	value %= 1000000000000ull;
	digits.assign(12, '0');
	for (std::size_t i = 12; i-- > 0; value /= 10)
		digits[i] = static_cast<char>('0' + value % 10);
	return true;
}

static bool KeyTag(std::string_view keyHex, std::string_view label, std::string& tag)
{
	const ErrorQueueScope errors;
	Secret<32> key;
	std::array<unsigned char, 8> bytes{};
	if (!ParseHexKey(keyHex, key.bytes) || !HkdfNoSalt(key.bytes, label, bytes.data(), bytes.size()))
		return false;
	HexEncode(bytes.data(), bytes.size(), tag);
	return true;
}

bool VerifiedTag(std::string_view keyHex, std::string& tag)
{
	return KeyTag(keyHex, VerifiedLabel, tag);
}

bool VerifiedNickTag(std::string_view keyHex, std::string_view nick, std::string& tag)
{
	// Only the case of letters is ignored: on some servers, a[ and a{ are two people.
	std::string label(VerifiedNickLabel);
	for (const char c : nick)
		label += c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
	return KeyTag(keyHex, label, tag);
}

// ---------------------------------------------------------------- state machine

namespace
{
enum class State { WaitReply, WaitCt, WaitConfirm, WaitAccept, WaitEk, WaitReveal, Expired };

const char* StateName(State state)
{
	switch (state)
	{
	case State::WaitReply: return "wait_reply";
	case State::WaitCt: return "wait_ct";
	case State::WaitConfirm: return "wait_confirm";
	case State::WaitAccept: return "wait_accept";
	case State::WaitEk: return "wait_ek";
	case State::WaitReveal: return "wait_reveal";
	case State::Expired: return "expired";
	}
	return "none";
}

struct Entry
{
	std::string cid;
	// The nick as used at start, and the network the key is installed for.
	std::string nick;
	std::string network;
	bool initiator = false;
	State state = State::WaitReply;
	State expiredState = State::WaitReply;
	std::uint64_t deadline = 0;
	Sid sid{};
	// Private key until the shared secret has been computed.
	Pkey key{nullptr, EVP_PKEY_free};
	Bytes32 ownPublic{};
	std::array<unsigned char, InitSize> init{};
	std::array<unsigned char, ReplySize> reply{};
	// Stored AEAD key at start (initiator) or acceptance (responder).
	KeyState snapshot;
	// Initiator after REPLY: what is needed to check CONFIRM and install.
	Secret<32> conversationKey;
	Secret<32> transcript;
	Secret<32> responderKey;
	Mac initiatorMac{};

	// Hybrid exchange. offered and require concern the initiator; hybrid is set once REPLY
	// settled it (initiator) or when INIT was accepted as an offer (responder).
	bool offered = false;
	bool require = false;
	bool hybrid = false;
	// Why the exchange is not hybrid: peer, off or openssl.
	const char* limit = "off";
	bool installed = false;
	std::array<unsigned char, RefSize> ref{};
	// Initiator until the ciphertext is complete.
	Pkey kemKey{nullptr, EVP_PKEY_free};
	Secret<32> classicSecret;
	// Responder from the complete encapsulation key until REVEAL.
	Secret<32> kemSecret;
	DigestContext transcriptStart{nullptr, EVP_MD_CTX_free};
	// Parts received so far, then (responder) the ciphertext to send.
	SecretBuffer parts;
	unsigned receivedParts = 0; // one bit per index
	unsigned partsToSend = 0;

	Entry() = default;
	~Entry() { Wipe(); }

	void Wipe()
	{
		key.reset();
		conversationKey.Wipe();
		transcript.Wipe();
		responderKey.Wipe();
		OPENSSL_cleanse(initiatorMac.data(), initiatorMac.size());
		kemKey.reset();
		classicSecret.Wipe();
		kemSecret.Wipe();
		transcriptStart.reset();
		parts.Wipe();
		receivedParts = 0;
		partsToSend = 0;
	}

	bool SameSid(const unsigned char* bodyBytes) const { return std::equal(sid.begin(), sid.end(), bodyBytes + 2); }

	bool SetRef()
	{
		Bytes32 digest;
		if (!Sha256({{reply.data(), reply.size()}}, digest))
			return false;
		std::copy_n(digest.begin(), ref.size(), ref.begin());
		return true;
	}

	// The parts are paced, so a short aead_keyx_timeout must not end the exchange half way.
	void ExtendDeadline(std::uint64_t now) { deadline = std::max(deadline, now + HybridMinSeconds * 1000ull); }
};

struct Finished
{
	std::string cid;
	std::string peer;
	Sid sid{};
	bool installedAsResponder = false;
	std::uint64_t at = 0;
	bool installed = false;
	bool hybrid = false;
	const char* limit = "off";
};

using EntryKey = std::pair<std::string, std::string>;
}

struct Engine::Impl
{
	KeyStore& store;
	std::mutex mutex;
	std::map<EntryKey, std::unique_ptr<Entry>> entries;
	std::deque<Finished> finished;
	std::map<EntryKey, std::uint64_t> invalidNoticed;
	std::uint64_t busyNoticed = 0;
	bool busyNoticedOnce = false;

	explicit Impl(KeyStore& a_store) : store(a_store) {}

	std::size_t Live() const
	{
		return static_cast<std::size_t>(std::count_if(entries.begin(), entries.end(),
			[](const auto& item) { return item.second->state != State::Expired; }));
	}

	void Remember(const Entry& entry, bool installedAsResponder, std::uint64_t now)
	{
		finished.push_back(Finished{entry.cid, FoldNick(entry.nick), entry.sid, installedAsResponder, now,
			entry.installed, entry.hybrid, entry.limit});
		while (finished.size() > MaxCompleted)
			finished.pop_front();
	}

	void Finish(std::map<EntryKey, std::unique_ptr<Entry>>::iterator item, bool installedAsResponder, std::uint64_t now)
	{
		Remember(*item->second, installedAsResponder, now);
		entries.erase(item);
	}

	void Expire(std::uint64_t now)
	{
		for (auto item = entries.begin(); item != entries.end();)
		{
			auto& entry = *item->second;
			if (entry.state != State::Expired && now >= entry.deadline)
			{
				entry.Wipe();
				entry.expiredState = entry.state;
				entry.state = State::Expired;
				Remember(entry, false, now);
			}
			if (entry.state == State::Expired && now >= entry.deadline + TombstoneMilliseconds)
				item = entries.erase(item);
			else
				++item;
		}
		while (!finished.empty() && now - finished.front().at >= CompletedSeconds * 1000ull)
			finished.pop_front();
		for (auto item = invalidNoticed.begin(); item != invalidNoticed.end();)
		{
			if (now - item->second >= NoticeIntervalMilliseconds)
				item = invalidNoticed.erase(item);
			else
				++item;
		}
	}

	bool SidKnown(const Sid& sid) const
	{
		for (const auto& item : entries)
		{
			if (item.second->sid == sid)
				return true;
		}
		return std::any_of(finished.begin(), finished.end(), [&sid](const Finished& done) { return done.sid == sid; });
	}

	Entry* Find(const EntryKey& key)
	{
		const auto item = entries.find(key);
		return item != entries.end() && item->second->state != State::Expired ? item->second.get() : nullptr;
	}

	Result Invalid(const EntryKey& key, std::uint64_t now)
	{
		// One local line per peer per minute.
		if (invalidNoticed.contains(key) || invalidNoticed.size() >= 64)
			return Make("ignore");
		invalidNoticed[key] = now;
		return Make("invalid");
	}

	Result Busy(const Sid& sid, std::uint64_t now)
	{
		const bool shown = !busyNoticedOnce || now - busyNoticed >= NoticeIntervalMilliseconds;
		if (shown)
		{
			busyNoticed = now;
			busyNoticedOnce = true;
		}
		return Make("busy", shown ? "shown" : "quiet", AbortText(sid, protocol::Busy));
	}

	// Refusal by aead_keyx_hybrid=require.
	Result HybridRequired(const Sid& sid, const char* limit)
	{
		return Make("hybrid_required", limit, AbortText(sid, protocol::Declined));
	}

	// Why this exchange cannot start to send its parts now, or 0. Without the limit, strangers
	// could make the client flood itself off the server.
	unsigned char PartsRefused(const Entry& entry) const
	{
		const auto senders = std::count_if(entries.begin(), entries.end(), [&entry](const auto& item) {
			return item.second->cid == entry.cid && item.second->partsToSend != 0;
		});
		if (static_cast<std::size_t>(senders) >= MaxHybridSenders)
			return protocol::Busy;
		// "NOTICE nick :text" and CRLF, with the relay prefix allowance of AEAD v1. Never cut a line.
		if (7 + entry.nick.size() + 2 + MaxHybridTextLength + 2 + 128 > 512)
			return protocol::Cancelled;
		return 0;
	}

	// Responder: generate the key pair and answer the stored INIT.
	bool Respond(Entry& entry, std::string& text, std::uint64_t now)
	{
		entry.key = GenerateKeyPair(entry.ownPublic);
		if (!entry.key)
			return false;
		WriteHeader(entry.reply.data(), protocol::Reply, entry.sid, entry.hybrid ? HybridVersion : Version);
		std::copy(entry.ownPublic.begin(), entry.ownPublic.end(), entry.reply.begin() + HeaderSize);
		if (entry.hybrid)
		{
			if (!entry.SetRef())
				return false;
			entry.state = State::WaitEk;
			entry.ExtendDeadline(now);
			text = protocol::EncodeHybrid(protocol::Reply, entry.reply.data(), entry.reply.size());
			return true;
		}
		entry.state = State::WaitReveal;
		text = protocol::Encode(protocol::Reply, entry.reply.data(), entry.reply.size());
		return true;
	}

	// Compare-and-set, then store the key. Returns the failure detail or an empty string.
	std::string Install(const Entry& entry, const Bytes32& key)
	{
		KeyState current;
		if (!store.ReadAeadKeyState(entry.network, entry.nick, current) || !(current == entry.snapshot))
			return "key_conflict";
		SecretString hex;
		HexEncode(key.data(), key.size(), hex.value);
		return store.InstallAeadKey(entry.network, entry.nick, hex.value) ? std::string() : std::string("store");
	}

	Result Fail(std::map<EntryKey, std::unique_ptr<Entry>>::iterator item, const char* detail, protocol::Reason reason,
		std::uint64_t now)
	{
		const Sid sid = item->second->sid;
		Finish(item, false, now);
		return Make("failed", detail, AbortText(sid, reason));
	}

	Result OnInit(const EntryKey& key, const std::string& network, const std::string& legacyNetwork,
		const std::string& nick, const std::string& body, const Config& config, std::uint64_t now)
	{
		Sid sid;
		std::copy_n(body.begin() + 2, sid.size(), sid.begin());
		// Duplicates, replays and our own INIT reflected back.
		if (SidKnown(sid))
			return Make("ignore");

		auto entry = std::make_unique<Entry>();
		entry->cid = key.first;
		entry->nick = nick;
		entry->network = network;
		entry->sid = sid;
		entry->deadline = now + config.timeoutSeconds * 1000ull;
		std::copy(body.begin(), body.end(), reinterpret_cast<char*>(entry->init.data()));
		if (config.hybrid != Hybrid::Off)
		{
			const bool available = HybridAvailable();
			entry->hybrid = available && protocol::IsOffer(sid);
			entry->limit = available ? "peer" : "openssl";
		}
		const bool refuse = config.hybrid == Hybrid::Require && !entry->hybrid;

		if (const auto item = entries.find(key); item != entries.end() && item->second->state != State::Expired)
		{
			Entry& running = *item->second;
			if (!running.initiator || running.state != State::WaitReply)
				return Busy(sid, now);
			// Simultaneous initiation: the larger commitment gives way. Both sides compare
			// the same two values. Equal commitments mean a reflected INIT.
			const auto peerCommitment = reinterpret_cast<const unsigned char*>(body.data()) + HeaderSize;
			if (std::memcmp(running.init.data() + HeaderSize, peerCommitment, 32) <= 0)
				return Make("ignore");
			// The user's own start counts as acceptance, with the consent given then.
			entry->snapshot = running.snapshot;
			entry->network = running.network;
			Finish(item, false, now);
			if (refuse)
				return HybridRequired(sid, entry->limit);
			std::string text;
			if (!Respond(*entry, text, now))
				return Make("error", "rng");
			entries[key] = std::move(entry);
			return Make("reply", "simultaneous", text);
		}
		if (Live() >= MaxEntries)
			return Busy(sid, now);
		if (config.policy == Policy::Off)
			return Make("refused");
		if (refuse)
			return HybridRequired(sid, entry->limit);

		KeyState current;
		const bool readable = store.ReadAeadKeyState(network, nick, current);
		const char* ask = nullptr;
		if (!readable || current.present)
			ask = "aead";
		else if (store.HasLegacyKey(legacyNetwork, nick))
			ask = "legacy";
		else if (store.HasKeyElsewhere(nick))
			ask = "other";
		else if (config.policy == Policy::Ask)
			ask = "policy";
		if (ask)
		{
			entry->state = State::WaitAccept;
			entries[key] = std::move(entry);
			return Make("ask", ask);
		}
		entry->snapshot = current;
		std::string text;
		if (!Respond(*entry, text, now))
			return Make("error", "rng");
		entries[key] = std::move(entry);
		return Make("reply", "auto", text);
	}

	Result OnReply(const EntryKey& key, const std::string& body, bool hybrid, std::uint64_t now)
	{
		const auto item = entries.find(key);
		if (item == entries.end())
			return Make("ignore");
		Entry& entry = *item->second;
		if (!entry.initiator || entry.state != State::WaitReply || (hybrid && !entry.offered)
			|| !entry.SameSid(reinterpret_cast<const unsigned char*>(body.data())))
			return Make("ignore"); // Includes a second REPLY from another client of the peer.
		if (!hybrid && entry.require)
		{
			const Sid sid = entry.sid;
			const char* const limit = entry.limit;
			Finish(item, false, now);
			return HybridRequired(sid, limit);
		}

		std::copy(body.begin(), body.end(), reinterpret_cast<char*>(entry.reply.data()));
		Bytes32 peerPublic;
		std::copy_n(entry.reply.begin() + HeaderSize, peerPublic.size(), peerPublic.begin());
		Secret<32> secret, prk, initiatorKey;
		if (CRYPTO_memcmp(peerPublic.data(), entry.ownPublic.data(), peerPublic.size()) == 0
			|| !Derive(entry.key.get(), peerPublic, secret.bytes))
			return Fail(item, "confirmation_failed", protocol::ConfirmationFailed, now);
		entry.key.reset(); // The private key is not needed any more.
		if (!entry.SetRef())
			return Fail(item, "error", protocol::Cancelled, now);
		if (hybrid)
		{
			// X_I stays secret until the ciphertext is complete: see "Why the message order
			// matters" in the specification.
			if (const auto refused = PartsRefused(entry))
				return Fail(item, refused == protocol::Busy ? "busy" : "error", static_cast<protocol::Reason>(refused), now);
			KemPublic ek;
			entry.kemKey = GenerateKemKey(ek);
			if (!entry.kemKey)
				return Fail(item, "error", protocol::Cancelled, now);
			entry.hybrid = true;
			entry.classicSecret.bytes = secret.bytes;
			entry.state = State::WaitCt;
			entry.partsToSend = HybridParts;
			entry.ExtendDeadline(now);
			return Make("parts", std::to_string(HybridParts));
		}
		if (!protocol::TranscriptHash(entry.init.data(), entry.reply.data(), entry.ownPublic, entry.transcript.bytes)
			|| !protocol::Schedule(secret.bytes, entry.transcript.bytes, prk.bytes, entry.conversationKey.bytes,
				initiatorKey.bytes, entry.responderKey.bytes))
			return Fail(item, "error", protocol::Cancelled, now);
		return SendReveal(item, initiatorKey.bytes, now);
	}

	// Initiator, once the key schedule is complete.
	Result SendReveal(std::map<EntryKey, std::unique_ptr<Entry>>::iterator item, const Bytes32& initiatorKey,
		std::uint64_t now)
	{
		Entry& entry = *item->second;
		if (!protocol::Mac16(initiatorKey, entry.transcript.bytes.data(), entry.transcript.bytes.size(), entry.initiatorMac))
			return Fail(item, "error", protocol::Cancelled, now);
		if (AllZero(entry.conversationKey.bytes.data(), entry.conversationKey.bytes.size()))
			return Fail(item, "confirmation_failed", protocol::ConfirmationFailed, now);

		std::array<unsigned char, RevealSize> reveal{};
		WriteHeader(reveal.data(), protocol::Reveal, entry.sid, entry.hybrid ? HybridVersion : Version);
		std::copy(entry.ref.begin(), entry.ref.end(), reveal.begin() + HeaderSize);
		std::copy(entry.ownPublic.begin(), entry.ownPublic.end(), reveal.begin() + HeaderSize + 8);
		std::copy(entry.initiatorMac.begin(), entry.initiatorMac.end(), reveal.begin() + HeaderSize + 40);
		entry.state = State::WaitConfirm;
		return Make("reveal", "-", entry.hybrid ? protocol::EncodeHybrid(protocol::Reveal, reveal.data(), reveal.size())
			: protocol::Encode(protocol::Reveal, reveal.data(), reveal.size()));
	}

	// One part of the encapsulation key (for the responder) or of the ciphertext (for the initiator).
	Result OnPart(const EntryKey& key, protocol::Type type, const std::string& body, std::uint64_t now)
	{
		const auto item = entries.find(key);
		if (item == entries.end())
			return Make("ignore");
		Entry& entry = *item->second;
		const auto* bytes = reinterpret_cast<const unsigned char*>(body.data());
		const bool forResponder = type == protocol::EncapsulationKey;
		// A genuine ciphertext only comes after our whole key has left.
		if (!entry.hybrid || entry.initiator == forResponder || entry.partsToSend != 0
			|| entry.state != (forResponder ? State::WaitEk : State::WaitCt) || !entry.SameSid(bytes))
			return Make("ignore");
		if (!std::equal(entry.ref.begin(), entry.ref.end(), bytes + HeaderSize))
		{
			if (!forResponder)
				return Make("ignore");
			// The initiator chose the REPLY of another client on our nick.
			Finish(item, false, now);
			return Make("other_client");
		}

		const unsigned index = bytes[PartHeaderSize - 1];
		if (entry.receivedParts & (1u << index))
			return Make("ignore"); // The first one counts. If it was forged, the MAC check fails.
		if (entry.parts.bytes.empty())
			entry.parts.bytes.resize(forResponder ? protocol::EncapsulationKeySize : protocol::CiphertextSize);
		std::copy(bytes + PartHeaderSize, bytes + body.size(), entry.parts.bytes.begin() + index * protocol::PartSize);
		entry.receivedParts |= 1u << index;
		if (entry.receivedParts != (1u << HybridParts) - 1)
			return Make("received", std::to_string(index));
		return forResponder ? OnKeyComplete(item, now) : OnCiphertextComplete(item, now);
	}

	Result OnKeyComplete(std::map<EntryKey, std::unique_ptr<Entry>>::iterator item, std::uint64_t now)
	{
		Entry& entry = *item->second;
		if (const auto refused = PartsRefused(entry))
			return Fail(item, refused == protocol::Busy ? "busy" : "error", static_cast<protocol::Reason>(refused), now);
		// OpenSSL refuses a key with coefficients out of range.
		const Pkey ek(EVP_PKEY_new_raw_public_key_ex(nullptr, KemName, nullptr, entry.parts.bytes.data(),
			entry.parts.bytes.size()), EVP_PKEY_free);
		if (!ek)
			return Fail(item, "confirmation_failed", protocol::ConfirmationFailed, now);
		KemCiphertext ct;
		if (!Encapsulate(ek.get(), ct, entry.kemSecret.bytes))
			return Fail(item, "error", protocol::Cancelled, now);
		entry.transcriptStart = StartHybridTranscript(entry.init.data(), entry.reply.data(), entry.parts.bytes.data(),
			ct.data());
		if (!entry.transcriptStart)
			return Fail(item, "error", protocol::Cancelled, now);
		entry.parts.Wipe();
		entry.parts.bytes.assign(ct.begin(), ct.end());
		entry.partsToSend = HybridParts;
		entry.state = State::WaitReveal;
		return Make("parts", std::to_string(HybridParts));
	}

	Result OnCiphertextComplete(std::map<EntryKey, std::unique_ptr<Entry>>::iterator item, std::uint64_t now)
	{
		Entry& entry = *item->second;
		KemPublic ek;
		std::size_t size = ek.size();
		Secret<32> kemSecret, prk, initiatorKey;
		if (EVP_PKEY_get_raw_public_key(entry.kemKey.get(), ek.data(), &size) != 1 || size != ek.size()
			|| !Decapsulate(entry.kemKey.get(), entry.parts.bytes.data(), kemSecret.bytes)
			|| !protocol::HybridTranscriptHash(entry.init.data(), entry.reply.data(), ek.data(), entry.parts.bytes.data(),
				entry.ownPublic, entry.transcript.bytes)
			|| !protocol::HybridSchedule(entry.classicSecret.bytes, kemSecret.bytes, entry.transcript.bytes, prk.bytes,
				entry.conversationKey.bytes, initiatorKey.bytes, entry.responderKey.bytes))
			return Fail(item, "error", protocol::Cancelled, now);
		entry.kemKey.reset();
		entry.classicSecret.Wipe();
		entry.parts.Wipe();
		return SendReveal(item, initiatorKey.bytes, now);
	}

	Result OnNext(const EntryKey& key, std::uint64_t now)
	{
		const auto item = entries.find(key);
		if (item == entries.end() || item->second->partsToSend == 0)
			return Make("none");
		Entry& entry = *item->second;
		const unsigned index = HybridParts - entry.partsToSend;
		const auto type = entry.initiator ? protocol::EncapsulationKey : protocol::Ciphertext;
		KemPublic ek;
		const unsigned char* data = entry.parts.bytes.data();
		if (entry.initiator)
		{
			std::size_t size = ek.size();
			if (EVP_PKEY_get_raw_public_key(entry.kemKey.get(), ek.data(), &size) != 1 || size != ek.size())
				return Fail(item, "error", protocol::Cancelled, now);
			data = ek.data();
		}
		std::array<unsigned char, PartHeaderSize + protocol::PartSize> part{};
		const auto size = PartDataSize(type, index);
		WriteHeader(part.data(), type, entry.sid, HybridVersion);
		std::copy(entry.ref.begin(), entry.ref.end(), part.begin() + HeaderSize);
		part[PartHeaderSize - 1] = static_cast<unsigned char>(index);
		std::copy_n(data + index * protocol::PartSize, size, part.begin() + PartHeaderSize);
		if (--entry.partsToSend == 0 && !entry.initiator)
			entry.parts.Wipe();
		return Make("part", std::to_string(entry.partsToSend), protocol::EncodeHybrid(type, part.data(), PartHeaderSize + size));
	}

	Result OnReveal(const EntryKey& key, const std::string& body, bool hybrid, std::uint64_t now)
	{
		const auto item = entries.find(key);
		if (item == entries.end())
			return Make("ignore");
		Entry& entry = *item->second;
		const auto* bytes = reinterpret_cast<const unsigned char*>(body.data());
		if (entry.initiator || !entry.SameSid(bytes))
			return Make("ignore");
		if (!hybrid && entry.hybrid && entry.state == State::WaitEk)
			return Downgraded(item, bytes + HeaderSize, now);
		if (entry.hybrid != hybrid || entry.state != State::WaitReveal || entry.partsToSend != 0)
			return Make("ignore");

		if (!entry.hybrid && !entry.SetRef())
			return Fail(item, "error", protocol::Cancelled, now);
		if (!std::equal(entry.ref.begin(), entry.ref.end(), bytes + HeaderSize))
		{
			// The hybrid parts already had the right ref, so this REVEAL was changed.
			if (hybrid)
				return Fail(item, "confirmation_failed", protocol::ConfirmationFailed, now);
			// A REVEAL answering another client's REPLY (several clients on the peer's nick).
			Finish(item, false, now);
			return Make("other_client");
		}

		Bytes32 initiatorPublic, commitment;
		std::copy_n(bytes + HeaderSize + 8, initiatorPublic.size(), initiatorPublic.begin());
		Mac receivedMac;
		std::copy_n(bytes + HeaderSize + 40, receivedMac.size(), receivedMac.begin());
		if (!protocol::Commitment(entry.sid, initiatorPublic, commitment))
			return Fail(item, "error", protocol::Cancelled, now);
		Secret<32> secret, prk, conversationKey, transcript, initiatorKey, responderKey;
		Secret<16> expectedMac;
		if (CRYPTO_memcmp(commitment.data(), entry.init.data() + HeaderSize, commitment.size()) != 0
			|| CRYPTO_memcmp(initiatorPublic.data(), entry.ownPublic.data(), initiatorPublic.size()) == 0
			|| !Derive(entry.key.get(), initiatorPublic, secret.bytes))
			return Fail(item, "confirmation_failed", protocol::ConfirmationFailed, now);
		entry.key.reset();
		const bool scheduled = hybrid
			? FinishHybridTranscript(entry.transcriptStart.get(), initiatorPublic, transcript.bytes)
				&& protocol::HybridSchedule(secret.bytes, entry.kemSecret.bytes, transcript.bytes, prk.bytes,
					conversationKey.bytes, initiatorKey.bytes, responderKey.bytes)
			: protocol::TranscriptHash(entry.init.data(), entry.reply.data(), initiatorPublic, transcript.bytes)
				&& protocol::Schedule(secret.bytes, transcript.bytes, prk.bytes, conversationKey.bytes,
					initiatorKey.bytes, responderKey.bytes);
		entry.kemSecret.Wipe();
		if (!scheduled
			|| !protocol::Mac16(initiatorKey.bytes, transcript.bytes.data(), transcript.bytes.size(), expectedMac.bytes))
			return Fail(item, "error", protocol::Cancelled, now);
		if (CRYPTO_memcmp(expectedMac.bytes.data(), receivedMac.data(), receivedMac.size()) != 0
			|| AllZero(conversationKey.bytes.data(), conversationKey.bytes.size()))
			return Fail(item, "confirmation_failed", protocol::ConfirmationFailed, now);

		Secret<32 + 16> macInput;
		std::copy(transcript.bytes.begin(), transcript.bytes.end(), macInput.bytes.begin());
		std::copy(receivedMac.begin(), receivedMac.end(), macInput.bytes.begin() + 32);
		Mac responderMac;
		std::string code;
		if (!protocol::Mac16(responderKey.bytes, macInput.bytes.data(), macInput.bytes.size(), responderMac))
			return Fail(item, "error", protocol::Cancelled, now);
		{
			SecretString hex;
			HexEncode(conversationKey.bytes.data(), conversationKey.bytes.size(), hex.value);
			if (!VerificationCode(hex.value, code))
				return Fail(item, "error", protocol::Cancelled, now);
		}
		// The responder installs once it knows that the initiator derived the same key.
		if (const auto failure = Install(entry, conversationKey.bytes); !failure.empty())
			return Fail(item, failure.c_str(), failure == "key_conflict" ? protocol::KeyConflict : protocol::Cancelled, now);

		std::array<unsigned char, ConfirmSize> confirm{};
		WriteHeader(confirm.data(), protocol::Confirm, entry.sid, hybrid ? HybridVersion : Version);
		std::copy(responderMac.begin(), responderMac.end(), confirm.begin() + HeaderSize);
		entry.installed = true;
		Finish(item, true, now);
		return Make("installed", code, hybrid ? protocol::EncodeHybrid(protocol::Confirm, confirm.data(), confirm.size())
			: protocol::Encode(protocol::Confirm, confirm.data(), confirm.size()));
	}

	// The responder answered an offer with the hybrid REPLY, but gets a REVEAL of the X25519 exchange.
	Result Downgraded(std::map<EntryKey, std::unique_ptr<Entry>>::iterator item, const unsigned char* ref,
		std::uint64_t now)
	{
		const Entry& entry = *item->second;
		const Sid sid = entry.sid;
		// If ref matches our own REPLY with the version of the X25519 exchange, somebody rewrote it on
		// the way. Otherwise another client on our nick may be completing the exchange: stay silent.
		auto rewritten = entry.reply;
		rewritten[0] = Version;
		Bytes32 digest;
		const bool changed = Sha256({{rewritten.data(), rewritten.size()}}, digest)
			&& std::equal(ref, ref + RefSize, digest.begin());
		Finish(item, false, now);
		return changed ? Make("downgraded", "changed", AbortText(sid, protocol::ConfirmationFailed))
			: Make("downgraded", "unknown");
	}

	Result OnConfirm(const EntryKey& key, const std::string& body, bool hybrid, std::uint64_t now)
	{
		const auto item = entries.find(key);
		if (item == entries.end())
			return Make("ignore");
		Entry& entry = *item->second;
		const auto* bytes = reinterpret_cast<const unsigned char*>(body.data());
		if (!entry.initiator || entry.state != State::WaitConfirm || entry.hybrid != hybrid || !entry.SameSid(bytes))
			return Make("ignore");

		Secret<32 + 16> macInput;
		std::copy(entry.transcript.bytes.begin(), entry.transcript.bytes.end(), macInput.bytes.begin());
		std::copy(entry.initiatorMac.begin(), entry.initiatorMac.end(), macInput.bytes.begin() + 32);
		Secret<16> expectedMac;
		if (!protocol::Mac16(entry.responderKey.bytes, macInput.bytes.data(), macInput.bytes.size(), expectedMac.bytes))
			return Fail(item, "error", protocol::Cancelled, now);
		if (CRYPTO_memcmp(expectedMac.bytes.data(), bytes + HeaderSize, expectedMac.bytes.size()) != 0)
			return Fail(item, "confirmation_failed", protocol::ConfirmationFailed, now);
		std::string code;
		{
			SecretString hex;
			HexEncode(entry.conversationKey.bytes.data(), entry.conversationKey.bytes.size(), hex.value);
			if (!VerificationCode(hex.value, code))
				return Fail(item, "error", protocol::Cancelled, now);
		}
		if (const auto failure = Install(entry, entry.conversationKey.bytes); !failure.empty())
			return Fail(item, failure.c_str(), failure == "key_conflict" ? protocol::KeyConflict : protocol::Cancelled, now);
		entry.installed = true;
		Finish(item, false, now);
		return Make("installed", code);
	}

	Result OnAbort(const EntryKey& key, const std::string& body, std::uint64_t now)
	{
		const auto* bytes = reinterpret_cast<const unsigned char*>(body.data());
		const char* reason = protocol::ReasonName(bytes[HeaderSize]);
		// Unauthenticated: only an exchange with this peer and this ID is affected, and
		// a stored key is never changed. An ABORT is never answered.
		const auto item = entries.find(key);
		if (item != entries.end() && item->second->state != State::Expired
			&& std::equal(item->second->sid.begin(), item->second->sid.end(), bytes + 2))
		{
			Finish(item, false, now);
			return Make("peer_abort", reason);
		}
		for (const auto& done : finished)
		{
			if (done.installedAsResponder && done.cid == key.first && done.peer == key.second
				&& std::equal(done.sid.begin(), done.sid.end(), bytes + 2)
				&& now - done.at < AbortAfterInstallSeconds * 1000ull)
				return Make("peer_abort_installed", reason);
		}
		return Make("ignore");
	}
};

Engine::Engine(KeyStore& store) : m_impl(std::make_unique<Impl>(store)) {}

Engine::~Engine() = default;

Result Engine::Start(const std::string& cid, const std::string& network, const std::string& nick, bool replace,
	const Config& config)
{
	const ErrorQueueScope errors;
	if (!ValidCid(cid) || !ValidName(nick))
		return Make("error", "invalid");
	if (!ValidNetwork(network))
		return Make("error", "network");
	const bool hybrid = config.hybrid != Hybrid::Off && HybridAvailable();
	if (config.hybrid == Hybrid::Require && !hybrid)
		return Make("error", "no_hybrid");
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	const EntryKey key{cid, FoldNick(nick)};
	if (const auto* running = m_impl->Find(key))
		return Make("error", running->state == State::WaitAccept ? "pending" : "busy");
	if (m_impl->Live() >= MaxEntries)
		return Make("error", "full");
	KeyState current;
	if (!m_impl->store.ReadAeadKeyState(network, nick, current))
		return Make("error", "store");
	if (current.present && !replace)
		return Make("error", "has_aead_key");

	auto entry = std::make_unique<Entry>();
	entry->cid = cid;
	entry->nick = nick;
	entry->network = network;
	entry->initiator = true;
	entry->state = State::WaitReply;
	entry->deadline = now + config.timeoutSeconds * 1000ull;
	entry->snapshot = current;
	entry->offered = hybrid;
	entry->require = config.hybrid == Hybrid::Require;
	if (config.hybrid != Hybrid::Off)
		entry->limit = hybrid ? "peer" : "openssl";
	entry->key = GenerateKeyPair(entry->ownPublic);
	Bytes32 commitment;
	if (!entry->key || !GenerateSid(entry->sid, hybrid) || !protocol::Commitment(entry->sid, entry->ownPublic, commitment))
		return Make("error", "rng");
	WriteHeader(entry->init.data(), protocol::Init, entry->sid);
	std::copy(commitment.begin(), commitment.end(), entry->init.begin() + HeaderSize);
	auto text = protocol::Encode(protocol::Init, entry->init.data(), entry->init.size());
	m_impl->entries[key] = std::move(entry);
	return Make("send", "-", std::move(text));
}

Result Engine::Receive(const std::string& cid, const std::string& network, const std::string& legacyNetwork,
	const std::string& nick, std::string_view text, const Config& config)
{
	const ErrorQueueScope errors;
	if (!ValidCid(cid) || !ValidName(nick))
		return Make("ignore");
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	const EntryKey key{cid, FoldNick(nick)};

	protocol::Type type;
	std::string body;
	if (text.starts_with(HybridTokenPrefix))
	{
		if (!protocol::ParseHybrid(text, type, body))
			return m_impl->Invalid(key, now);
		switch (type)
		{
		case protocol::Reply:
			return m_impl->OnReply(key, body, true, now);
		case protocol::EncapsulationKey:
		case protocol::Ciphertext:
			return m_impl->OnPart(key, type, body, now);
		case protocol::Reveal:
			return m_impl->OnReveal(key, body, true, now);
		case protocol::Confirm:
			return m_impl->OnConfirm(key, body, true, now);
		default:
			return Make("ignore");
		}
	}
	if (!protocol::Parse(text, type, body))
		return m_impl->Invalid(key, now);
	if (body.size() >= 1 && static_cast<unsigned char>(body[0]) != Version)
	{
		// No negotiation: an INIT of another version is refused, everything else ignored.
		if (type != protocol::Init || body.size() < HeaderSize)
			return Make("ignore");
		Sid sid;
		std::copy_n(reinterpret_cast<const unsigned char*>(body.data()) + 2, sid.size(), sid.begin());
		return Make("unsupported", "-", AbortText(sid, protocol::UnsupportedVersion));
	}
	if (body.size() != BodySize(type) || static_cast<unsigned char>(body[1]) != type)
		return m_impl->Invalid(key, now);

	switch (type)
	{
	case protocol::Init:
		if (!ValidNetwork(network))
			return Make("ignore");
		return m_impl->OnInit(key, network, legacyNetwork, nick, body, config, now);
	case protocol::Reply:
		return m_impl->OnReply(key, body, false, now);
	case protocol::Reveal:
		return m_impl->OnReveal(key, body, false, now);
	case protocol::Confirm:
		return m_impl->OnConfirm(key, body, false, now);
	case protocol::Abort:
		return m_impl->OnAbort(key, body, now);
	default:
		return Make("ignore");
	}
}

Result Engine::Accept(const std::string& cid, const std::string& nick)
{
	const ErrorQueueScope errors;
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	const auto item = m_impl->entries.find({cid, FoldNick(nick)});
	if (item == m_impl->entries.end() || item->second->state != State::WaitAccept)
		return Make("error", "none");
	Entry& entry = *item->second;
	// The user consents to replacing the key stored now.
	if (!m_impl->store.ReadAeadKeyState(entry.network, entry.nick, entry.snapshot))
		return Make("error", "store");
	std::string text;
	if (!m_impl->Respond(entry, text, now))
	{
		m_impl->Finish(item, false, now);
		return Make("error", "rng");
	}
	return Make("send", "-", std::move(text));
}

Result Engine::Decline(const std::string& cid, const std::string& nick)
{
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	const auto item = m_impl->entries.find({cid, FoldNick(nick)});
	if (item == m_impl->entries.end() || item->second->state != State::WaitAccept)
		return Make("none");
	const Sid sid = item->second->sid;
	m_impl->Finish(item, false, now);
	return Make("send", "-", AbortText(sid, protocol::Declined));
}

Result Engine::Cancel(const std::string& cid, const std::string& nick, const std::string& reason)
{
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	const auto item = m_impl->entries.find({cid, FoldNick(nick)});
	if (item == m_impl->entries.end())
		return Make("none");
	if (item->second->state == State::Expired)
	{
		m_impl->entries.erase(item);
		return Make("none");
	}
	const Sid sid = item->second->sid;
	const char* state = StateName(item->second->state);
	m_impl->Finish(item, false, now);
	return Make("send", state, AbortText(sid, reason == "timeout" ? protocol::Timeout : protocol::Cancelled));
}

Result Engine::Expired(const std::string& cid, const std::string& nick)
{
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	const auto item = m_impl->entries.find({cid, FoldNick(nick)});
	if (item == m_impl->entries.end())
		return Make("none");
	Entry& entry = *item->second;
	if (entry.state != State::Expired)
		return Make("running", std::to_string((entry.deadline - now + 999) / 1000));
	const Sid sid = entry.sid;
	const char* state = StateName(entry.expiredState);
	m_impl->entries.erase(item);
	return Make("expired", state, AbortText(sid, protocol::Timeout));
}

Result Engine::Next(const std::string& cid, const std::string& nick)
{
	const ErrorQueueScope errors;
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	return m_impl->OnNext({cid, FoldNick(nick)}, now);
}

Result Engine::Method(const std::string& cid, const std::string& nick)
{
	const std::lock_guard lock(m_impl->mutex);
	const auto peer = FoldNick(nick);
	const auto done = std::find_if(m_impl->finished.rbegin(), m_impl->finished.rend(),
		[&](const Finished& item) { return item.installed && item.cid == cid && item.peer == peer; });
	if (done == m_impl->finished.rend())
		return Make("none");
	if (done->hybrid)
		return Make("hybrid");
	return Make("x25519", done->limit, std::string_view(done->limit) == "openssl" ? OpenSslVersion() : std::string());
}

std::string Engine::Status(const std::string& cid, const std::string& nick)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	const auto* entry = m_impl->Find({cid, FoldNick(nick)});
	return entry ? StateName(entry->state) : "none";
}

void Engine::Reset(const std::string& cid)
{
	const std::lock_guard lock(m_impl->mutex);
	std::erase_if(m_impl->entries, [&cid](const auto& item) { return item.first.first == cid; });
	std::erase_if(m_impl->invalidNoticed, [&cid](const auto& item) { return item.first.first == cid; });
}

void Engine::ResetAll()
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->entries.clear();
	m_impl->finished.clear();
	m_impl->invalidNoticed.clear();
}

std::size_t Engine::Running()
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	return m_impl->Live();
}

#ifdef FISH_AEAD_KX_TEST
namespace test
{
void QueuePrivateKey(const Bytes32& privateKey)
{
	std::lock_guard lock(testMutex);
	testPrivateKeys.push_back(privateKey);
}

void QueueSid(const Sid& sid)
{
	std::lock_guard lock(testMutex);
	testSids.push_back(sid);
}

void SetClock(std::uint64_t milliseconds)
{
	testClock = milliseconds;
}

void QueueKemSeed(const std::array<unsigned char, 64>& seed)
{
	std::lock_guard lock(testMutex);
	testKemSeeds.push_back(seed);
}

void QueueKemRandomness(const Bytes32& randomness)
{
	std::lock_guard lock(testMutex);
	testKemRandomness.push_back(randomness);
}

void SetHybridAvailable(int available)
{
	testHybridAvailable = available;
}
}
#endif
}
