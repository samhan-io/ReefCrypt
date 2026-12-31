#include "aead.h"

#include <algorithm>
#include <atomic>
#include <compare>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

namespace fish_aead
{
namespace
{
constexpr std::size_t SessionSize = 16;
constexpr std::size_t TimestampSize = 6;
constexpr std::size_t CounterSize = 8;
constexpr std::size_t HeaderSize = SessionSize + TimestampSize + CounterSize;
constexpr std::size_t TagSize = 16;
constexpr std::size_t NonceSize = 12;
constexpr std::size_t TopicSaltSize = 16;
constexpr std::size_t TopicHeaderSize = TopicSaltSize + TimestampSize;
constexpr std::size_t MaxTopicLength = TopicCapacity(MaxFrameLength);
constexpr std::string_view TopicInfo = "FiSH-AEAD1 topic";
constexpr std::size_t MaxWireSize = HeaderSize + MaxPlaintextLength + TagSize;
static_assert(TopicHeaderSize + MaxTopicLength + TagSize <= MaxWireSize);
constexpr std::size_t ReplayWindowSize = 64;
constexpr std::string_view Base64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

using Session = std::array<unsigned char, SessionSize>;
using Header = std::span<const unsigned char, HeaderSize>;
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Kdf = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
using KdfContext = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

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
struct SensitiveBytes
{
	std::array<unsigned char, N> bytes{};
	~SensitiveBytes() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

using Digest = std::array<unsigned char, 32>;

struct SendState
{
	Session session{};
	std::uint64_t nextCounter = 0;
	bool exhausted = false;
};

struct ReplayWindow
{
	std::uint64_t highest;
	std::uint64_t seen;
};

struct Epoch
{
	ReplayWindow window;
	// Newest authenticated timestamp. Once it leaves the freshness window,
	// every frame of this epoch is stale and the epoch can be forgotten.
	std::int64_t newestTimestamp;
	std::list<Session>::iterator recent;
};

struct KeyReplay
{
	std::map<Session, Epoch> epochs;
	// Most recently used session first.
	std::list<Session> recent;
	// Newest timestamp of any epoch evicted at capacity. A frame from an unknown
	// session must be newer, so frames of an evicted epoch cannot be replayed.
	std::int64_t evictedNewest = INT64_MIN;

	void Erase(std::map<Session, Epoch>::iterator epoch)
	{
		recent.erase(epoch->second.recent);
		epochs.erase(epoch);
	}

	void Evict(std::map<Session, Epoch>::iterator epoch)
	{
		evictedNewest = std::max(evictedNewest, epoch->second.newestTimestamp);
		Erase(epoch);
	}
};

struct State
{
	std::mutex mutex;
	// Sending state is per conversation key so that unrelated conversations
	// and networks never observe the same session ID.
	std::map<Digest, SendState> senders;
	// Every session this process has used to send, under any key.
	std::set<Session> ownSessions;
	// Replay state per conversation key, so that one conversation cannot
	// displace the state of another.
	std::map<Digest, KeyReplay> replay;
	// Newest timestamp of the topics opened under each conversation key.
	std::map<Digest, std::int64_t> newestTopics;
};

#ifdef FISH_AEAD_TEST
// Test executables simulate separate processes with independent states.
std::array<State, 2> testStates;
std::atomic<std::size_t> testPeer = 0;

State& CurrentState()
{
	return testStates[testPeer.load()];
}
#else
State& CurrentState()
{
	static State state;
	return state;
}
#endif

#ifdef FISH_AEAD_TEST
constexpr std::int64_t SystemClock = INT64_MIN;
std::atomic<std::int64_t> testClock = SystemClock;
std::optional<std::array<unsigned char, TopicSaltSize>> testSalt;
#endif

// Unix time in seconds, or a negative value if it cannot be represented on the wire.
std::int64_t Now()
{
#ifdef FISH_AEAD_TEST
	if (const auto fixed = testClock.load(); fixed != SystemClock)
		return fixed;
#endif
	const auto now = static_cast<std::int64_t>(std::time(nullptr));
	return now >= 0 && now < (std::int64_t{1} << (8 * TimestampSize)) ? now : -1;
}

using Timestamp = std::span<const unsigned char, TimestampSize>;

std::int64_t ReadTimestamp(Timestamp bytes)
{
	std::int64_t timestamp = 0;
	for (const auto byte : bytes)
		timestamp = (timestamp << 8) | byte;
	return timestamp;
}

void WriteTimestamp(std::int64_t timestamp, std::span<unsigned char, TimestampSize> bytes)
{
	for (std::size_t i = 0; i < TimestampSize; ++i)
		bytes[TimestampSize - 1 - i] = static_cast<unsigned char>(timestamp >> (8 * i));
}

std::int64_t HeaderTimestamp(Header header)
{
	return ReadTimestamp(header.subspan<SessionSize, TimestampSize>());
}

std::uint64_t HeaderCounter(Header header)
{
	std::uint64_t counter = 0;
	for (const auto byte : header.last<CounterSize>())
		counter = (counter << 8) | byte;
	return counter;
}

bool Fresh(std::int64_t timestamp, std::int64_t now)
{
	return now >= 0 && timestamp >= now - FreshnessWindowSeconds && timestamp <= now + FreshnessWindowSeconds;
}

bool KeyDigest(const Key& key, Digest& digest)
{
	// Index in-memory state without retaining the conversation key itself.
	std::size_t digestLength = 0;
	return EVP_Q_digest(nullptr, "SHA256", nullptr, key.data(), key.size(), digest.data(), &digestLength) == 1
		&& digestLength == digest.size();
}

bool ReserveHeader(const Key& key, std::span<unsigned char, HeaderSize> header)
{
	Digest digest;
	const auto now = Now();
	if (now < 0 || !KeyDigest(key, digest))
		return false;
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	auto found = state.senders.find(digest);
	if (found == state.senders.end())
	{
		// Create a random session lazily, the first time this key is used to send.
		SendState fresh;
		if (RAND_bytes(fresh.session.data(), static_cast<int>(fresh.session.size())) != 1)
			return false;
		found = state.senders.emplace(digest, fresh).first;
		state.ownSessions.insert(fresh.session);
	}
	auto& sender = found->second;
	if (sender.exhausted)
		return false;

	std::copy(sender.session.begin(), sender.session.end(), header.begin());
	WriteTimestamp(now, header.subspan<SessionSize, TimestampSize>());
	for (std::size_t i = 0; i < CounterSize; ++i)
		header[HeaderSize - 1 - i] = static_cast<unsigned char>(sender.nextCounter >> (8 * i));
	// Reserve before encryption and burn the value on any subsequent failure.
	if (sender.nextCounter == UINT64_MAX)
		sender.exhausted = true;
	else
		++sender.nextCounter;
	return true;
}

bool AcceptCounter(const Key& key, Header header)
{
	Session session;
	std::copy_n(header.begin(), SessionSize, session.begin());
	Digest digest;
	if (!KeyDigest(key, digest))
		return false;
	const auto counter = HeaderCounter(header);
	const auto timestamp = HeaderTimestamp(header);
	const auto now = Now();

	// Only authenticated, valid messages reach this lock or consume an epoch slot.
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	// A relay can reflect our own frames back to us. Nobody else uses our
	// sessions, so a frame carrying one of them never comes from a peer.
	if (state.ownSessions.contains(session))
		return false;

	auto& replay = state.replay[digest];
	for (auto epoch = replay.epochs.begin(); epoch != replay.epochs.end();)
	{
		const auto current = epoch++;
		if (!Fresh(current->second.newestTimestamp, now))
			replay.Erase(current);
	}

	const auto found = replay.epochs.find(session);
	if (found == replay.epochs.end())
	{
		// The session may be one that was evicted: only accept it if it is newer
		// than everything evicted. Once the evicted epochs are stale, this always holds.
		if (timestamp <= replay.evictedNewest)
			return false;
		// Every holder of the key can create sessions at will. Evict the least
		// recently used epoch instead of refusing new sessions for everyone.
		if (replay.epochs.size() >= MaxReplayEpochsPerKey)
		{
			const auto oldest = replay.epochs.find(replay.recent.back());
			replay.Evict(oldest);
		}
		replay.recent.push_front(session);
		replay.epochs.emplace(session, Epoch{ReplayWindow{counter, 1}, timestamp, replay.recent.begin()});
		return true;
	}

	auto& epoch = found->second;
	auto& window = epoch.window;
	if (counter > window.highest)
	{
		const auto delta = counter - window.highest;
		window.seen = delta < ReplayWindowSize ? (window.seen << delta) | 1 : 1;
		window.highest = counter;
	}
	else
	{
		const auto delta = window.highest - counter;
		if (delta >= ReplayWindowSize)
			return false;
		const auto mask = std::uint64_t{1} << delta;
		if ((window.seen & mask) != 0)
			return false;
		window.seen |= mask;
	}
	epoch.newestTimestamp = std::max(epoch.newestTimestamp, timestamp);
	replay.recent.splice(replay.recent.begin(), replay.recent, epoch.recent);
	return true;
}

std::string_view KindInfo(Kind kind)
{
	return kind == Kind::Message ? "FiSH-AEAD1 traffic" : kind == Kind::Notice ? "FiSH-AEAD1 notice" : "FiSH-AEAD1 key share";
}

bool DeriveTrafficKey(std::string_view info, const Key& key, std::span<const unsigned char> salt, Key& trafficKey)
{
	const Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
	if (!kdf)
		return false;
	const KdfContext context(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
	if (!context)
		return false;

	char digest[] = "SHA256";
	int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
	const OSSL_PARAM params[] = {
		OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
		OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<unsigned char*>(key.data()), key.size()),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<unsigned char*>(salt.data()), salt.size()),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char*>(info.data()), info.size()),
		OSSL_PARAM_construct_end()
	};
	return EVP_KDF_derive(context.get(), trafficKey.data(), trafficKey.size(), params) == 1;
}

using Nonce = std::array<unsigned char, NonceSize>;

Nonce CounterNonce(Header header)
{
	Nonce nonce{};
	const auto counter = header.last<CounterSize>();
	std::copy(counter.begin(), counter.end(), nonce.begin() + 4);
	return nonce;
}

// The marker and the header are the additional authenticated data.
bool InitCipher(std::string_view marker, EVP_CIPHER_CTX* context, const Key& trafficKey, const Nonce& nonce,
	std::span<const unsigned char> header, bool encrypt)
{
	int unused = 0;
	return EVP_CipherInit_ex2(context, EVP_chacha20_poly1305(), trafficKey.data(), nonce.data(), encrypt, nullptr) == 1
		&& EVP_CipherUpdate(context, nullptr, &unused, reinterpret_cast<const unsigned char*>(marker.data()),
			static_cast<int>(marker.size())) == 1
		&& EVP_CipherUpdate(context, nullptr, &unused, header.data(), static_cast<int>(header.size())) == 1;
}

std::string Encode(std::string_view marker, std::span<const unsigned char> bytes)
{
	std::string frame(marker);
	frame.reserve(marker.size() + (4 * bytes.size() + 2) / 3);
	std::uint32_t bits = 0;
	unsigned int count = 0;
	for (const auto byte : bytes)
	{
		bits = (bits << 8) | byte;
		count += 8;
		while (count >= 6)
		{
			count -= 6;
			frame += Base64url[(bits >> count) & 63];
		}
	}
	if (count != 0)
		frame += Base64url[(bits << (6 - count)) & 63];
	return frame;
}

bool Decode(std::string_view payload, std::span<unsigned char, MaxWireSize> bytes, std::size_t& size)
{
	if (payload.size() % 4 == 1 || payload.size() * 6 / 8 > bytes.size())
		return false;
	std::uint32_t bits = 0;
	unsigned int count = 0;
	size = 0;
	for (const char character : payload)
	{
		const auto value = Base64url.find(character);
		if (value == std::string_view::npos)
			return false;
		bits = (bits << 6) | static_cast<std::uint32_t>(value);
		count += 6;
		if (count >= 8)
		{
			count -= 8;
			bytes[size++] = static_cast<unsigned char>(bits >> count);
		}
	}
	// RFC 4648 canonical encoding requires zero bits beyond the final byte.
	return (bits & ((std::uint32_t{1} << count) - 1)) == 0;
}

int HexValue(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

bool ValidText(std::string_view text)
{
	return !text.empty() && text.find_first_of(std::string_view("\0\r\n", 3)) == std::string_view::npos;
}

bool ValidPlaintext(Kind kind, std::string_view text)
{
	// A shared key is binary. Everything else is text of one IRC line.
	return (kind == Kind::KeyShare ? !text.empty() : ValidText(text)) && text.size() <= MaxPlaintextLength;
}

bool ValidTopic(std::string_view text)
{
	return ValidText(text) && text.size() <= MaxTopicLength && text.find('\x01') == std::string_view::npos;
}

// Encrypts plaintext behind the header at the start of wire, appends the tag and encodes the frame.
bool SealFrame(std::string_view marker, std::string_view info, const Key& key, std::span<const unsigned char> salt,
	const Nonce& nonce, std::span<unsigned char, MaxWireSize> wire, std::size_t headerSize, std::string_view plaintext, std::string& frame)
{
	SensitiveBytes<32> trafficKey;
	const CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	if (headerSize + plaintext.size() + TagSize > wire.size() || !context || !DeriveTrafficKey(info, key, salt, trafficKey.bytes)
		|| !InitCipher(marker, context.get(), trafficKey.bytes, nonce, wire.first(headerSize), true))
		return false;

	auto* encrypted = wire.data() + headerSize;
	const int size = static_cast<int>(plaintext.size());
	int written = 0;
	int final = 0;
	if (EVP_EncryptUpdate(context.get(), encrypted, &written,
		reinterpret_cast<const unsigned char*>(plaintext.data()), size) != 1
		|| written != size || EVP_EncryptFinal_ex(context.get(), encrypted + written, &final) != 1
		|| final != 0 || EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, TagSize, encrypted + size) != 1)
		return false;
	frame = Encode(marker, wire.first(headerSize + size + TagSize));
	return true;
}

using ClearText = SensitiveBytes<MaxWireSize + EVP_MAX_BLOCK_LENGTH>;

// Verifies and decrypts a decoded frame into clear, and returns the text or an empty view.
std::string_view OpenFrame(std::string_view marker, std::string_view info, const Key& key, std::span<const unsigned char> salt,
	const Nonce& nonce, std::span<unsigned char> wire, std::size_t headerSize, ClearText& clear)
{
	if (wire.size() <= headerSize + TagSize)
		return {};
	SensitiveBytes<32> trafficKey;
	const CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	if (!context || !DeriveTrafficKey(info, key, salt, trafficKey.bytes)
		|| !InitCipher(marker, context.get(), trafficKey.bytes, nonce, wire.first(headerSize), false))
		return {};

	const int size = static_cast<int>(wire.size() - headerSize - TagSize);
	auto* encrypted = wire.data() + headerSize;
	int written = 0;
	int final = 0;
	if (EVP_DecryptUpdate(context.get(), clear.bytes.data(), &written, encrypted, size) != 1
		|| written != size || EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG, TagSize, encrypted + size) != 1
		|| EVP_DecryptFinal_ex(context.get(), clear.bytes.data() + written, &final) != 1 || final != 0)
		return {};
	return { reinterpret_cast<const char*>(clear.bytes.data()), static_cast<std::size_t>(size) };
}

// Decodes the wire bytes of a frame. False if it has another marker or is malformed.
bool DecodeFrame(std::string_view marker, std::string_view frame, std::span<unsigned char, MaxWireSize> wire, std::size_t& size)
{
	return frame.starts_with(marker) && frame.size() <= MaxFrameLength && Decode(frame.substr(marker.size()), wire, size);
}

// The frames of a Kind, which share one header format.
std::string_view OpenKind(Kind kind, const Key& key, std::span<unsigned char> wire, ClearText& clear)
{
	const auto header = Header(wire.first<HeaderSize>());
	const auto text = OpenFrame(KindMarker(kind), KindInfo(kind), key, header.first<SessionSize>(), CounterNonce(header), wire, HeaderSize, clear);
	return ValidPlaintext(kind, text) ? text : std::string_view();
}

bool IsOwnSession(Header header)
{
	Session session;
	std::copy_n(header.begin(), SessionSize, session.begin());
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	return state.ownSessions.contains(session);
}
}

bool ParseKey(std::string_view hex, Key& key)
{
	if (hex.size() != key.size() * 2)
		return false;
	SensitiveBytes<32> parsed;
	unsigned char any = 0;
	for (std::size_t i = 0; i < parsed.bytes.size(); ++i)
	{
		const int high = HexValue(hex[i * 2]);
		const int low = HexValue(hex[i * 2 + 1]);
		if (high < 0 || low < 0)
			return false;
		parsed.bytes[i] = static_cast<unsigned char>((high << 4) | low);
		any |= parsed.bytes[i];
	}
	// An all-zero key is a placeholder, never a generated secret.
	if (any == 0)
		return false;
	key = parsed.bytes;
	return true;
}

bool GenerateKeyHex(std::string& hex)
{
	const ErrorQueueScope errors;
	SensitiveBytes<32> key;
	unsigned char any = 0;
	do
	{
		if (RAND_bytes(key.bytes.data(), static_cast<int>(key.bytes.size())) != 1)
			return false;
		any = 0;
		for (const auto byte : key.bytes)
			any |= byte;
	} while (any == 0);

	constexpr std::string_view Digits = "0123456789abcdef";
	std::string encoded(key.bytes.size() * 2, '0');
	for (std::size_t i = 0; i < key.bytes.size(); ++i)
	{
		encoded[i * 2] = Digits[key.bytes[i] >> 4];
		encoded[i * 2 + 1] = Digits[key.bytes[i] & 15];
	}
	if (!hex.empty())
		OPENSSL_cleanse(hex.data(), hex.size());
	hex.swap(encoded);
	OPENSSL_cleanse(encoded.data(), encoded.size());
	return true;
}

bool SplitPlaintext(std::string_view text, std::size_t maxBytes, std::size_t maxParts, std::vector<std::string_view>& parts)
{
	parts.clear();
	while (!text.empty())
	{
		if (maxBytes == 0 || parts.size() == maxParts)
		{
			parts.clear();
			return false;
		}
		std::size_t size = text.size();
		if (size > maxBytes)
		{
			const auto allowed = [text](std::size_t cut) {
				return text[cut] != 0x01 && (static_cast<unsigned char>(text[cut]) & 0xC0) != 0x80;
			};
			// Look for a space in the second half only, so that parts stay reasonably full.
			size = maxBytes;
			while (size > maxBytes / 2 && !(text[size - 1] == ' ' && allowed(size)))
				--size;
			if (size <= maxBytes / 2)
			{
				size = maxBytes;
				// Text in a legacy 8-bit charset can look like endless continuation bytes.
				while (size > 0 && maxBytes - size < 4 && !allowed(size))
					--size;
				if (size == 0 || !allowed(size))
				{
					size = maxBytes;
					while (size > 0 && text[size] == 0x01)
						--size;
				}
				if (size == 0)
				{
					parts.clear();
					return false;
				}
			}
		}
		parts.push_back(text.substr(0, size));
		text.remove_prefix(size);
	}
	return !parts.empty();
}

bool Seal(Kind kind, const Key& key, std::string_view plaintext, std::string& frame)
{
	if (!ValidPlaintext(kind, plaintext) || plaintext.size() > PlaintextCapacity(MaxFrameLength, kind))
		return false;
	const ErrorQueueScope errors;
	std::array<unsigned char, MaxWireSize> wire{};
	const auto header = std::span(wire).first<HeaderSize>();
	if (!ReserveHeader(key, header))
		return false;
	return SealFrame(KindMarker(kind), KindInfo(kind), key, header.first<SessionSize>(), CounterNonce(header), wire, HeaderSize, plaintext, frame);
}

bool Open(Kind kind, const Key& key, std::string_view frame, std::string& plaintext, FrameInfo* info)
{
	std::array<unsigned char, MaxWireSize> wire{};
	std::size_t wireSize = 0;
	if (!DecodeFrame(KindMarker(kind), frame, wire, wireSize) || wireSize <= HeaderSize + TagSize)
		return false;
	const ErrorQueueScope errors;
	const auto header = Header(std::span(wire).first<HeaderSize>());
	// Replay state lives in memory only. The freshness window bounds what a
	// restarted receiver, which has lost that state, can be made to accept again.
	if (!Fresh(HeaderTimestamp(header), Now()))
		return false;

	ClearText clear;
	const auto text = OpenKind(kind, key, std::span(wire).first(wireSize), clear);
	if (text.empty() || !AcceptCounter(key, header))
		return false;
	plaintext.assign(text);
	if (info)
	{
		std::copy_n(header.begin(), SessionSize, info->session.begin());
		info->timestamp = HeaderTimestamp(header);
		info->counter = HeaderCounter(header);
	}
	return true;
}

bool OpenOld(Kind kind, const Key& key, std::string_view frame, std::string& plaintext, std::int64_t& timestamp)
{
	std::array<unsigned char, MaxWireSize> wire{};
	std::size_t wireSize = 0;
	// A shared key is never taken from an old frame.
	if (kind == Kind::KeyShare || !DecodeFrame(KindMarker(kind), frame, wire, wireSize) || wireSize <= HeaderSize + TagSize)
		return false;
	const ErrorQueueScope errors;
	const auto header = Header(std::span(wire).first<HeaderSize>());
	const auto sealed = HeaderTimestamp(header);
	// Without a usable clock, nothing counts as old.
	if (sealed >= Now() - FreshnessWindowSeconds)
		return false;

	ClearText clear;
	const auto text = OpenKind(kind, key, std::span(wire).first(wireSize), clear);
	if (text.empty() || IsOwnSession(header))
		return false;
	plaintext.assign(text);
	timestamp = sealed;
	return true;
}

bool SealTopic(const Key& key, std::string_view plaintext, std::string& frame)
{
	const auto now = Now();
	if (!ValidTopic(plaintext) || now < 0)
		return false;
	const ErrorQueueScope errors;
	std::array<unsigned char, MaxWireSize> wire{};
	const auto salt = std::span(wire).first<TopicSaltSize>();
#ifdef FISH_AEAD_TEST
	if (testSalt)
		std::copy(testSalt->begin(), testSalt->end(), salt.begin());
	else
#endif
	// A new traffic key for every topic: only a repeated salt could reuse the fixed nonce.
	if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1)
		return false;
	WriteTimestamp(now, std::span(wire).subspan<TopicSaltSize, TimestampSize>());
	return SealFrame(TopicMarker, TopicInfo, key, salt, Nonce{}, wire, TopicHeaderSize, plaintext, frame);
}

bool OpenTopic(const Key& key, std::string_view frame, bool live, Topic& topic)
{
	std::array<unsigned char, MaxWireSize> wire{};
	std::size_t wireSize = 0;
	if (!DecodeFrame(TopicMarker, frame, wire, wireSize) || wireSize <= TopicHeaderSize + TagSize)
		return false;
	const ErrorQueueScope errors;
	ClearText clear;
	const auto text = OpenFrame(TopicMarker, TopicInfo, key, std::span(wire).first<TopicSaltSize>(), Nonce{},
		std::span(wire).first(wireSize), TopicHeaderSize, clear);
	Digest digest;
	if (!ValidTopic(text) || !KeyDigest(key, digest))
		return false;

	const auto timestamp = ReadTimestamp(std::span(wire).subspan<TopicSaltSize, TimestampSize>());
	const auto now = Now();
	auto date = TopicDate::Current;
	if (now < 0 || timestamp > now + FreshnessWindowSeconds)
		date = TopicDate::Wrong;
	else
	{
		auto& state = CurrentState();
		const std::lock_guard lock(state.mutex);
		const auto newest = state.newestTopics.try_emplace(digest, timestamp).first;
		if (timestamp < newest->second || (live && !Fresh(timestamp, now)))
			date = TopicDate::Old;
		newest->second = std::max(newest->second, timestamp);
	}
	topic.text.assign(text);
	topic.timestamp = timestamp;
	topic.date = date;
	return true;
}

#ifdef FISH_AEAD_TEST
namespace test
{
// Test executables only. The production DLL always uses an OS-seeded session.
void SetSender(const Key& key, const Session& session, std::uint64_t counter)
{
	Digest digest;
	if (!KeyDigest(key, digest))
		std::abort();
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	state.senders[digest] = SendState{session, counter, false};
	state.ownSessions.insert(session);
}

// Use a fixed Unix time, or the system clock for INT64_MIN.
void SetClock(std::int64_t now)
{
	testClock = now;
}

// Use a fixed salt for topics, or random ones for no value.
void SetTopicSalt(const std::optional<std::array<unsigned char, TopicSaltSize>>& salt)
{
	testSalt = salt;
}

// Number of replay epochs retained for a conversation key in the current peer.
std::size_t EpochCount(const Key& key)
{
	Digest digest;
	if (!KeyDigest(key, digest))
		std::abort();
	auto& state = CurrentState();
	const std::lock_guard lock(state.mutex);
	const auto found = state.replay.find(digest);
	return found == state.replay.end() ? 0 : found->second.epochs.size();
}

// Select which simulated process subsequent operations use.
void UsePeer(std::size_t peer)
{
	testPeer = peer;
}
}
#endif
}
