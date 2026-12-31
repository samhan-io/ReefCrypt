#include "aead.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <optional>
#include <set>
#include <thread>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

namespace fish_aead::test
{
void SetSender(const Key& key, const std::array<unsigned char, 16>& session, std::uint64_t counter);
void UsePeer(std::size_t peer);
void SetClock(std::int64_t now);
std::size_t EpochCount(const Key& key);
void SetTopicSalt(const std::optional<std::array<unsigned char, 16>>& salt);
}

namespace
{
using namespace fish_aead;

void Require(bool condition, const char* description)
{
	if (!condition)
	{
		std::cerr << description << '\n';
		std::exit(1);
	}
}

// Peer 0 sends and peer 1 receives, as two separate mIRC processes would.
constexpr std::size_t SenderPeer = 0;
constexpr std::size_t ReceiverPeer = 1;

bool SealFromPeer(const Key& key, std::string_view plaintext, std::string& frame)
{
	test::UsePeer(SenderPeer);
	const bool sealed = Seal(key, plaintext, frame);
	test::UsePeer(ReceiverPeer);
	return sealed;
}

void SetPeerSender(const Key& key, const std::array<unsigned char, 16>& session, std::uint64_t counter)
{
	test::UsePeer(SenderPeer);
	test::SetSender(key, session, counter);
	test::UsePeer(ReceiverPeer);
}

template <std::size_t N>
std::array<unsigned char, N> DecodeHex(const char* hex)
{
	std::array<unsigned char, N> bytes{};
	std::size_t length = 0;
	Require(OPENSSL_hexstr2buf_ex(bytes.data(), bytes.size(), &length, hex, '\0') == 1 && length == N,
		"Invalid hexadecimal test fixture");
	return bytes;
}

void CheckRfc8439()
{
	// RFC 8439 section 2.8.2, https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8.2
	const auto key = DecodeHex<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
	const auto nonce = DecodeHex<12>("070000004041424344454647");
	const auto aad = DecodeHex<12>("50515253c0c1c2c3c4c5c6c7");
	const auto plaintext = DecodeHex<114>(
		"4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
		"73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
		"6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
		"637265656e20776f756c642062652069742e");
	const auto expectedCiphertext = DecodeHex<114>(
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
		"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
		"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
		"3ff4def08e4b7a9de576d26586cec64b6116");
	const auto expectedTag = DecodeHex<16>("1ae10b594f09e26a7e902ecbd0600691");
	const std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	std::array<unsigned char, plaintext.size() + EVP_MAX_BLOCK_LENGTH> ciphertext{};
	std::array<unsigned char, expectedTag.size()> tag{};
	int unused = 0;
	int written = 0;
	int final = 0;
	Require(context && EVP_EncryptInit_ex2(context.get(), EVP_chacha20_poly1305(), key.data(), nonce.data(), nullptr) == 1
		&& EVP_EncryptUpdate(context.get(), nullptr, &unused, aad.data(), static_cast<int>(aad.size())) == 1
		&& EVP_EncryptUpdate(context.get(), ciphertext.data(), &written, plaintext.data(), static_cast<int>(plaintext.size())) == 1
		&& written == static_cast<int>(plaintext.size()) && EVP_EncryptFinal_ex(context.get(), ciphertext.data() + written, &final) == 1
		&& final == 0 && EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(tag.size()), tag.data()) == 1,
		"RFC 8439 OpenSSL encryption failed");
	Require(std::equal(expectedCiphertext.begin(), expectedCiphertext.end(), ciphertext.begin()) && expectedTag == tag,
		"OpenSSL ciphertext or tag differs from RFC 8439");
}

// Vector timestamp 2026-01-01T00:00:00Z.
constexpr std::int64_t VectorTime = 1767225600;

void CheckGolden(const Key& key)
{
	test::SetClock(VectorTime);
	const std::string documented = "+FISH-AEAD1 AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqIh-TRZVRgruC7HwdMz-PDkdeyW20BgCzL5zX8g";
	std::string plaintext;
	Require(Open(key, documented, plaintext) && plaintext == "FiSH AEAD v1", "Documented reference vector failed");

	// Independent vectors from the Python cryptography package. Session f0
	// through ff, the vector timestamp, conversation key 00 through 1f, and
	// ciphertext authenticated with the wire header.
	const std::string golden = "+FISH-AEAD1 8PHy8_T19vf4-fr7_P3-_wAAaVW5AAAAAAAAAAAqX-cRy6PJPE9HuUPEkwVfzdqpRqBkOWoqRiojIoBL4TT4IiDOm7SNoF9f";
	std::string tampered = golden;
	auto& altered = tampered[Marker.size() + 44];
	altered = altered == 'A' ? 'B' : 'A';
	plaintext = "unchanged";
	Require(!Open(key, tampered, plaintext) && plaintext == "unchanged", "Tampered frame altered plaintext or passed authentication");
	Require(ERR_peek_error() == 0, "Authentication polluted an empty OpenSSL error queue");
	ERR_raise(ERR_LIB_USER, 17);
	const auto priorError = ERR_peek_error();
	Require(!Open(key, tampered, plaintext) && ERR_get_error() == priorError && ERR_peek_error() == 0,
		"Authentication disturbed a preexisting OpenSSL error");
	Require(Open(key, golden, plaintext) && plaintext == "FiSH AEAD interoperability", "Independent wire vector failed");
	Require(!Open(key, golden, plaintext), "Golden frame replay accepted");

	// The authenticated invalid plaintext uses a far-future counter. The valid
	// counter 43 must remain acceptable when the invalid message is rejected.
	const std::string invalidText = "+FISH-AEAD1 8PHy8_T19vf4-fr7_P3-_wAAaVW5AAAAAAAAAAPpDfre9SWcS1CQ5lWlcRYsB0PbxEtK7HeT";
	const std::string next = "+FISH-AEAD1 8PHy8_T19vf4-fr7_P3-_wAAaVW5AAAAAAAAAAArJf3SfG5mKroROjoL4DGg-wqTieh_B444nTs";
	Require(!Open(key, invalidText, plaintext), "Authenticated NUL in plaintext accepted");
	Require(Open(key, next, plaintext) && plaintext == "after auth", "Invalid frame advanced replay window");

	const std::string canonical = "+FISH-AEAD1 8PHy8_T19vf4-fr7_P3-_wAAaVW5AAAAAAAAAAAsBaZvl1t8UP120VEPBC15OYod2Q";
	std::string nonCanonical = canonical;
	nonCanonical.back() = 'R'; // Same decoded bytes with nonzero unused bits.
	Require(!Open(key, nonCanonical, plaintext), "Noncanonical base64url accepted");
	Require(!Open(key, canonical + "=", plaintext), "Padded base64url accepted");
	Require(Open(key, canonical, plaintext) && plaintext == "OK!", "Canonical frame rejected after malformed equivalents");
	test::SetClock(INT64_MIN);
}

std::array<unsigned char, 30> DecodeHeader(std::string_view frame, Kind kind = Kind::Message)
{
	std::string encoded(frame.substr(KindMarker(kind).size(), 40));
	std::replace(encoded.begin(), encoded.end(), '-', '+');
	std::replace(encoded.begin(), encoded.end(), '_', '/');
	std::array<unsigned char, 30> header{};
	Require(EVP_DecodeBlock(header.data(), reinterpret_cast<const unsigned char*>(encoded.data()), 40) == 30,
		"Could not decode the test frame header");
	return header;
}

// The vectors for actions and notices, computed independently of this implementation.
void CheckKinds(const Key& key)
{
	test::SetClock(VectorTime);
	const auto session = DecodeHex<16>("000102030405060708090a0b0c0d0e0f");
	const std::string action = "+FISH-AEAD1 AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqZnTqLcJxsZ-1Q39ROqr_aYypboMoAz74IA";
	const std::string notice = "+FISH-AEAD1N AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqtJVX4CW1lTYzNjOTHsQFXwPnb8fl_hhNz2VqOw";
	Key other = key;
	other[9] ^= 0x20; // Counter 42 of this session was already used under the vector key.
	std::string frame;
	std::string opened;
	SetPeerSender(key, session, 42);
	Require(SealFromPeer(key, std::string(ActionPrefix) + "waves", frame) && frame == action, "The action vector differs");
	SetPeerSender(key, session, 42);
	test::UsePeer(SenderPeer);
	Require(Seal(Kind::Notice, key, "FiSH AEAD v1", frame) && frame == notice, "The notice vector differs");
	test::UsePeer(ReceiverPeer);
	Require(!Open(key, action, opened) && !Open(Kind::Notice, key, notice, opened),
		"Messages and notices do not share the replay window");

	// Every kind opens only as itself. A rejected attempt does not use up the counter.
	const Kind kinds[] = { Kind::Message, Kind::Notice, Kind::KeyShare };
	for (const auto sealed : kinds)
	{
		test::UsePeer(SenderPeer);
		Require(Seal(sealed, other, "kind", frame) && frame.starts_with(KindMarker(sealed)), "Could not seal a frame of each kind");
		test::UsePeer(ReceiverPeer);
		const auto payload = frame.substr(KindMarker(sealed).size());
		for (const auto wrong : kinds)
		{
			if (wrong != sealed)
				Require(!Open(wrong, other, frame, opened) && !Open(wrong, other, std::string(KindMarker(wrong)) + payload, opened),
					"A frame opened as another kind");
		}
		Require(Open(sealed, other, frame, opened) && opened == "kind", "A frame did not open as its own kind");
		Require(!Open(sealed, other, frame, opened), "A replayed frame of a kind was accepted");
	}

	// One session and one counter for all kinds.
	std::array<std::string, 3> frames;
	test::UsePeer(SenderPeer);
	for (std::size_t i = 0; i < frames.size(); ++i)
		Require(Seal(kinds[i], other, "shared", frames[i]), "Could not seal the counter fixtures");
	test::UsePeer(ReceiverPeer);
	const auto first = DecodeHeader(frames[0], kinds[0]);
	for (std::size_t i = 1; i < frames.size(); ++i)
	{
		const auto header = DecodeHeader(frames[i], kinds[i]);
		Require(std::equal(first.begin(), first.begin() + 22, header.begin()) && header.back() == first.back() + i,
			"The kinds do not share one session and counter");
	}

	const std::size_t capacity = PlaintextCapacity(MaxFrameLength, Kind::Notice);
	test::UsePeer(SenderPeer);
	Require(Seal(Kind::Notice, other, std::string(capacity, 'x'), frame) && frame.size() <= MaxFrameLength, "The longest notice was rejected");
	Require(!Seal(Kind::Notice, other, std::string(capacity + 1, 'x'), frame), "An oversized notice was sealed");
	test::UsePeer(ReceiverPeer);
	Require(Open(Kind::Notice, other, frame, opened) && opened.size() == capacity, "The longest notice did not open");
	test::SetClock(INT64_MIN);
}

void CheckActionText()
{
	using namespace std::string_view_literals;
	Require(ActionText("\x02\x02* waves"sv) == "waves"sv && ActionText("\x02\x02*  "sv) == " "sv, "An action was not recognised");
	for (const auto text : { ""sv, "\x02"sv, "\x02\x02*"sv, "\x02\x02* "sv, "\x02\x02*waves"sv, "* waves"sv, "\x02* waves"sv,
		" \x02\x02* waves"sv, "\x02\x02* wa\x01ves"sv, "\x02\x02* waves\x01"sv })
		Require(ActionText(text).empty(), "An ordinary message was taken for an action");
}

// Changes one character of the payload that carries at least one used bit.
std::string Altered(std::string frame, std::size_t position)
{
	frame[position] = frame[position] == 'A' ? 'B' : 'A';
	return frame;
}

void CheckTopics(const Key& key)
{
	test::SetClock(VectorTime);
	// Computed independently of this implementation.
	const std::string vector = "+FISH-AEAD1T AAECAwQFBgcICQoLDA0ODwAAaVW5AMYz2rVPnsQgYx7Z5NgZXzpuQKVo1NFPa9phw0w";
	std::string frame;
	Topic topic;
	test::SetTopicSalt(DecodeHex<16>("000102030405060708090a0b0c0d0e0f"));
	Require(SealTopic(key, "FiSH AEAD v1", frame) && frame == vector, "The topic vector differs");
	test::SetTopicSalt({});
	// The server sends it back to the person who set it, and again to everybody who joins.
	for (int i = 0; i < 2; ++i)
		Require(OpenTopic(key, vector, i == 0, topic) && topic.text == "FiSH AEAD v1" && topic.timestamp == VectorTime
			&& topic.date == TopicDate::Current, "The topic vector did not open");

	std::string again;
	Require(SealTopic(key, "FiSH AEAD v1", frame) && SealTopic(key, "FiSH AEAD v1", again) && frame != again
		&& frame.substr(TopicMarker.size(), 21) != again.substr(TopicMarker.size(), 21), "Two topics share a salt");

	Key wrongKey = key;
	wrongKey[31] ^= 1;
	topic = { "unchanged", 5, TopicDate::Old };
	for (std::size_t i = TopicMarker.size(); i < vector.size() - 1; ++i)
		Require(!OpenTopic(key, Altered(vector, i), false, topic), "A changed topic was accepted");
	for (const auto& bad : { vector.substr(0, vector.size() - 4), vector + "AAAA", vector + " ", " " + vector, vector + "=",
		std::string(TopicMarker), vector.substr(0, TopicMarker.size() + 51) })
		Require(!OpenTopic(key, bad, false, topic), "A malformed topic was accepted");
	Require(!OpenTopic(wrongKey, vector, false, topic) && topic.text == "unchanged" && topic.timestamp == 5 && topic.date == TopicDate::Old,
		"A rejected topic changed the output");
	Require(ERR_peek_error() == 0, "A rejected topic polluted the OpenSSL error queue");

	// Topics and the other kinds never open as each other, not even with the other marker.
	std::string opened;
	std::int64_t timestamp = 0;
	test::UsePeer(SenderPeer);
	std::array<std::string, 3> frames;
	const Kind kinds[] = { Kind::Message, Kind::Notice, Kind::KeyShare };
	for (std::size_t i = 0; i < frames.size(); ++i)
		Require(Seal(kinds[i], key, "FiSH AEAD v1", frames[i]), "Could not seal the kinds");
	test::UsePeer(ReceiverPeer);
	for (std::size_t i = 0; i < frames.size(); ++i)
	{
		const auto marker = KindMarker(kinds[i]);
		const auto disguised = std::string(marker) + vector.substr(TopicMarker.size());
		Require(!OpenTopic(key, frames[i], false, topic) && !OpenTopic(key, std::string(TopicMarker) + frames[i].substr(marker.size()), false, topic),
			"Another kind opened as a topic");
		Require(!Open(kinds[i], key, vector, opened) && !Open(kinds[i], key, disguised, opened), "A topic opened as another kind");
		test::SetClock(VectorTime + 10000);
		Require(!OpenOld(kinds[i], key, vector, opened, timestamp) && !OpenOld(kinds[i], key, disguised, opened, timestamp), "An old topic opened as another kind");
		test::SetClock(VectorTime);
	}

	// Dates. Every case uses its own key, because the newest topic is remembered per key.
	constexpr std::int64_t Window = FreshnessWindowSeconds;
	Key dated = key;
	const auto open = [&](std::int64_t sealed, bool live) {
		test::SetClock(sealed);
		Require(SealTopic(dated, "dated", frame), "Could not seal a dated topic");
		test::SetClock(VectorTime);
		Require(OpenTopic(dated, frame, live, topic) && topic.text == "dated" && topic.timestamp == sealed, "A dated topic did not open");
		return topic.date;
	};
	const auto fresh = [&] { ++dated[0]; };
	fresh();
	Require(open(VectorTime - Window - 1, false) == TopicDate::Current, "An old topic is normal on join");
	Require(open(VectorTime - Window - 1, true) == TopicDate::Old, "A stale live topic was not reported");
	Require(open(VectorTime - Window, true) == TopicDate::Current, "The old edge of the window was refused");
	Require(open(VectorTime + Window + 1, false) == TopicDate::Wrong, "A topic from the future was not reported");
	Require(open(VectorTime + Window + 1, true) == TopicDate::Wrong, "A live topic from the future was not reported");
	Require(open(VectorTime - Window, false) == TopicDate::Current, "A topic from the future counts as the newest");
	Require(open(VectorTime + Window, true) == TopicDate::Current, "The new edge of the window was refused");
	Require(open(VectorTime, false) == TopicDate::Old && open(VectorTime, true) == TopicDate::Old, "An older topic was not reported");
	Require(open(VectorTime + Window, false) == TopicDate::Current, "The newest topic is not old");
	fresh();
	Require(open(VectorTime - 5, false) == TopicDate::Current, "The newest topic is remembered for another key");
	test::UsePeer(SenderPeer);
	Require(open(VectorTime - 9, false) == TopicDate::Current, "The newest topic is remembered in another process");
	test::UsePeer(ReceiverPeer);
	test::SetClock(-1);
	Require(!SealTopic(dated, "no clock", again) && OpenTopic(dated, frame, false, topic) && topic.date == TopicDate::Wrong, "A topic was trusted without a usable clock");
	test::SetClock(VectorTime);

	// Limits. The table of the specification.
	static_assert(TopicCapacity(160) == 72 && TopicCapacity(200) == 102 && TopicCapacity(300) == 177 && TopicCapacity(307) == 182
		&& TopicCapacity(390) == 244 && TopicCapacity(0) == 0 && TopicCapacity(13) == 0 && TopicCapacity(63) == 0);
	for (std::size_t limit = 65; limit <= MaxFrameLength; ++limit)
	{
		const std::size_t size = TopicCapacity(limit);
		Require(size > 0 && SealTopic(key, std::string(size, 'x'), frame) && frame.size() <= limit, "The topic capacity exceeds the limit");
		Require(OpenTopic(key, frame, false, topic) && topic.text == std::string(size, 'x'), "A topic at the limit did not open");
		if (limit < MaxFrameLength)
			Require(SealTopic(key, std::string(size + 1, 'x'), frame) && frame.size() > limit, "The topic capacity wastes space");
	}
	frame = "unchanged";
	for (const auto& bad : { std::string(TopicCapacity(MaxFrameLength) + 1, 'x'), std::string(), std::string("a\0b", 3), std::string("a\rb"),
		std::string("a\nb"), std::string("a\x01" "b") })
		Require(!SealTopic(key, bad, frame) && frame == "unchanged", "An invalid topic was sealed");
	test::SetClock(INT64_MIN);
}

void CheckOldFrames(const Key& baseKey)
{
	constexpr std::int64_t Window = FreshnessWindowSeconds;
	Key key = baseKey;
	key[7] ^= 0x44;
	std::string frame;
	std::string opened = "unchanged";
	std::int64_t timestamp = 5;
	for (const auto kind : { Kind::Message, Kind::Notice })
	{
		test::SetClock(VectorTime);
		test::UsePeer(SenderPeer);
		Require(Seal(kind, key, "played back", frame), "Could not seal an old frame");
		test::UsePeer(ReceiverPeer);
		const auto epochs = test::EpochCount(key);

		// Fresh frames only open through Open, once. Neither do frames from the future.
		for (const auto offset : { std::int64_t{0}, Window, -Window, -Window - 1, std::int64_t{-100000} })
		{
			test::SetClock(VectorTime + offset);
			Require(!OpenOld(kind, key, frame, opened, timestamp), "A frame that is not old was opened as an old one");
		}
		test::SetClock(-1);
		Require(!OpenOld(kind, key, frame, opened, timestamp) && opened == "unchanged" && timestamp == 5, "An old frame was opened without a usable clock");

		test::SetClock(VectorTime + Window + 1);
		for (int i = 0; i < 3; ++i)
			Require(!Open(kind, key, frame, opened) && OpenOld(kind, key, frame, opened, timestamp) && opened == "played back" && timestamp == VectorTime,
				"An old frame did not open again and again");
		Require(test::EpochCount(key) == epochs, "An old frame changed the replay state");
		opened = "unchanged";
		timestamp = 5;
		const auto other = kind == Kind::Message ? Kind::Notice : Kind::Message;
		const auto payload = frame.substr(KindMarker(kind).size());
		Require(!OpenOld(other, key, frame, opened, timestamp) && !OpenOld(other, key, std::string(KindMarker(other)) + payload, opened, timestamp),
			"An old frame opened as another kind");
		Require(!OpenOld(kind, key, Altered(frame, frame.size() - 8), opened, timestamp) && !OpenOld(kind, baseKey, frame, opened, timestamp), "An old frame that is not authentic was opened");
		test::UsePeer(SenderPeer);
		Require(!OpenOld(kind, key, frame, opened, timestamp) && opened == "unchanged" && timestamp == 5, "Our own old frame was opened as one from a peer");
		test::UsePeer(ReceiverPeer);

		// The counter was not used up: with the clock back, the frame opens exactly once.
		test::SetClock(VectorTime);
		Require(Open(kind, key, frame, opened) && !Open(kind, key, frame, opened) && !OpenOld(kind, key, frame, opened, timestamp), "An old frame affected the replay window");
		opened = "unchanged";
		timestamp = 5;
	}
	test::UsePeer(SenderPeer);
	Require(Seal(Kind::KeyShare, key, "key", frame), "Could not seal a key frame");
	test::UsePeer(ReceiverPeer);
	test::SetClock(VectorTime + Window + 1);
	Require(!OpenOld(Kind::KeyShare, key, frame, opened, timestamp), "An old key frame was opened");
	// A key frame carries bytes, the others text. The marker is part of what is authenticated.
	const std::string binary("\x01\0\r\n\xff", 5);
	test::UsePeer(SenderPeer);
	Require(!Seal(Kind::Message, key, binary, frame) && !Seal(Kind::Notice, key, binary, frame) && !Seal(Kind::KeyShare, key, "", frame)
		&& !Seal(Kind::KeyShare, key, std::string(MaxPlaintextLength + 1, 'x'), frame) && Seal(Kind::KeyShare, key, binary, frame), "The content of key frames");
	test::UsePeer(ReceiverPeer);
	const std::string body = frame.substr(KindMarker(Kind::KeyShare).size());
	Require(!Open(Kind::Message, key, frame, opened) && !Open(Kind::Message, key, std::string(Marker) + body, opened)
		&& !Open(Kind::Notice, key, std::string(KindMarker(Kind::Notice)) + body, opened) && opened == "unchanged", "A key frame was opened as text");
	Require(Open(Kind::KeyShare, key, frame, opened) && opened == binary && !Open(Kind::KeyShare, key, frame, opened), "A key frame opens once");
	test::SetClock(INT64_MIN);
}

void CheckFreshness(const Key& key)
{
	// Frames recorded before a restart are rejected once they leave the window.
	constexpr std::int64_t Base = VectorTime + 100000;
	std::string old;
	std::string early;
	std::string late;
	std::string future;
	test::SetClock(Base - FreshnessWindowSeconds - 1);
	Require(SealFromPeer(key, "stale", old), "Could not seal stale fixture");
	test::SetClock(Base - FreshnessWindowSeconds);
	Require(SealFromPeer(key, "oldest fresh", early), "Could not seal early fixture");
	test::SetClock(Base + FreshnessWindowSeconds);
	Require(SealFromPeer(key, "newest fresh", late), "Could not seal late fixture");
	test::SetClock(Base + FreshnessWindowSeconds + 1);
	Require(SealFromPeer(key, "future", future), "Could not seal future fixture");
	test::SetClock(Base);
	std::string opened = "unchanged";
	Require(!Open(key, old, opened) && opened == "unchanged", "A frame older than the freshness window was accepted");
	Require(!Open(key, future, opened) && opened == "unchanged", "A frame newer than the freshness window was accepted");
	Require(Open(key, early, opened) && opened == "oldest fresh", "A frame at the old edge of the window was rejected");
	Require(Open(key, late, opened) && opened == "newest fresh", "A frame at the new edge of the window was rejected");
	test::SetClock(-1);
	std::string frame = "unchanged";
	Require(!SealFromPeer(key, "no clock", frame) && frame == "unchanged", "Seal succeeded without a usable clock");
	test::SetClock(INT64_MIN);
}

void CheckLimits(const Key& key)
{
	std::string frame = "unchanged";
	Require(!SealFromPeer(key, "", frame) && frame == "unchanged", "Empty plaintext was accepted");
	Require(!SealFromPeer(key, "line\rbreak", frame), "Carriage return was accepted");
	Require(!SealFromPeer(key, "line\nbreak", frame), "Line feed was accepted");
	Require(!SealFromPeer(key, std::string_view("a\0b", 3), frame), "NUL was accepted");
	Require(!SealFromPeer(key, std::string(MaxPlaintextLength + 1, 'x'), frame), "Oversized plaintext was accepted");
	std::string plaintext(MaxPlaintextLength, 'x');
	Require(SealFromPeer(key, plaintext, frame) && frame.size() == MaxFrameLength, "Maximum-length frame was rejected");
	std::string opened;
	Require(!Open(key, frame + 'A', opened), "Oversized frame was accepted");
	Require(Open(key, frame, opened) && opened == plaintext, "Maximum-length round trip failed");
}

void CheckSplit(const Key& key)
{
	// Capacity is exact: one byte more no longer fits.
	for (std::size_t limit = 80; limit <= MaxFrameLength; ++limit)
	{
		const std::size_t size = PlaintextCapacity(limit);
		std::string frame;
		Require(size > 0 && SealFromPeer(key, std::string(size, 'x'), frame) && frame.size() <= limit, "Capacity exceeds the frame limit");
		if (size < MaxPlaintextLength)
			Require(SealFromPeer(key, std::string(size + 1, 'x'), frame) && frame.size() > limit, "Capacity wastes space");
	}
	Require(PlaintextCapacity(0) == 0 && PlaintextCapacity(70) == 0, "Tiny frames have no capacity");

	std::vector<std::string_view> parts;
	const auto join = [&parts] { std::string all; for (const auto part : parts) all += part; return all; };
	Require(SplitPlaintext("hello", 5, 4, parts) && parts.size() == 1 && parts[0] == "hello", "Text that fits is not cut");
	Require(SplitPlaintext("hello world", 8, 4, parts) && parts.size() == 2 && parts[0] == "hello " && parts[1] == "world", "Cut after a space");
	Require(SplitPlaintext("abcdefghij", 4, 4, parts) && parts.size() == 3 && join() == "abcdefghij", "Cut a long word");
	Require(!SplitPlaintext("abcdefghij", 2, 4, parts) && parts.empty(), "Refuse more parts than allowed");
	Require(!SplitPlaintext("abc", 0, 4, parts) && !SplitPlaintext("", 10, 4, parts), "Refuse no capacity and empty text");
	Require(!SplitPlaintext(std::string(20, '\x01'), 10, 4, parts) && parts.empty(), "Refuse a part that starts with a CTCP delimiter");
	Require(SplitPlaintext("abcd\x01" "efg", 4, 4, parts) && join() == "abcd\x01" "efg" && parts[0] == "abc", "Never start a part with a CTCP delimiter");
	for (const std::string symbol : { "\xC3\xA9", "\xE2\x82\xAC", "\xF0\x9F\x90\xA0" })
	{
		std::string text;
		while (text.size() < 300)
			text += symbol;
		for (std::size_t limit = 100; limit < 110; ++limit)
		{
			Require(SplitPlaintext(text, limit, 4, parts) && join() == text, "UTF-8 text changed by the split");
			for (const auto part : parts)
				Require(part.size() <= limit && part.size() % symbol.size() == 0, "UTF-8 character cut in two");
		}
	}
	const std::string latin(300, '\x80');
	Require(SplitPlaintext(latin, 100, 4, parts) && parts.size() == 3 && join() == latin, "Split text that is not UTF-8");
}

void CheckReflection(const Key& key)
{
	std::string frame;
	test::UsePeer(SenderPeer);
	Require(Seal(key, "reflected", frame), "Could not seal reflection fixture");
	std::string opened = "unchanged";
	Require(!Open(key, frame, opened) && opened == "unchanged", "A frame with our own sending session was accepted");
	test::UsePeer(ReceiverPeer);
	Require(Open(key, frame, opened) && opened == "reflected", "The peer rejected a valid frame");

	// The peer's reply is accepted by the original sender, but never by the peer itself.
	std::string reply;
	Require(Seal(key, "reply", reply), "Could not seal reflected reply");
	Require(!Open(key, reply, opened), "The peer accepted its own reflected reply");
	test::UsePeer(SenderPeer);
	Require(Open(key, reply, opened) && opened == "reply", "The sender rejected the peer's reply");
	test::UsePeer(ReceiverPeer);
}

void CheckPerKeySessions(const Key& key)
{
	Key other = key;
	other[5] ^= 0x01;
	std::string first;
	std::string second;
	std::string again;
	Require(SealFromPeer(key, "per key", first) && SealFromPeer(other, "per key", second) && SealFromPeer(key, "per key", again),
		"Could not seal per-key session fixtures");
	const auto session = [](std::string_view frame) { return frame.substr(Marker.size(), 21); };
	Require(session(first) != session(second), "Different conversation keys shared a sending session");
	Require(session(first) == session(again), "One conversation key changed its sending session");
}

void CheckReplayWindow(const Key& key)
{
	std::array<std::string, 66> frames;
	for (auto& frame : frames)
		Require(SealFromPeer(key, "counter window", frame), "Could not produce frame for counter window");
	std::string opened;
	Require(Open(key, frames.back(), opened), "Highest counter rejected");
	Require(!Open(key, frames[1], opened), "Counter 64 behind the highest was accepted");
	Require(Open(key, frames[2], opened), "Unseen counter 63 behind the highest was rejected");
	Require(!Open(key, frames[2], opened), "Previously seen reordered counter accepted");
	Key wrongKey = key;
	wrongKey.back() ^= 0x80;
	Require(!Open(wrongKey, frames[3], opened), "Frame authenticated with the wrong key");
	Require(Open(key, frames[3], opened), "Failed authentication consumed counter");
}

void CheckConcurrent(const Key& key)
{
	constexpr int ThreadCount = 8;
	constexpr int FramesPerThread = 16;
	std::array<std::string, ThreadCount * FramesPerThread> frames;
	std::vector<std::jthread> threads;
	test::UsePeer(SenderPeer);
	for (int id = 0; id < ThreadCount; ++id)
	{
		threads.emplace_back([&, id] {
			for (int i = 0; i < FramesPerThread; ++i)
				Require(Seal(key, "concurrent frame", frames[id * FramesPerThread + i]), "Concurrent seal failed");
		});
	}
	threads.clear(); // Joining all workers makes every frame visible to this thread.
	test::UsePeer(ReceiverPeer);
	std::set<std::string_view> headers;
	for (const auto& frame : frames)
	{
		// The first 40 base64url characters encode the 30-byte header exactly.
		headers.insert(std::string_view(frame).substr(Marker.size(), 40));
	}
	Require(headers.size() == frames.size(), "Concurrent seals reused a session and counter");

	std::string frame;
	Require(SealFromPeer(key, "concurrent replay", frame), "Could not produce replay fixture");
	std::atomic<int> accepted = 0;
	for (int id = 0; id < ThreadCount; ++id)
	{
		threads.emplace_back([&] {
			std::string opened;
			if (Open(key, frame, opened))
				++accepted;
		});
	}
	threads.clear();
	Require(accepted == 1, "Concurrent replay was accepted more or less than once");
}

std::array<unsigned char, 16> NumberedSession(unsigned char tag, std::uint32_t i)
{
	std::array<unsigned char, 16> session{};
	session[0] = tag;
	session[1] = static_cast<unsigned char>(i >> 8);
	session[2] = static_cast<unsigned char>(i);
	return session;
}

void CheckEpochCapacity(const Key& key)
{
	constexpr std::int64_t Start = VectorTime + 200000;
	// Every frame gets its own second, so new sessions are newer than evicted ones.
	std::int64_t clock = Start;
	const auto tick = [&clock] { test::SetClock(++clock); };
	test::SetClock(Start);
	Key other = key;
	other[1] ^= 0x40;
	Key wrongKey = key;
	wrongKey[0] ^= 0x80;
	std::string plaintext;

	// A different conversation already has replay state before this one fills up.
	std::string otherSeen;
	std::string otherNext;
	SetPeerSender(other, NumberedSession(0xee, 0), 0);
	Require(SealFromPeer(other, "other conversation", otherSeen) && SealFromPeer(other, "other later", otherNext),
		"Could not seal other-conversation fixtures");
	Require(Open(other, otherSeen, plaintext), "Other conversation frame rejected");

	std::string frame;
	std::string newest;
	std::string evicted;
	std::string evictedUnseen;
	for (std::uint32_t i = 0; i < MaxReplayEpochsPerKey + 16; ++i)
	{
		tick();
		SetPeerSender(key, NumberedSession(0x01, i), 0);
		Require(SealFromPeer(key, "new epoch", frame), "Could not seal a capacity fixture");
		if (i == 0)
		{
			evicted = frame;
			Require(SealFromPeer(key, "never delivered", evictedUnseen), "Could not seal an undelivered fixture");
		}
		const auto before = test::EpochCount(key);
		Require(!Open(wrongKey, frame, plaintext) && test::EpochCount(key) == before,
			"Unauthenticated input consumed replay state");
		Require(Open(key, frame, plaintext), "A new epoch was refused instead of evicting the least recently used one");
		newest = frame;
	}
	Require(test::EpochCount(key) == MaxReplayEpochsPerKey, "Per-key replay state exceeded its capacity");
	Require(!Open(key, newest, plaintext), "The most recent epoch lost its replay history");
	Require(!Open(key, evicted, plaintext), "A frame of an evicted epoch was accepted again");
	Require(!Open(key, evictedUnseen, plaintext), "An evicted epoch was recreated from one of its older frames");
	Require(test::EpochCount(other) == 1 && !Open(other, otherSeen, plaintext),
		"Filling one conversation displaced another conversation's replay state");
	Require(Open(other, otherNext, plaintext), "Filling one conversation blocked another conversation");

	// An epoch used recently is retained while older ones are evicted.
	tick();
	SetPeerSender(key, NumberedSession(0x01, 20), 1);
	Require(SealFromPeer(key, "touch", frame) && Open(key, frame, plaintext), "Could not reuse a retained epoch");
	const std::string touched = frame;
	for (std::uint32_t i = 0; i < MaxReplayEpochsPerKey - 1; ++i)
	{
		tick();
		SetPeerSender(key, NumberedSession(0x02, i), 0);
		Require(SealFromPeer(key, "displace", frame) && Open(key, frame, plaintext), "Could not seal a displacing epoch");
	}
	Require(!Open(key, frame, plaintext), "Displacing epoch lost replay history");
	Require(!Open(key, touched, plaintext), "The recently used epoch was evicted before older ones");

	// Epochs whose newest frame has left the freshness window are expired.
	test::SetClock(clock + FreshnessWindowSeconds + 1);
	SetPeerSender(key, NumberedSession(0x03, 0), 0);
	Require(SealFromPeer(key, "after expiry", frame) && Open(key, frame, plaintext), "A frame after expiry was rejected");
	Require(test::EpochCount(key) == 1, "Stale epochs were not expired");
	test::SetClock(INT64_MIN);
}

void CheckStateBoundaries(const Key& key)
{
	std::array<unsigned char, 16> session{};
	session.fill(0xff);
	SetPeerSender(key, session, UINT64_MAX - 1);
	std::string frame;
	Require(SealFromPeer(key, "penultimate", frame), "The penultimate counter was rejected");
	auto header = DecodeHeader(frame);
	const auto counter = header.begin() + 22;
	Require(std::all_of(header.begin(), header.begin() + 16, [](auto byte) { return byte == 0xff; }),
		"The session was encoded incorrectly");
	Require(std::all_of(counter, header.end() - 1, [](auto byte) { return byte == 0xff; }) && header.back() == 0xfe,
		"The penultimate counter was encoded incorrectly");
	Require(SealFromPeer(key, "last", frame), "The final counter was rejected");
	header = DecodeHeader(frame);
	Require(std::all_of(header.begin() + 22, header.end(), [](auto byte) { return byte == 0xff; }), "The final counter was encoded incorrectly");
	const std::string last = frame;
	Require(!SealFromPeer(key, "must not wrap", frame) && frame == last, "Exhausted send counter reused a nonce or changed output");

	CheckEpochCapacity(key);
	std::cout << "FiSH AEAD counter exhaustion, per-key epoch capacity and expiry tests passed\n";
}

void CheckUnavailableProvider(const Key& key)
{
	// In a new process the null provider disables the default RNG and crypto.
	const std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)>
		provider(OSSL_PROVIDER_load(nullptr, "null"), OSSL_PROVIDER_unload);
	Require(provider != nullptr, "Could not initialize the null provider in the isolated test process");
	std::string frame = "unchanged";
	Require(!SealTopic(key, "fail closed", frame) && frame == "unchanged", "A topic was sealed when the RNG was unavailable");
	Require(!SealFromPeer(key, "fail closed", frame) && frame == "unchanged", "Seal returned output when the RNG was unavailable");
	Require(ERR_peek_error() == 0, "RNG failure polluted an empty OpenSSL error queue");
	ERR_raise(ERR_LIB_USER, 19);
	const auto priorError = ERR_peek_error();
	Require(!SealFromPeer(key, "fail closed", frame) && ERR_get_error() == priorError && ERR_peek_error() == 0,
		"RNG failure disturbed a preexisting OpenSSL error");
	std::string hex = "unchanged";
	Require(!GenerateKeyHex(hex) && hex == "unchanged", "Key generation returned output when the RNG was unavailable");
	std::cout << "FiSH AEAD unavailable-provider test passed\n";
}
}

int main(int argc, char** argv)
{
	static_assert(sizeof(void*) == 4, "Build the AEAD test for Win32");
	Key key{};
	Require(ParseKey("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", key), "Valid 256-bit key rejected");
	const Key original = key;
	Require(!ParseKey("ABC123", key) && key == original, "Reject a short key without changing output");
	Require(!ParseKey(std::string(64, 'z'), key) && key == original, "Reject nonhexadecimal key without changing output");
	Require(!ParseKey(std::string(64, '0'), key) && key == original, "Reject an all-zero key without changing output");
	test::UsePeer(ReceiverPeer);
	if (argc == 2 && std::string_view(argv[1]) == "--state-boundaries")
	{
		CheckStateBoundaries(key);
		return 0;
	}
	if (argc == 2 && std::string_view(argv[1]) == "--unavailable-provider")
	{
		CheckUnavailableProvider(key);
		return 0;
	}
	if (argc == 2 && std::string_view(argv[1]) == "--first-frame")
	{
		std::string frame;
		Require(SealFromPeer(key, "restart check", frame), "Could not seal restart fixture");
		std::cout << frame << '\n';
		return 0;
	}
	CheckRfc8439();
	std::string generated;
	std::string generatedAgain;
	Key parsed{};
	Require(GenerateKeyHex(generated) && generated.size() == 64 && ParseKey(generated, parsed)
		&& GenerateKeyHex(generatedAgain) && generated != generatedAgain, "Generated keys are invalid or repeated");
	CheckGolden(key);
	CheckKinds(key);
	CheckActionText();
	CheckTopics(key);
	CheckOldFrames(key);
	CheckLimits(key);
	CheckSplit(key);
	CheckFreshness(key);
	CheckReflection(key);
	CheckPerKeySessions(key);
	CheckReplayWindow(key);
	CheckConcurrent(key);
	std::cout << "FiSH AEAD codec, authentication, replay and concurrency tests passed\n";
}
