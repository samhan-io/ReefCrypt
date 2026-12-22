#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace fish_aead
{
using Key = std::array<unsigned char, 32>;

// Every kind has its own marker and traffic key, so a frame never opens as another kind.
// All kinds sealed under one key share its sending session, counter and replay window.
enum class Kind { Message, Notice, KeyShare };

inline constexpr std::string_view Marker = "+FISH-AEAD1 ";
constexpr std::string_view KindMarker(Kind kind)
{
	return kind == Kind::Message ? Marker : kind == Kind::Notice ? "+FISH-AEAD1N " : "+FISH-AEAD1K ";
}

inline constexpr std::size_t MaxFrameLength = 512;
// The decoded frame has a 16-byte session, a 6-byte timestamp, an 8-byte counter and a 16-byte tag.
inline constexpr std::size_t MaxPlaintextLength = (MaxFrameLength - Marker.size()) * 3 / 4 - 46;
// Receivers reject frames whose sender timestamp differs from their clock by more than this.
inline constexpr std::int64_t FreshnessWindowSeconds = 600;
// Replay state retained per conversation key. The least recently used session is evicted.
inline constexpr std::size_t MaxReplayEpochsPerKey = 256;

// Parse exactly 32 hexadecimal bytes that are not all zero.
// Output arguments are assigned on success only.
bool ParseKey(std::string_view hex, Key& key);
// Generate a new random conversation key as 64 lowercase hexadecimal characters.
bool GenerateKeyHex(std::string& hex);
bool Seal(Kind kind, const Key& key, std::string_view plaintext, std::string& frame);
inline bool Seal(const Key& key, std::string_view plaintext, std::string& frame)
{
	return Seal(Kind::Message, key, plaintext, frame);
}

// Longest plaintext whose complete frame fits in frameLength bytes. Zero when none fits.
constexpr std::size_t PlaintextCapacity(std::size_t frameLength, Kind kind = Kind::Message)
{
	const std::size_t marker = KindMarker(kind).size();
	const std::size_t bytes = frameLength > marker ? (frameLength - marker) * 3 / 4 : 0;
	return bytes > 46 ? bytes - 46 : 0;
}
// Split text into consecutive parts of at most maxBytes that join back to exactly text.
// Prefers to cut after a space. Never cuts inside a UTF-8 character or before a CTCP delimiter.
// Fails, with parts empty, when more than maxParts would be needed or no allowed cut exists.
bool SplitPlaintext(std::string_view text, std::size_t maxBytes, std::size_t maxParts, std::vector<std::string_view>& parts);

// Open authenticates the entire frame, rejects frames outside the freshness window,
// and rejects replays of fresh frames for this process lifetime.
bool Open(Kind kind, const Key& key, std::string_view frame, std::string& plaintext);
inline bool Open(const Key& key, std::string_view frame, std::string& plaintext)
{
	return Open(Kind::Message, key, frame, plaintext);
}

// An action (/me) travels as an ordinary message that starts with this prefix. Bold on and
// off print nothing, so clients that do not know the prefix show "* waves".
inline constexpr std::string_view ActionPrefix = "\x02\x02* ";
// The action text of an opened message, or an empty view when it is not an action.
constexpr std::string_view ActionText(std::string_view plaintext)
{
	if (!plaintext.starts_with(ActionPrefix) || plaintext.find('\x01') != std::string_view::npos)
		return {};
	return plaintext.substr(ActionPrefix.size());
}
}
