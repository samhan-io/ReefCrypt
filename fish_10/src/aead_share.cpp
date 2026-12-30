#include "aead_share.h"
#include "aead.h"

#include <algorithm>
#include <cstring>
#include <ctime>
#include <deque>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>

namespace fish_aead_share
{
namespace
{
using fish_aead::Kind;
using fish_aead_kx::KeyState;
using Digest = fish_aead_kx::Bytes32;

constexpr unsigned char Version = 1;
constexpr std::size_t KeySize = 32;
constexpr std::size_t HeadSize = 2 + protocol::ShareIdSize;
constexpr std::uint64_t Minute = 60000;
// Room for the server's ":nick!user@host " in the 512 bytes of a relayed line, as for other frames.
constexpr std::size_t MaxLine = 512 - 128;

#ifdef FISH_AEAD_SHARE_TEST
std::uint64_t testClock = 0;
std::int64_t testStart = 0;
std::string testShareId;
#endif

std::uint64_t NowMilliseconds()
{
#ifdef FISH_AEAD_SHARE_TEST
	if (testClock != 0)
		return testClock;
#endif
	return ::GetTickCount64();
}

std::int64_t StartTime()
{
#ifdef FISH_AEAD_SHARE_TEST
	if (testStart != 0)
		return testStart;
#endif
	return static_cast<std::int64_t>(std::time(nullptr));
}

void Wipe(std::string& text)
{
	if (!text.empty())
		OPENSSL_cleanse(text.data(), text.size());
}

// A key as text or bytes, wiped at the end. Never copied, so that no copy stays behind.
struct Secret
{
	std::string value;
	Secret() = default;
	explicit Secret(std::string&& text) : value(std::move(text)) {}
	Secret(const Secret&) = delete;
	Secret& operator=(const Secret&) = delete;
	~Secret() { Wipe(value); }
};

struct SecretKey
{
	fish_aead::Key bytes{};
	~SecretKey() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

std::string_view View(const SecretKey& key)
{
	return { reinterpret_cast<const char*>(key.bytes.data()), key.bytes.size() };
}

std::string Error(const char* reason)
{
	return std::string("error ") + reason;
}

bool ValidCid(const std::string& cid)
{
	return !cid.empty() && cid.size() <= 10 && cid.find_first_not_of("0123456789") == std::string::npos;
}

bool ValidNetwork(const std::string& network)
{
	return !network.empty() && network.find_first_not_of(
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == std::string::npos;
}

bool SameText(const std::string& a, const std::string& b)
{
	return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::string HexOf(std::string_view bytes)
{
	constexpr char Digits[] = "0123456789abcdef";
	std::string hex(bytes.size() * 2, '0');
	for (std::size_t i = 0; i < bytes.size(); ++i)
	{
		const auto byte = static_cast<unsigned char>(bytes[i]);
		hex[i * 2] = Digits[byte >> 4];
		hex[i * 2 + 1] = Digits[byte & 15];
	}
	return hex;
}

// Nicks are compared like most servers do (RFC 1459).
std::string Fold(const std::string& nick)
{
	return fish_aead_kx::FoldNick(nick);
}

// On some servers #a[ and #a{ are two channels, so only the case of letters is ignored. The user
// must never get a key for another channel than the question named.
bool SameChannel(const std::string& a, const std::string& b)
{
	const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; };
	return std::equal(a.begin(), a.end(), b.begin(), b.end(), [&](char x, char y) { return lower(x) == lower(y); });
}

// Characters that nobody can see, that look like a space, that change the direction of the text, or
// that every computer may show differently. Two names could then look the same.
bool Invisible(char32_t c)
{
	constexpr std::pair<char32_t, char32_t> Ranges[] = {
		{ 0x00, 0x20 }, { 0x7F, 0xA0 }, { 0xAD, 0xAD }, { 0x34F, 0x34F }, { 0x61C, 0x61C }, { 0x115F, 0x1160 },
		{ 0x1680, 0x1680 }, { 0x17B4, 0x17B5 }, { 0x180B, 0x180F }, { 0x2000, 0x200F }, { 0x2028, 0x202F },
		{ 0x205F, 0x206F }, { 0x2800, 0x2800 }, { 0x3000, 0x3000 }, { 0x3164, 0x3164 }, { 0xE000, 0xF8FF },
		{ 0xFDD0, 0xFDEF }, { 0xFE00, 0xFE0F }, { 0xFEFF, 0xFEFF }, { 0xFFA0, 0xFFA0 }, { 0xFFF0, 0xFFFF },
		{ 0x13430, 0x1345F }, { 0x1BCA0, 0x1BCA3 }, { 0x1D173, 0x1D17A }, { 0xE0000, 0x10FFFF },
	};
	return (c & 0xFFFE) == 0xFFFE || std::any_of(std::begin(Ranges), std::end(Ranges), [c](const auto& range) {
		return c >= range.first && c <= range.second; });
}

// Reads one character of UTF-8 at the start of text. Returns its length, or 0 if it is not valid.
std::size_t Utf8Character(std::string_view text, char32_t& character)
{
	const auto first = static_cast<unsigned char>(text[0]);
	const std::size_t length = first < 0x80 ? 1 : first >= 0xC2 && first < 0xE0 ? 2 : (first & 0xF0) == 0xE0 ? 3 : first >= 0xF0 && first < 0xF5 ? 4 : 0;
	if (length == 0 || text.size() < length)
		return 0;
	character = length == 1 ? first : first & (0x7Fu >> length);
	for (std::size_t i = 1; i < length; ++i)
	{
		const auto next = static_cast<unsigned char>(text[i]);
		if ((next & 0xC0) != 0x80)
			return 0;
		character = (character << 6) | (next & 0x3F);
	}
	const bool shortest = length < 3 || character >= (length == 3 ? 0x800u : 0x10000u);
	return shortest && character <= 0x10FFFF && (character < 0xD800 || character > 0xDFFF) ? length : 0;
}

// Who caused a problem. Each has its own limit for lines.
enum class Cause : char { Stranger = '0', Claimed = '1', Authentic = '2' };

// One offer that waits for the user.
struct Offered
{
	std::string cid, network, nick, channel;
	std::string shareId, code;
	Secret hex;
	Digest contact{}; // Identifies the private key that authenticated the offer.
	KeyState state; // The key of the channel when the user was asked.
	std::uint64_t deadline = 0;
};

struct Sent
{
	std::string cid, nick, channel, shareId;
	std::string offeredTo; // The nick at the time of the offer. nick follows nick changes.
	Digest contact{};
	std::uint64_t deadline = 0;
};

// Somebody who got a channel key from this process. tag identifies the key without revealing it.
struct Holder
{
	std::string network, nick, channel, tag;
	bool told = false;
};

struct PrivateKeyInfo
{
	SecretKey key;
	Digest contact{};
};

struct Contact
{
	std::deque<std::uint64_t> frames; // Times of the frames of the last minute.
	bool floodTold = false;
	bool hasNewest = false;
	fish_aead::FrameInfo newest; // The newest offer.
	std::uint64_t newestAt = 0;
};
}

bool ValidNick(const std::string& nick)
{
	return !nick.empty() && nick.size() <= 255 && std::none_of(nick.begin(), nick.end(), [](unsigned char c) {
		return c <= ' ' || c == 127 || std::string_view("!@=+%~#&$:,*?").find(static_cast<char>(c)) != std::string_view::npos; });
}

namespace protocol
{
Message::~Message()
{
	Wipe(key);
}

bool ValidChannel(std::string_view channel)
{
	if (channel.empty() || channel.size() > MaxChannelLength || (channel[0] != '#' && channel[0] != '&'))
		return false;
	// "&#chan" and "&&chan" can also mean the administrators of another channel, which use its key.
	const auto name = channel.find_first_not_of("~&@%+!");
	if (channel[0] == '&' && name != std::string_view::npos && (channel[name] == '#' || (name > 1 && std::string_view("&+!").find(channel[name - 1]) != std::string_view::npos)))
		return false;
	while (!channel.empty())
	{
		char32_t character = 0;
		const auto length = Utf8Character(channel, character);
		if (length == 0 || character == U',' || character == U':' || Invisible(character))
			return false;
		channel.remove_prefix(length);
	}
	return true;
}

std::string Encode(Type type, std::string_view shareId, std::string_view key, std::string_view channel)
{
	std::string bytes;
	bytes.reserve(HeadSize + key.size() + 1 + channel.size()); // Growing would leave a copy of the key.
	bytes += static_cast<char>(Version);
	bytes += static_cast<char>(type);
	bytes += shareId;
	if (type == OfferType)
	{
		bytes += key;
		bytes += static_cast<char>(channel.size());
		bytes += channel;
	}
	return bytes;
}

Parsed Parse(std::string_view bytes, Message& message)
{
	if (bytes.empty())
		return Parsed::Invalid;
	if (bytes[0] != static_cast<char>(Version))
		return Parsed::Version;
	if (bytes.size() < HeadSize || bytes[1] < OfferType || bytes[1] > DeclinedType)
		return Parsed::Invalid;
	const auto type = static_cast<Type>(bytes[1]);
	if (type != OfferType)
	{
		if (bytes.size() != HeadSize)
			return Parsed::Invalid;
	}
	else
	{
		constexpr std::size_t NameStart = HeadSize + KeySize + 1;
		if (bytes.size() < NameStart || bytes.size() - NameStart != static_cast<unsigned char>(bytes[NameStart - 1]))
			return Parsed::Invalid;
		const auto key = bytes.substr(HeadSize, KeySize);
		unsigned char any = 0;
		for (const char byte : key)
			any |= static_cast<unsigned char>(byte);
		if (any == 0)
			return Parsed::Invalid;
		// A nick would replace the key of a private conversation with somebody else.
		if (!ValidChannel(bytes.substr(NameStart)))
			return Parsed::Channel;
		Wipe(message.key);
		message.key = key;
		message.channel = bytes.substr(NameStart);
	}
	message.type = type;
	message.shareId = bytes.substr(2, ShareIdSize);
	return Parsed::Ok;
}
}

struct Engine::Impl
{
	Store& store;
	// Frames sealed before this process started are refused: what it has already received, and which
	// sessions were its own, was forgotten with the last process.
	const std::int64_t started = StartTime();
	std::mutex mutex;
	std::vector<std::unique_ptr<Offered>> offers;
	std::vector<Sent> sent;
	std::deque<Holder> holders;
	std::map<Digest, Contact> contacts;
	std::map<std::string, std::uint64_t> reported;

	explicit Impl(Store& a_store) : store(a_store) {}

	void Expire(std::uint64_t now)
	{
		std::erase_if(offers, [now](const auto& offer) { return now >= offer->deadline; });
		std::erase_if(reported, [now](const auto& item) { return now - item.second >= Minute; });
		for (auto item = contacts.begin(); item != contacts.end();)
		{
			auto& contact = item->second;
			while (!contact.frames.empty() && now - contact.frames.front() >= Minute)
				contact.frames.pop_front();
			if (contact.frames.size() < MaxFramesPerMinute)
				contact.floodTold = false;
			// Every older frame has left the freshness window by then, in both directions.
			if (contact.hasNewest && now - contact.newestAt >= 2000ull * fish_aead::FreshnessWindowSeconds)
				contact.hasNewest = false;
			if (contact.frames.empty() && !contact.hasNewest)
				item = contacts.erase(item);
			else
				++item;
		}
	}

	// One line a minute for each nick and reason, and a few in total for those that anybody can cause.
	std::string Report(Cause cause, const std::string& nick, const std::string& reason, std::uint64_t now)
	{
		const auto same = std::count_if(reported.begin(), reported.end(), [cause](const auto& item) { return item.first[0] == static_cast<char>(cause); });
		const std::size_t limit = cause == Cause::Stranger ? MaxStrangerReportsPerMinute : MaxReportsPerMinute;
		if ((cause != Cause::Authentic && static_cast<std::size_t>(same) >= limit)
			|| !reported.emplace(static_cast<char>(cause) + reason + " " + Fold(nick), now).second)
			return "ignore";
		return Error(reason.c_str());
	}

	// The AEAD key of a private conversation. Returns the reason if it cannot be used.
	const char* PrivateKey(const std::string& network, const std::string& nick, PrivateKeyInfo& info)
	{
		const Secret hex(store.ReadKey(network, nick));
		if (hex.value.empty() || !store.KeepsName(network, nick))
			return "none";
		if (!fish_aead::ParseKey(hex.value, info.key.bytes))
			return "unreadable";
		// The stored text may have capital letters.
		const Secret usual(HexOf(View(info.key)));
		KeyState state;
		if (!fish_aead_kx::StateOfStoredValue(usual.value, state))
			return "crypto";
		info.contact = state.digest;
		return nullptr;
	}

	// Why no channel key may be exchanged under the key of this contact, or nothing. This reads all
	// of blow.ini, so an incoming frame has to be authentic first.
	std::string Distrust(const std::string& network, const std::string& nick, const PrivateKeyInfo& info)
	{
		const Secret hex(HexOf(View(info.key)));
		std::string otherNick;
		const bool reused = store.IsReused(network, nick, hex.value, otherNick);
		const std::string named = otherNick.empty() ? "" : " " + otherNick;
		if (!store.IsVerified(network, nick, hex.value))
			return "unverified" + named;
		if (reused)
			return "reused";
		return store.IsConfirmed(network, nick, hex.value) ? "" : "unconfirmed" + named;
	}

	// Why this many offers for a channel cannot be sent now, or nullptr.
	const char* NoRoom(const std::string& cid, const std::string& network, const std::string& channel, std::size_t count)
	{
		if (!protocol::ValidChannel(channel) || !store.KeepsName(network, channel))
			return "channel";
		if (const char* const reason = Unavailable(network))
			return reason;
		const auto others = std::count_if(sent.begin(), sent.end(), [&](const Sent& item) { return item.cid == cid && !SameChannel(item.channel, channel); });
		return count == 0 || count > MaxSent || static_cast<std::size_t>(others) + count > MaxSent ? "full" : nullptr;
	}

	const char* Unavailable(const std::string& network)
	{
		return !store.CanStore() ? "locked" : !store.CanSend(network) ? "connection" : nullptr;
	}

	static bool SealMessage(const SecretKey& key, protocol::Type type, std::string_view shareId, std::string& frame,
		std::string_view channelKey = {}, std::string_view channel = {})
	{
		const Secret bytes(protocol::Encode(type, shareId, channelKey, channel));
		return fish_aead::Seal(Kind::KeyShare, key.bytes, bytes.value, frame);
	}

	auto Find(const std::string& cid, const std::string& network, const std::string& nick, const std::string& channel)
	{
		return std::find_if(offers.begin(), offers.end(), [&](const auto& offer) {
			return offer->cid == cid && offer->network == network && Fold(offer->nick) == Fold(nick) && SameChannel(offer->channel, channel); });
	}

	// What the user has to know about the channel, and the state that belongs to this answer.
	bool Describe(Offered& offer, std::string& kind)
	{
		const Secret current(store.ReadKey(offer.network, offer.channel));
		if (!fish_aead_kx::StateOfStoredValue(current.value, offer.state))
			return false;
		kind = offer.state.present ? "replace" : store.HasLegacyKey(offer.network, offer.channel) ? "legacy" : "new";
		return true;
	}

	void RememberHolder(const std::string& network, const std::string& nick, const std::string& channel, const std::string& hex)
	{
		ForgetHolder(network, nick, channel);
		Holder holder{ network, nick, channel, {}, false };
		if (!fish_aead_kx::VerifiedTag(hex, holder.tag))
			return;
		holders.push_back(std::move(holder));
		if (holders.size() > MaxHolders)
			holders.pop_front();
	}

	void ForgetHolder(const std::string& network, const std::string& nick, const std::string& channel)
	{
		std::erase_if(holders, [&](const Holder& holder) {
			return holder.network == network && Fold(holder.nick) == Fold(nick) && SameChannel(holder.channel, channel); });
	}

	std::string ReceiveOffer(const std::string& cid, const std::string& network, const std::string& nick,
		const PrivateKeyInfo& sender, protocol::Message& message, std::uint64_t now)
	{
		if (!store.KeepsName(network, message.channel))
			return Report(Cause::Authentic, nick, "channel", now);
		auto offer = std::make_unique<Offered>();
		offer->cid = cid;
		offer->network = network;
		offer->nick = nick;
		offer->channel = message.channel;
		offer->shareId = message.shareId;
		offer->hex.value = HexOf(message.key);
		offer->contact = sender.contact;
		offer->deadline = now + OfferSeconds * 1000ull;
		if (!fish_aead_kx::VerificationCode(offer->hex.value, offer->code))
			return Error("crypto");

		const auto old = Find(cid, network, nick, message.channel);
		{
			const Secret current(store.ReadKey(network, message.channel));
			SecretKey stored;
			if (fish_aead::ParseKey(current.value, stored.bytes) && CRYPTO_memcmp(stored.bytes.data(), message.key.data(), KeySize) == 0)
			{
				if (old != offers.end())
					offers.erase(old);
				std::string frame;
				SealMessage(sender.key, protocol::AcceptedType, message.shareId, frame);
				return "same " + offer->code + " " + offer->channel + (frame.empty() ? "" : " " + frame);
			}
		}
		std::string kind;
		if (!Describe(*offer, kind))
			return Error("crypto");
		const char* relation = "first";
		if (old != offers.end())
		{
			relation = SameText((*old)->hex.value, offer->hex.value) ? "again" : "newer";
			offers.erase(old);
		}
		const auto waiting = std::count_if(offers.begin(), offers.end(), [&](const auto& item) {
			return item->contact == offer->contact; });
		if (offers.size() >= MaxOffers || waiting >= static_cast<std::ptrdiff_t>(MaxOffersPerContact))
			return Report(Cause::Authentic, nick, "full", now);
		const std::string result = "offered " + kind + " " + relation + " " + offer->code + " " + offer->channel;
		offers.push_back(std::move(offer));
		return result;
	}
};

Engine::Engine(Store& store) : m_impl(std::make_unique<Impl>(store)) {}

Engine::~Engine() = default;

std::string Engine::Check(const std::string& network, const std::string& nick)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	if (!ValidNetwork(network) || !ValidNick(nick))
		return Error("invalid");
	if (const char* const reason = m_impl->Unavailable(network))
		return Error(reason);
	PrivateKeyInfo contact;
	if (const char* const reason = m_impl->PrivateKey(network, nick, contact))
		return Error(reason);
	const std::string distrust = m_impl->Distrust(network, nick, contact);
	return distrust.empty() ? "ok" : Error(distrust.c_str());
}

std::string Engine::Offer(const std::string& cid, const std::string& network, const std::string& nick,
	const std::string& channel, const std::string& code)
{
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	if (!ValidCid(cid) || !ValidNetwork(network) || !ValidNick(nick))
		return Error("invalid");
	if (!protocol::ValidChannel(channel) || !m_impl->store.KeepsName(network, channel))
		return Error("channel");
	if (const char* const reason = m_impl->Unavailable(network))
		return Error(reason);
	PrivateKeyInfo contact;
	if (const char* const reason = m_impl->PrivateKey(network, nick, contact))
		return Error(reason);
	if (const std::string reason = m_impl->Distrust(network, nick, contact); !reason.empty())
		return Error(reason.c_str());

	const Secret hex(m_impl->store.ReadKey(network, channel));
	SecretKey channelKey;
	std::string current;
	if (hex.value.empty())
		return Error("nokey");
	if (!fish_aead::ParseKey(hex.value, channelKey.bytes) || !fish_aead_kx::VerificationCode(hex.value, current))
		return Error("unreadable");
	if (current != code)
		return Error("changed");

	// An offer to the same nick for the same channel takes the place of the old one.
	auto& sent = m_impl->sent;
	std::erase_if(sent, [&](const Sent& item) { return item.cid == cid && Fold(item.nick) == Fold(nick) && SameChannel(item.channel, channel); });
	if (std::count_if(sent.begin(), sent.end(), [&](const Sent& item) { return item.cid == cid; }) >= static_cast<std::ptrdiff_t>(MaxSent))
		return Error("full");
	Sent entry{ cid, nick, channel, std::string(protocol::ShareIdSize, '\0'), nick, contact.contact, now + AnswerSeconds * 1000ull };
	const bool marked = ERR_set_mark() == 1;
	const bool random = RAND_bytes(reinterpret_cast<unsigned char*>(entry.shareId.data()), static_cast<int>(entry.shareId.size())) == 1;
	if (marked)
		ERR_pop_to_mark();
#ifdef FISH_AEAD_SHARE_TEST
	if (!testShareId.empty())
		entry.shareId = std::exchange(testShareId, {});
#endif
	std::string frame;
	if (!random || !Impl::SealMessage(contact.key, protocol::OfferType, entry.shareId, frame, View(channelKey), channel))
		return Error("crypto");
	// A cut frame would be useless, and the server cuts without telling.
	if (std::string_view("NOTICE  :\r\n").size() + nick.size() + frame.size() > MaxLine)
		return Error("long");
	sent.push_back(std::move(entry));
	m_impl->RememberHolder(network, nick, channel, hex.value);
	return "offer " + frame;
}

std::string Engine::Receive(const std::string& cid, const std::string& network, const std::string& nick, std::string_view text)
{
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	if (!ValidCid(cid) || !ValidNetwork(network) || !ValidNick(nick))
		return "ignore";
	PrivateKeyInfo sender;
	const char* const unusable = m_impl->PrivateKey(network, nick, sender);
	if (unusable && !std::strcmp(unusable, "none"))
		return m_impl->Report(Cause::Stranger, nick, unusable, now);
	if (const char* const reason = m_impl->Unavailable(network))
		return m_impl->Report(Cause::Claimed, nick, reason, now);
	if (unusable)
		return m_impl->Report(Cause::Claimed, nick, unusable, now);
	Secret plaintext;
	fish_aead::FrameInfo info;
	if (!fish_aead::Open(Kind::KeyShare, sender.key.bytes, text, plaintext.value, &info))
		return m_impl->Report(Cause::Claimed, nick, "invalid", now);

	// From here on the frame comes from somebody who has the private key, and is new.
	auto& contact = m_impl->contacts[sender.contact];
	if (contact.frames.size() >= MaxFramesPerMinute)
		return std::exchange(contact.floodTold, true) ? "ignore" : Error("flood");
	contact.frames.push_back(now);
	protocol::Message message;
	const auto parsed = protocol::Parse(plaintext.value, message);
	// An answer stores nothing and names the offer that it belongs to. The contact may have changed nick
	// since the offer, so it needs no mark.
	if (parsed != protocol::Parsed::Ok || message.type == protocol::OfferType)
	{
		if (const std::string reason = m_impl->Distrust(network, nick, sender); !reason.empty())
			return m_impl->Report(Cause::Authentic, nick, reason, now);
	}
	switch (parsed)
	{
	case protocol::Parsed::Invalid: return m_impl->Report(Cause::Authentic, nick, "invalid", now);
	case protocol::Parsed::Version: return m_impl->Report(Cause::Authentic, nick, "version", now);
	case protocol::Parsed::Channel: return m_impl->Report(Cause::Authentic, nick, "channel", now);
	default: break;
	}
	if (message.type == protocol::OfferType)
	{
		// The server can hold back an offer and deliver it after a newer one, or after a restart.
		const auto& newest = contact.newest;
		if (info.timestamp < m_impl->started || (contact.hasNewest && (info.timestamp < newest.timestamp
			|| (info.session == newest.session && info.counter < newest.counter))))
			return m_impl->Report(Cause::Authentic, nick, "old", now);
		contact.hasNewest = true;
		contact.newest = info;
		contact.newestAt = now;
		return m_impl->ReceiveOffer(cid, network, nick, sender, message, now);
	}

	// Only the contact who got the offer can answer it, under any nick, and once.
	auto& sent = m_impl->sent;
	const auto entry = std::find_if(sent.begin(), sent.end(), [&](const Sent& item) {
		return item.cid == cid && item.contact == sender.contact && item.shareId == message.shareId; });
	if (entry == sent.end())
		return "ignore";
	const std::string channel = entry->channel;
	const std::string holder = entry->nick;
	const std::string offeredTo = Fold(entry->offeredTo) == Fold(nick) ? "" : " " + entry->offeredTo;
	sent.erase(entry);
	if (message.type == protocol::AcceptedType)
		return "accepted " + channel + offeredTo;
	m_impl->ForgetHolder(network, holder, channel);
	return "declined " + channel + offeredTo;
}

std::string Engine::Pending(const std::string& cid, const std::string& network, const std::string& nick, const std::string& what)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	if (protocol::ValidChannel(what))
	{
		if (!m_impl->store.CanStore())
			return Error("locked");
		const auto found = m_impl->Find(cid, network, nick, what);
		std::string kind;
		if (found == m_impl->offers.end())
			return Error("none");
		return m_impl->Describe(**found, kind) ? kind + " " + (*found)->code + " " + (*found)->channel : Error("crypto");
	}
	std::size_t count = 0;
	for (const auto& offer : m_impl->offers)
	{
		if (offer->cid == cid && offer->network == network && Fold(offer->nick) == Fold(nick) && std::to_string(++count) == what)
			return offer->channel;
	}
	return what == "0" ? std::to_string(count) : Error("none");
}

std::string Engine::Accept(const std::string& cid, const std::string& network, const std::string& nick,
	const std::string& channel, const std::string& code, bool replace)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	if (!m_impl->store.CanStore())
		return Error("locked");
	const auto found = m_impl->Find(cid, network, nick, channel);
	if (found == m_impl->offers.end())
		return Error("none");
	const auto& offer = **found;
	if (offer.code != code)
		return Error("changed"); // The user saw another offer.
	// The user may have removed or replaced the private key since then, because of a doubt.
	PrivateKeyInfo sender;
	std::string reason;
	if (const char* const unusable = m_impl->PrivateKey(network, nick, sender))
		reason = std::strcmp(unusable, "none") ? unusable : "replaced";
	else
		reason = sender.contact != offer.contact ? "replaced" : m_impl->Distrust(network, nick, sender);
	if (reason.empty() && !m_impl->store.KeepsName(network, offer.channel))
		reason = "channel"; // blow.ini may be another file now.
	if (!reason.empty())
	{
		m_impl->offers.erase(found);
		return Error(reason.c_str());
	}
	KeyState state;
	{
		const Secret current(m_impl->store.ReadKey(network, offer.channel));
		if (!fish_aead_kx::StateOfStoredValue(current.value, state))
			return Error("crypto");
	}
	if (state.present && !replace)
		return Error("exists");
	if (!(state == offer.state))
		return Error("conflict");
	switch (m_impl->store.Replace(network, offer.channel, offer.state, offer.hex.value))
	{
	case Store::Written::Conflict: return Error("conflict");
	case Store::Written::Failed: return Error("store");
	default: break;
	}
	std::string frame;
	Impl::SealMessage(sender.key, protocol::AcceptedType, offer.shareId, frame);
	m_impl->offers.erase(found);
	return frame.empty() ? "ok" : "ok " + frame;
}

std::string Engine::Decline(const std::string& cid, const std::string& network, const std::string& nick, const std::string& channel)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	const auto found = m_impl->Find(cid, network, nick, channel);
	if (found == m_impl->offers.end())
		return Error("none");
	std::string frame;
	PrivateKeyInfo sender;
	if (!m_impl->PrivateKey(network, nick, sender) && sender.contact == (*found)->contact)
		Impl::SealMessage(sender.key, protocol::DeclinedType, (*found)->shareId, frame);
	m_impl->offers.erase(found);
	return frame.empty() ? "ok" : "ok " + frame;
}

std::string Engine::Room(const std::string& cid, const std::string& network, const std::string& channel, std::size_t offers)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	if (!ValidCid(cid) || !ValidNetwork(network))
		return Error("invalid");
	const char* const reason = m_impl->NoRoom(cid, network, channel, offers);
	return reason ? Error(reason) : "ok";
}

std::string Engine::Rekey(const std::string& cid, const std::string& network, const std::string& channel, const std::string& code, std::size_t offers)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	if (!ValidCid(cid) || !ValidNetwork(network))
		return Error("invalid");
	if (const char* const reason = m_impl->NoRoom(cid, network, channel, offers))
		return Error(reason);
	KeyState state;
	{
		const Secret current(m_impl->store.ReadKey(network, channel));
		std::string currentCode = "none";
		if (!current.value.empty() && !fish_aead_kx::VerificationCode(current.value, currentCode))
			return Error("unreadable");
		if (currentCode != code)
			return Error("changed");
		if (!fish_aead_kx::StateOfStoredValue(current.value, state))
			return Error("crypto");
	}
	Secret hex;
	std::string newCode;
	if (!fish_aead::GenerateKeyHex(hex.value) || !fish_aead_kx::VerificationCode(hex.value, newCode))
		return Error("crypto");
	switch (m_impl->store.Replace(network, channel, state, hex.value))
	{
	case Store::Written::Conflict: return Error("changed");
	case Store::Written::Failed: return Error("store");
	default: break;
	}
	// An answer to an offer of the old key says nothing about the new one.
	std::erase_if(m_impl->sent, [&](const Sent& item) { return item.cid == cid && SameChannel(item.channel, channel); });
	return "ok " + newCode;
}

std::string Engine::Unanswered(const std::string& cid)
{
	const std::lock_guard lock(m_impl->mutex);
	const auto now = NowMilliseconds();
	m_impl->Expire(now);
	std::uint64_t deadline = 0;
	for (const auto& offer : m_impl->offers)
	{
		if (offer->cid == cid && (deadline == 0 || offer->deadline < deadline))
			deadline = offer->deadline;
	}
	auto& sent = m_impl->sent;
	const auto next = std::min_element(sent.begin(), sent.end(), [&cid](const Sent& a, const Sent& b) {
		return std::pair(a.cid != cid, a.deadline) < std::pair(b.cid != cid, b.deadline); });
	const bool waiting = next != sent.end() && next->cid == cid;
	if (!waiting || now < next->deadline)
	{
		if (waiting && (deadline == 0 || next->deadline < deadline))
			deadline = next->deadline;
		return deadline == 0 ? "none" : "wait " + std::to_string((deadline - now + 999) / 1000);
	}
	const std::string result = "late " + next->nick + " " + next->channel;
	sent.erase(next);
	return result;
}

std::string Engine::Nick(const std::string& cid, const std::string& network, const std::string& from, const std::string& to)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	if (!ValidNick(from) || !ValidNick(to) || Fold(from) == Fold(to))
		return "ok";
	for (auto& item : m_impl->sent)
	{
		if (item.cid == cid && Fold(item.nick) == Fold(from))
			item.nick = to;
	}
	// Whoever had the new nick before is somebody else.
	auto& holders = m_impl->holders;
	std::erase_if(holders, [&](const Holder& holder) { return holder.network == network && Fold(holder.nick) == Fold(to); });
	for (auto& holder : holders)
	{
		if (holder.network == network && Fold(holder.nick) == Fold(from))
			holder.nick = to;
	}
	const auto dropped = std::erase_if(m_impl->offers, [&](const auto& offer) { return offer->cid == cid && Fold(offer->nick) == Fold(from); });
	return dropped ? "dropped " + std::to_string(dropped) : "ok";
}

std::string Engine::Left(const std::string& network, const std::string& nick, const std::string& channel)
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->Expire(NowMilliseconds());
	for (auto& holder : m_impl->holders)
	{
		if (holder.told || holder.network != network || Fold(holder.nick) != Fold(nick) || !SameChannel(holder.channel, channel))
			continue;
		const Secret current(m_impl->store.ReadKey(network, channel));
		std::string tag;
		if (!fish_aead_kx::VerifiedTag(current.value, tag) || tag != holder.tag)
			return "0";
		holder.told = true;
		return "1";
	}
	return "0";
}

void Engine::Reset(const std::string& cid)
{
	const std::lock_guard lock(m_impl->mutex);
	std::erase_if(m_impl->offers, [&cid](const auto& offer) { return offer->cid == cid; });
	std::erase_if(m_impl->sent, [&cid](const Sent& item) { return item.cid == cid; });
}

void Engine::ResetAll()
{
	const std::lock_guard lock(m_impl->mutex);
	m_impl->offers.clear();
	m_impl->sent.clear();
}

#ifdef FISH_AEAD_SHARE_TEST
namespace test
{
void SetClock(std::uint64_t milliseconds)
{
	testClock = milliseconds;
}

void SetStart(std::int64_t seconds)
{
	testStart = seconds;
}

void QueueShareId(const std::string& shareId)
{
	testShareId = shareId;
}
}
#endif
}
