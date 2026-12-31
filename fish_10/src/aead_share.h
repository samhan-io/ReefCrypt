#pragma once

// Sharing the AEAD key of a channel with a contact, in +FISH-AEAD1K notices that are encrypted with
// the AEAD key of the private conversation. See docs/fish-aead-v1.md. This module has no mIRC
// dependency. No result holds a key.

#include "aead_keyx.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace fish_aead_share
{
inline constexpr std::size_t MaxChannelLength = 128;
// Received offers that wait for the user, for one contact (under any nick) and in total.
inline constexpr std::size_t MaxOffersPerContact = 4;
inline constexpr std::size_t MaxOffers = 16;
inline constexpr unsigned OfferSeconds = 600;
// An answer may still be on its way when the offer expires at the other side.
inline constexpr unsigned AnswerSeconds = OfferSeconds + 30;
// Sent offers of one connection that wait for an answer.
inline constexpr std::size_t MaxSent = 64;
// Contacts that got a channel key from this process, remembered for the reminder when they leave.
inline constexpr std::size_t MaxHolders = 256;
// Authentic frames of one contact that are handled in a minute.
inline constexpr std::size_t MaxFramesPerMinute = 8;
// Different problems reported in a minute, one line each: those of nicks without an AEAD key, and
// those of frames that claim to come from a contact but are not authentic. Problems of authentic
// frames have no such limit, so that strangers cannot hide them.
inline constexpr std::size_t MaxStrangerReportsPerMinute = 4;
inline constexpr std::size_t MaxReportsPerMinute = 8;

// The names that the script takes for a nick (fish10.dh.peer.valid). Channels and targets such as
// @#chan are not among them.
bool ValidNick(const std::string& nick);

// Access to blow.ini and the connections. Calls are made with the engine lock held.
class Store
{
public:
	virtual ~Store() = default;
	// False while the keys are locked, or when a new key would not be protected like the others.
	virtual bool CanStore() = 0;
	// True if ReefCrypt encrypts on the connection to this network.
	virtual bool CanSend(const std::string& network) = 0;
	// The AEAD key as hexadecimal text, any other text if it cannot be read, or nothing.
	virtual std::string ReadKey(const std::string& network, const std::string& contact) = 0;
	virtual bool IsVerified(const std::string& network, const std::string& contact, const std::string& hex) = 0;
	// True if the user confirmed the code of this key for exactly this nick. Up to version 1.2, a nick
	// change copied the verified mark, and a server can invent nick changes.
	virtual bool IsConfirmed(const std::string& network, const std::string& nick, const std::string& hex) = 0;
	// True if this key of a nick also belongs to a channel or to another network, so that a frame
	// does not prove who sent it or where. otherNick: another nick of this network with the same key.
	virtual bool IsReused(const std::string& network, const std::string& nick, const std::string& hex, std::string& otherNick) = 0;
	// False if blow.ini would store or read the key of another name instead.
	virtual bool KeepsName(const std::string& network, const std::string& contact) = 0;
	virtual bool HasLegacyKey(const std::string& network, const std::string& channel) = 0;
	enum class Written { Ok, Conflict, Failed };
	// Stores a key if the stored one is still in the expected state, as one step for every mIRC that
	// uses the same blow.ini.
	virtual Written Replace(const std::string& network, const std::string& channel,
		const fish_aead_kx::KeyState& expected, const std::string& hex) = 0;
};

// Every call answers "<event> <details>". Errors are "error <reason>", with the reasons:
// locked, connection (nothing is encrypted there), none (no AEAD key for the nick, or no such offer),
// unreadable, unverified, unconfirmed (verified, but not for exactly this nick), reused, invalid,
// channel, nokey, changed, conflict, exists, store, long, replaced (the private key changed since the
// question), full, flood, old, version, crypto. After unverified and unconfirmed follows another nick
// with the same key, if there is one. Every call first wipes the offers that have expired.
class Engine
{
public:
	explicit Engine(Store& store);
	~Engine();
	Engine(const Engine&) = delete;
	Engine& operator=(const Engine&) = delete;

	// "ok" if a channel key may be sent to this nick.
	std::string Check(const std::string& network, const std::string& nick);
	// code: the code of the channel key that the user saw. "offer <notice text>"
	std::string Offer(const std::string& cid, const std::string& network, const std::string& nick,
		const std::string& channel, const std::string& code);
	// "offered <new|legacy|replace> <first|again|newer> <code> <channel>", "same <code> <channel> <notice text>",
	// "accepted <channel> [nick]", "declined <channel> [nick]" or "ignore". nick: who got the offer, if
	// the answer comes from another nick.
	std::string Receive(const std::string& cid, const std::string& network, const std::string& nick, std::string_view text);
	// what 0: the number of offers of this nick that wait. From 1: the channel of one of them.
	// what #channel: "<new|legacy|replace> <code> <channel>". The caller has to show this to the user:
	// Accept compares with the state of this moment.
	std::string Pending(const std::string& cid, const std::string& network, const std::string& nick, const std::string& what);
	// code: the code that the question showed. replace: the user agreed to replace a key.
	// "ok <notice text>", without a text if the answer could not be encrypted
	std::string Accept(const std::string& cid, const std::string& network, const std::string& nick,
		const std::string& channel, const std::string& code, bool replace);
	// The same results as Accept.
	std::string Decline(const std::string& cid, const std::string& network, const std::string& nick, const std::string& channel);
	// "ok" if this many offers of a new key for the channel can be sent. Those of its old key do not count.
	std::string Room(const std::string& cid, const std::string& network, const std::string& channel, std::size_t offers);
	// Stores a new key if the channel still has the key with this code ("none" for no key) and there is
	// room for the offers. Offers of the old key no longer wait for an answer. "ok <new code>"
	std::string Rekey(const std::string& cid, const std::string& network, const std::string& channel, const std::string& code, std::size_t offers);
	// "late <nick> <channel>" for an offer without an answer, once. "wait <seconds>" until the next call
	// has something to do, also to wipe a received offer, or "none"
	std::string Unanswered(const std::string& cid);
	// A nick change. Offers from the nick are forgotten, sent ones follow it. "dropped <number>" or "ok"
	std::string Nick(const std::string& cid, const std::string& network, const std::string& from, const std::string& to);
	// "1" once if this nick got the current key of the channel from this process.
	std::string Left(const std::string& network, const std::string& nick, const std::string& channel);
	void Reset(const std::string& cid);
	void ResetAll();

private:
	struct Impl;
	std::unique_ptr<Impl> m_impl;
};

// The content of a frame, exposed for the tests.
namespace protocol
{
enum Type : unsigned char { OfferType = 1, AcceptedType = 2, DeclinedType = 3 };
inline constexpr std::size_t ShareIdSize = 8;

struct Message
{
	Type type = OfferType;
	std::string shareId; // ShareIdSize bytes
	std::string key; // 32 bytes, offers only
	std::string channel; // offers only
	Message() = default;
	Message(const Message&) = delete;
	Message& operator=(const Message&) = delete;
	~Message();
};
enum class Parsed { Ok, Invalid, Version, Channel };

// A name for a channel without invisible, control or direction characters. Must be UTF-8, and must not
// have the form of a status target such as &#chan (StatusTargetNames in fish-main.cpp).
bool ValidChannel(std::string_view channel);
// The caller wipes the result.
std::string Encode(Type type, std::string_view shareId, std::string_view key = {}, std::string_view channel = {});
Parsed Parse(std::string_view bytes, Message& message);
}

#ifdef FISH_AEAD_SHARE_TEST
namespace test
{
// Fixed monotonic clock in milliseconds, or 0 for GetTickCount64.
void SetClock(std::uint64_t milliseconds);
// Unix time at which engines created from now on started, or 0 for the real one.
void SetStart(std::int64_t seconds);
// The next offer uses this ID.
void QueueShareId(const std::string& shareId);
}
#endif
}
