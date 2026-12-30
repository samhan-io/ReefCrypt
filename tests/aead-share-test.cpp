// Unit tests for sharing a channel key (docs/fish-aead-v1.md, "Sharing a channel key").
// Built by tests/test-aead-share.ps1 with the clock, sender and process hooks.
#include "aead.h"
#include "aead_share.h"

#include <cstdlib>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/provider.h>

namespace fish_aead::test
{
void SetSender(const Key& key, const std::array<unsigned char, 16>& session, std::uint64_t counter);
void UsePeer(std::size_t peer);
void SetClock(std::int64_t now);
}

using namespace fish_aead_share;
using fish_aead::Kind;

namespace
{
int s_checks = 0;

void Require(bool condition, const std::string& description)
{
	++s_checks;
	if (!condition)
	{
		std::cerr << "FAILED: " << description << '\n';
		std::exit(1);
	}
}

void Equal(const std::string& got, const std::string& want, const std::string& description)
{
	Require(got == want, description + ": got [" + got + "], want [" + want + "]");
}

std::string Bytes(int first, std::size_t count)
{
	std::string bytes;
	for (std::size_t i = 0; i < count; ++i)
		bytes += static_cast<char>(first + i);
	return bytes;
}

std::string Hex(const std::string& bytes)
{
	std::string hex;
	for (const unsigned char byte : bytes)
	{
		hex += "0123456789abcdef"[byte >> 4];
		hex += "0123456789abcdef"[byte & 15];
	}
	return hex;
}

fish_aead::Key ToKey(const std::string& hex)
{
	fish_aead::Key key;
	Require(fish_aead::ParseKey(hex, key), "parse a key");
	return key;
}

std::string Code(const std::string& hex)
{
	std::string code;
	Require(fish_aead_kx::VerificationCode(hex, code), "code of a key");
	return code;
}

bool StartsWith(const std::string& text, const std::string& start)
{
	return text.starts_with(start);
}

std::string LastWord(const std::string& text)
{
	return text.substr(text.rfind(' ') + 1);
}

constexpr std::int64_t VectorTime = 1767225600;
const std::string Private = Hex(Bytes(0, 32)); // Of Alice and Bob on Net.
const std::string Channel = Hex(Bytes(0x20, 32));
const std::string Marker = "+FISH-AEAD1K ";

struct MemoryStore : Store
{
	std::map<std::string, std::string> keys; // "network name"
	std::set<std::string> unverified, unconfirmed, legacy;
	std::string otherNick, lost; // Another nick with the same key, and a name that the file cannot hold.
	bool canStore = true, canSend = true, reused = false, failWrite = false;
	std::string changeBeforeWrite; // What another mIRC stores in between.
	int writes = 0;

	bool CanStore() override { return canStore; }
	bool CanSend(const std::string&) override { return canSend; }
	std::string ReadKey(const std::string& network, const std::string& contact) override
	{
		const auto found = keys.find(network + " " + fish_aead_kx::FoldNick(contact));
		return found == keys.end() ? std::string() : found->second;
	}
	bool IsVerified(const std::string& network, const std::string& contact, const std::string&) override
	{
		return !unverified.contains(network + " " + fish_aead_kx::FoldNick(contact));
	}
	bool IsConfirmed(const std::string& network, const std::string& nick, const std::string&) override
	{
		return !unconfirmed.contains(network + " " + fish_aead_kx::FoldNick(nick));
	}
	bool IsReused(const std::string&, const std::string&, const std::string&, std::string& other) override
	{
		other = otherNick;
		return reused;
	}
	bool KeepsName(const std::string&, const std::string& contact) override { return lost.empty() || contact != lost; }
	bool HasLegacyKey(const std::string& network, const std::string& channel) override
	{
		return legacy.contains(network + " " + fish_aead_kx::FoldNick(channel));
	}
	Written Replace(const std::string& network, const std::string& channel, const fish_aead_kx::KeyState& expected, const std::string& hex) override
	{
		auto& stored = keys[network + " " + fish_aead_kx::FoldNick(channel)];
		if (!changeBeforeWrite.empty())
			stored = std::exchange(changeBeforeWrite, {});
		fish_aead_kx::KeyState state;
		Require(fish_aead_kx::StateOfStoredValue(stored, state), "state of a stored key");
		if (!(state == expected))
			return Written::Conflict;
		if (failWrite)
			return Written::Failed;
		stored = hex;
		++writes;
		return Written::Ok;
	}
	void Set(const std::string& name, const std::string& hex, const std::string& network = "Net")
	{
		keys[network + " " + fish_aead_kx::FoldNick(name)] = hex;
	}
};

// Two mIRC processes. Alice is 0 and Bob is 1 for the replay state of the frame layer.
struct Side
{
	std::size_t peer;
	MemoryStore store;
	Engine engine{ store };
	explicit Side(std::size_t a_peer) : peer(a_peer) {}
	Engine* operator->()
	{
		fish_aead::test::UsePeer(peer);
		return &engine;
	}
};

std::int64_t s_now = VectorTime;
std::uint64_t s_ticks = 1000000;

void Advance(unsigned seconds)
{
	s_now += seconds;
	s_ticks += seconds * 1000ull;
	fish_aead::test::SetClock(s_now);
	test::SetClock(s_ticks);
}

// Every test starts long after the one before, so that no limit or window reaches over.
struct Pair
{
	Side alice{ 0 }, bob{ 1 };
	Pair()
	{
		Advance(5000);
		alice.store.Set("Bob", Private);
		alice.store.Set("#reefcrypt", Channel);
		bob.store.Set("Alice", Private);
	}
	std::string Offer(const std::string& channel = "#reefcrypt")
	{
		const auto result = alice->Offer("1", "Net", "Bob", channel, Code(alice.store.ReadKey("Net", channel)));
		Require(StartsWith(result, "offer " + Marker), "offer " + channel + ": " + result);
		return result.substr(6);
	}
	std::string ToBob(const std::string& frame, const std::string& nick = "Alice")
	{
		const auto result = bob->Receive("2", "Net", nick, frame);
		Require(result.find(Channel) == std::string::npos && result.size() < 900, "no key in a result");
		return result;
	}
	std::string FromAlice(const std::string& bytes)
	{
		fish_aead::test::UsePeer(0);
		std::string frame;
		Require(fish_aead::Seal(Kind::KeyShare, ToKey(Private), bytes, frame), "seal bytes");
		return frame;
	}
	std::string Accept(bool replace = false, const std::string& hex = Channel, const std::string& channel = "#reefcrypt")
	{
		return bob->Accept("2", "Net", "Alice", channel, Code(hex), replace);
	}
};

const std::string ShareId = Bytes(0xa0, 8);

void TestVectors()
{
	const std::string offer = protocol::Encode(protocol::OfferType, ShareId, Bytes(0x20, 32), "#reefcrypt");
	Equal(Hex(offer), "0101a0a1a2a3a4a5a6a7202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f0a23726565666372797074", "offer bytes");
	const std::string accepted = protocol::Encode(protocol::AcceptedType, ShareId);
	Equal(Hex(accepted), "0102a0a1a2a3a4a5a6a7", "accepted bytes");
	Equal(Code(Channel), "419321591930", "channel code");

	std::array<unsigned char, 16> session;
	for (std::size_t i = 0; i < session.size(); ++i)
		session[i] = static_cast<unsigned char>(i);
	const std::string offerWire = Marker + "AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAqTMBlyHJwPYFhfduXRVBymWhTOrvxWn4zkTM68-eZU_dvhcDpEtw6_Ev3GgdA-QS-12rzvQXY_Y8B4mnthv2IFobZi4xk";
	const std::string acceptedWire = Marker + "AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAArO1G0FMi1-89RRCgSBYfVolQyp7Xt52hnVKU";
	fish_aead::test::SetClock(VectorTime);
	test::SetClock(s_ticks);
	fish_aead::test::UsePeer(0);
	fish_aead::test::SetSender(ToKey(Private), session, 42);

	// The whole way through the engine.
	Side alice{ 0 }, bob{ 1 };
	alice.store.Set("Bob", Private);
	alice.store.Set("#reefcrypt", Channel);
	bob.store.Set("Alice", Private);
	test::QueueShareId(ShareId);
	Equal(alice->Offer("1", "Net", "Bob", "#reefcrypt", "419321591930"), "offer " + offerWire, "offer vector");
	Equal(bob->Receive("2", "Net", "Alice", offerWire), "offered new first 419321591930 #reefcrypt", "receive the offer vector");
	Equal(bob->Accept("2", "Net", "Alice", "#reefcrypt", "419321591930", false).substr(0, 16), "ok " + Marker, "accept the offer vector");
	Equal(bob.store.ReadKey("Net", "#reefcrypt"), Channel, "the stored key");

	fish_aead::test::UsePeer(0);
	std::string frame, plaintext;
	Require(fish_aead::Seal(Kind::KeyShare, ToKey(Private), accepted, frame), "seal the accepted vector");
	Equal(frame, acceptedWire, "accepted vector");
	fish_aead::test::UsePeer(1);
	fish_aead::FrameInfo info;
	Require(fish_aead::Open(Kind::KeyShare, ToKey(Private), acceptedWire, plaintext, &info) && plaintext == accepted
		&& info.session == session && info.timestamp == VectorTime && info.counter == 43, "open the accepted vector");
}

void TestParser()
{
	const std::string key = Bytes(1, 32);
	const auto parse = [](const std::string& bytes) {
		protocol::Message message;
		return protocol::Parse(bytes, message);
	};
	const auto offer = [&](const std::string& name) { return protocol::Encode(protocol::OfferType, ShareId, key, name); };
	protocol::Message message;
	Require(protocol::Parse(offer("#chan"), message) == protocol::Parsed::Ok && message.type == protocol::OfferType
		&& message.shareId == ShareId && message.key == key && message.channel == "#chan", "parse an offer");
	const std::string longest = "#" + std::string(127, 'x');
	Require(parse(offer(longest)) == protocol::Parsed::Ok && parse(offer("&local")) == protocol::Parsed::Ok && parse(offer("#")) == protocol::Parsed::Ok && parse(offer("&~local")) == protocol::Parsed::Ok
		&& parse(offer("&#chan")) == protocol::Parsed::Channel && parse(offer("&@#chan")) == protocol::Parsed::Channel
		&& parse(offer("&&chan")) == protocol::Parsed::Channel && parse(offer("&+chan")) == protocol::Parsed::Channel
		&& parse(offer("#\xc3\xa9t\xc3\xa9")) == protocol::Parsed::Ok, "channel names");
	for (const std::string& name : std::vector<std::string>{ "", "Alice", "+chan", "!chan", "@#chan", "#a b", "#a,b", "#a:b", "#a\x07", std::string("#a\0", 3), "#a\r", "#a\n", "#a\x7f", "#a\xb\x3", longest + "x",
		// Invisible, spaces, direction, private use, no characters.
		"#a\xc2\x85", "#a\xc2\xa0", "#a\xc2\xad", "#a\xd8\x9c", "#a\xe1\x85\xa0", "#a\xe2\x80\x8b", "#a\xe2\x80\x8d", "#a\xe2\x80\x8f",
		"#a\xe2\x80\xa8", "#\xe2\x80\xae" "a", "#a\xe2\x81\xa0", "#a\xe2\x81\xa9", "#a\xe3\x80\x80", "#a\xe3\x85\xa4", "#a\xef\xb8\x8f", "#a\xef\xbb\xbf",
		"#a\xef\xbf\xbd", "#a\xee\x80\x80", "#a\xf0\x9f\xbf\xbf", "#a\xf3\xa0\x81\x81",
		// Not UTF-8: bytes alone, cut, too long, a surrogate, too large.
		"#\xe9t\xe9", "#a\x80", "#a\xc3", "#a\xe2\x82", "#a\xc0\xa3", "#a\xc1\x81", "#a\xe0\x80\xaf", "#a\xf0\x80\x80\xaf", "#a\xed\xa0\x80", "#a\xf4\x90\x80\x80", "#a\xff" })
		Require(parse(offer(name)) == protocol::Parsed::Channel, "a name that is no channel: " + name);
	for (const std::string& name : std::vector<std::string>{ "#\xe2\x82\xac", "#\xd0\x9c\xd0\xb8\xd1\x80", "#\xe6\x97\xa5\xe6\x9c\xac", "#\xf0\x9f\x90\x9f", "#\xef\xbd\x92op" })
		Require(parse(offer(name)) == protocol::Parsed::Ok, "a name in another script: " + name);

	const std::string good = offer("#chan");
	for (std::size_t length = 1; length < good.size(); ++length)
		Require(parse(good.substr(0, length)) == protocol::Parsed::Invalid, "a cut offer");
	Require(parse("") == protocol::Parsed::Invalid && parse(good + "x") == protocol::Parsed::Invalid, "a wrong length");
	for (const auto type : { protocol::AcceptedType, protocol::DeclinedType })
	{
		const auto answer = protocol::Encode(type, ShareId);
		Require(parse(answer) == protocol::Parsed::Ok && parse(answer + "x") == protocol::Parsed::Invalid && parse(answer.substr(0, 9)) == protocol::Parsed::Invalid, "answers");
	}
	for (const char type : { '\0', '\4', '\xff' })
		Require(parse(good.substr(0, 1) + type + good.substr(2)) == protocol::Parsed::Invalid, "an unknown type");
	Require(parse("\x02" + good.substr(1)) == protocol::Parsed::Version && parse(std::string(1, '\0') + good.substr(1)) == protocol::Parsed::Version, "another version");
	Require(parse(protocol::Encode(protocol::OfferType, ShareId, std::string(32, '\0'), "#chan")) == protocol::Parsed::Invalid, "a key of zeros");
}

void TestConsent()
{
	Pair p;
	Equal(p.alice->Check("Net", "Bob"), "ok", "check");
	const auto frame = p.Offer();
	Equal(p.ToBob(frame), "offered new first " + Code(Channel) + " #reefcrypt", "an offer");
	Require(p.bob.store.writes == 0 && p.bob.store.ReadKey("Net", "#reefcrypt").empty(), "nothing is stored without consent");
	Equal(p.bob->Pending("2", "Net", "aLICE", "0"), "1", "one offer waits");
	Equal(p.bob->Pending("2", "Net", "Alice", "#reefcrypt"), "new " + Code(Channel) + " #reefcrypt", "the waiting offer");
	Equal(p.bob->Pending("2", "Net", "Alice", "1"), "#reefcrypt", "the channel of the waiting offer");
	for (const std::string what : { "2", "01", "x", "", "#other" })
		Equal(p.bob->Pending("2", "Net", "Alice", what), "error none", "no such offer");
	Equal(p.bob->Pending("3", "Net", "Alice", "0"), "0", "another connection");
	Equal(p.bob->Pending("2", "Other", "Alice", "0"), "0", "another network");
	Equal(p.bob->Accept("2", "Net", "Mallory", "#reefcrypt", Code(Channel), true), "error none", "another nick");
	Equal(p.bob->Accept("3", "Net", "Alice", "#reefcrypt", Code(Channel), true), "error none", "accept on another connection");
	Equal(p.bob->Accept("2", "Net", "Alice", "#other", Code(Channel), true), "error none", "another channel");
	for (const std::string code : { "", "000000000000", "41932159193" })
		Equal(p.bob->Accept("2", "Net", "Alice", "#reefcrypt", code, true), "error changed", "a wrong code");
	Require(p.bob.store.writes == 0, "still nothing is stored");
	const auto accepted = p.Accept();
	Require(StartsWith(accepted, "ok " + Marker), "accept: " + accepted);
	Equal(p.bob.store.ReadKey("Net", "#reefcrypt"), Channel, "the key is stored");
	Equal(p.Accept(true), "error none", "an offer is used once");

	// The answer: only from the contact, and once.
	const auto answer = LastWord(accepted);
	Equal(p.alice->Receive("9", "Net", "Bob", Marker + answer), "ignore", "an answer on another connection");
	Equal(p.alice->Receive("1", "Net", "Bob", Marker + answer), "error invalid", "an answer opens once");
	p.alice.store.Set("Mallory", std::string(64, '5'));
	Equal(p.alice->Receive("1", "Net", "Mallory", Marker + answer), "error invalid", "an answer under another key");
	Equal(p.ToBob(p.Offer()).substr(0, 5), "same ", "the same key again");
	Require(p.bob.store.writes == 1, "the same key is not stored again");

	Pair q;
	Equal(q.ToBob(q.Offer()).substr(0, 8), "offered ", "offer");
	const auto declined = q.bob->Decline("2", "Net", "Alice", "#reefcrypt");
	Require(StartsWith(declined, "ok " + Marker) && q.bob.store.writes == 0, "decline");
	Equal(q.Accept(), "error none", "a declined offer is gone");
	Equal(q.bob->Decline("2", "Net", "Alice", "#reefcrypt"), "error none", "decline twice");
	Equal(q.alice->Left("Net", "Bob", "#reefcrypt"), "1", "Bob may have the key");
	Equal(q.alice->Receive("1", "Net", "Bob", declined.substr(3)), "declined #reefcrypt", "declined");

	Pair r;
	const auto same = [&] { r.bob.store.Set("#reefcrypt", Channel); return r.ToBob(r.Offer()); }();
	Require(StartsWith(same, "same " + Code(Channel) + " #reefcrypt " + Marker), "same key: " + same);
	Equal(r.alice->Receive("1", "Net", "Bob", Marker + LastWord(same)), "accepted #reefcrypt", "accepted");
}

void TestReplace()
{
	Pair p;
	const std::string old(64, 'd');
	p.bob.store.Set("#reefcrypt", old);
	Equal(p.ToBob(p.Offer()), "offered replace first " + Code(Channel) + " #reefcrypt", "an offer that replaces");
	Equal(p.Accept(false), "error exists", "no replacement without consent");
	Equal(p.bob.store.ReadKey("Net", "#reefcrypt"), old, "the old key stays");

	// The key changes after the question: the user has to see the new situation.
	p.bob.store.Set("#reefcrypt", std::string(64, 'e'));
	Equal(p.Accept(true), "error conflict", "another key than in the question");
	Equal(p.bob->Pending("2", "Net", "Alice", "#reefcrypt"), "replace " + Code(Channel) + " #reefcrypt", "the offer still waits");
	p.bob.store.changeBeforeWrite = std::string(64, 'f'); // Another mIRC, at the last moment.
	Equal(p.Accept(true), "error conflict", "a key of another mIRC is not overwritten");
	p.bob->Pending("2", "Net", "Alice", "#reefcrypt");
	p.bob.store.failWrite = true;
	Equal(p.Accept(true), "error store", "a failed write");
	p.bob.store.failWrite = false;
	Require(StartsWith(p.Accept(true), "ok "), "replace with consent");
	Equal(p.bob.store.ReadKey("Net", "#reefcrypt"), Channel, "the new key");

	Pair q;
	Equal(q.ToBob(q.Offer()).substr(0, 12), "offered new ", "new");
	q.bob.store.Set("#reefcrypt", old);
	Equal(q.Accept(false), "error exists", "a key that appeared after the question");
	Equal(q.Accept(true), "error conflict", "also with replace");

	Pair r;
	r.bob.store.legacy.insert("Net #reefcrypt");
	Equal(r.ToBob(r.Offer()).substr(0, 15), "offered legacy ", "a channel with a Blowfish key");
}

void TestNewerOffer()
{
	Pair p;
	const auto first = p.Offer();
	const std::string newKey(64, '9');
	p.alice.store.Set("#reefcrypt", newKey);
	const auto second = p.Offer();
	Equal(p.ToBob(first), "offered new first " + Code(Channel) + " #reefcrypt", "first");
	Equal(p.ToBob(second), "offered new newer " + Code(newKey) + " #reefcrypt", "newer");
	Equal(p.bob->Pending("2", "Net", "Alice", "0"), "1", "the newer offer takes the place");
	Equal(p.Accept(true), "error changed", "the yes to the first question does not accept the second key");
	Require(p.bob.store.writes == 0, "nothing stored");
	Require(StartsWith(p.Accept(false, newKey), "ok "), "accept the newer one");

	// Two channels on servers that do not follow RFC 1459.
	Pair b;
	b.alice.store.keys["Net #a["] = b.alice.store.keys["Net #a{"] = Channel;
	b.ToBob(b.Offer("#a["));
	Equal(b.ToBob(b.Offer("#a{")), "offered new first " + Code(Channel) + " #a{", "another channel");
	Equal(b.bob->Pending("2", "Net", "Alice", "0"), "2", "both offers wait");
	Require(StartsWith(b.Accept(false, Channel, "#A["), "ok "), "accept one of them");
	Equal(b.bob->Pending("2", "Net", "Alice", "1"), "#a{", "the other one still waits");

	// The server delivers them in the other order.
	Pair q;
	const auto older = q.Offer();
	q.alice.store.Set("#reefcrypt", newKey);
	const auto newer = q.Offer();
	Require(StartsWith(q.ToBob(newer), "offered "), "the newer offer arrives first");
	Equal(q.ToBob(older), "error old", "an offer that was held back");
	Equal(q.bob->Pending("2", "Net", "Alice", "#reefcrypt"), "new " + Code(newKey) + " #reefcrypt", "the newer offer stays");

	Pair r;
	r.ToBob(r.Offer());
	Advance(5);
	Equal(r.ToBob(r.Offer()), "offered new again " + Code(Channel) + " #reefcrypt", "the same key again");
	Equal(r.bob->Pending("2", "Net", "Alice", "0"), "1", "still one offer");

	// Older by the clock, in another session of the contact.
	Pair s;
	const auto late = s.Offer();
	Advance(5);
	std::array<unsigned char, 16> session{};
	session[0] = 77;
	fish_aead::test::UsePeer(0);
	fish_aead::test::SetSender(ToKey(Private), session, 1);
	Require(StartsWith(s.ToBob(s.Offer()), "offered "), "after a restart of the contact");
	Equal(s.ToBob(late), "error old", "an offer from before the restart");
}

void TestIdentity()
{
	Pair p;
	auto frame = p.Offer();
	Require(StartsWith(p.ToBob(frame), "offered "), "offer");
	Equal(p.ToBob(frame), "error invalid", "a replay");
	Equal(p.ToBob(frame), "ignore", "the second report in a minute");

	Pair q;
	frame = q.Offer();
	auto altered = frame;
	altered[60] = altered[60] == 'A' ? 'B' : 'A';
	Equal(q.ToBob(altered), "error invalid", "altered");
	Equal(q.ToBob(frame, "Mallory"), "error none", "from a nick without a key");
	q.bob.store.Set("Mallory", std::string(64, '3'));
	Equal(q.ToBob(frame, "Mallory"), "error invalid", "from a nick with another key");
	Equal(q.bob->Receive("2", "Other", "Alice", frame), "error none", "on another network, where Alice has no key");
	Equal(q.alice->Receive("1", "Net", "Bob", frame), "error invalid", "our own offer comes back");
	Advance(61); // Few lines about strangers fit in a minute.
	for (const std::string text : { Marker, Marker + "abc", std::string("+FISH-AEAD1 abc"), std::string("hello") })
		Require(q.ToBob(text, "Bob" + std::to_string(text.size())).starts_with("error none"), "no key, no work");
	Require(StartsWith(q.ToBob(frame), "offered "), "the frame was not used up");

	// A message or a notice of the contact is not an offer.
	Pair r;
	for (const auto kind : { Kind::Message, Kind::Notice })
	{
		fish_aead::test::UsePeer(0);
		std::string other;
		Require(fish_aead::Seal(kind, ToKey(Private), "text", other), "seal");
		other = Marker + other.substr(other.find(' ') + 1);
		Require(!StartsWith(r.ToBob(other), "offered"), "another kind of frame");
	}
	Advance(61);
	Equal(r.ToBob(r.FromAlice(protocol::Encode(protocol::OfferType, ShareId, Bytes(1, 32), "Carol"))), "error channel", "a nick as channel");
	Equal(r.ToBob(r.FromAlice(std::string("\x02\x01", 2) + ShareId)), "error version", "a later format");
	Equal(r.ToBob(r.FromAlice("text")), "ignore", "text, reported with the one before");
	Require(r.bob.store.writes == 0 && r.bob->Pending("2", "Net", "Alice", "0") == "0", "nothing waits");

	// Age. The window is that of every other frame.
	Pair s;
	frame = s.Offer();
	Advance(601);
	Equal(s.ToBob(frame), "error invalid", "expired");
	frame = s.Offer();
	Advance(600);
	Require(StartsWith(s.ToBob(frame), "offered "), "just in time");

	// A restart forgets the frames that were received, so frames from before it are refused.
	frame = s.Offer();
	Advance(10);
	fish_aead::test::UsePeer(1);
	test::SetStart(s_now);
	Side restarted{ 1 };
	test::SetStart(VectorTime);
	restarted.store.Set("Alice", Private);
	Equal(restarted->Receive("2", "Net", "Alice", frame), "error old", "from before the start");
	frame = s.Offer();
	Require(StartsWith(restarted->Receive("2", "Net", "Alice", frame), "offered "), "after the start");
}

void TestTrust()
{
	// Every refusal of a sender is also one for sending.
	struct Case { const char* reason; void (*change)(MemoryStore&, const std::string&); };
	const Case cases[] = {
		{ "locked", [](MemoryStore& store, const std::string&) { store.canStore = false; } },
		{ "connection", [](MemoryStore& store, const std::string&) { store.canSend = false; } },
		{ "none", [](MemoryStore& store, const std::string& nick) { store.Set(nick, ""); } },
		{ "unreadable", [](MemoryStore& store, const std::string& nick) { store.Set(nick, "invalid"); } },
		{ "unverified", [](MemoryStore& store, const std::string& nick) { store.unverified.insert("Net " + fish_aead_kx::FoldNick(nick)); } },
		{ "reused", [](MemoryStore& store, const std::string&) { store.reused = true; } },
		{ "unconfirmed", [](MemoryStore& store, const std::string& nick) { store.unconfirmed.insert("Net " + fish_aead_kx::FoldNick(nick)); } },
		{ "unconfirmed Rob", [](MemoryStore& store, const std::string& nick) { store.unconfirmed.insert("Net " + fish_aead_kx::FoldNick(nick)); store.otherNick = "Rob"; } },
		{ "unverified Rob", [](MemoryStore& store, const std::string& nick) { store.unverified.insert("Net " + fish_aead_kx::FoldNick(nick)); store.otherNick = "Rob"; } },
	};
	for (const auto& test : cases)
	{
		Pair p;
		const auto frame = p.Offer();
		test.change(p.alice.store, "Bob");
		const std::string error = std::string("error ") + test.reason;
		Equal(p.alice->Check("Net", "Bob"), error, "check");
		Equal(p.alice->Offer("1", "Net", "Bob", "#reefcrypt", Code(Channel)), error, "offer");
		test.change(p.bob.store, "Alice");
		Equal(p.ToBob(frame), error, "receive");
		Equal(p.ToBob(p.FromAlice("x")), "ignore", "one line in a minute");
		Require(p.bob.store.writes == 0, "nothing stored");
	}
	// The same after the question. Whatever changed, the key is not stored.
	const char* const after[] = { "locked", "", "replaced", "unreadable", "unverified", "reused", "unconfirmed", "unconfirmed Rob", "unverified Rob" };
	for (std::size_t i = 0; i < std::size(after); ++i)
	{
		if (!*after[i])
			continue; // Accepting needs no connection.
		Pair p;
		p.ToBob(p.Offer());
		cases[i].change(p.bob.store, "Alice");
		Equal(p.Accept(true), std::string("error ") + after[i], "accept after a change");
		Require(p.bob.store.writes == 0, "nothing stored after a change");
	}
	Pair two;
	two.alice.store.otherNick = two.bob.store.otherNick = "Rob";
	Equal(two.ToBob(two.Offer()).substr(0, 8), "offered ", "a second nick that was confirmed is no obstacle");

	// blow.ini would use the key of another name.
	Pair lost;
	const auto sentBefore = lost.Offer();
	lost.alice.store.lost = lost.bob.store.lost = "#reefcrypt";
	Equal(lost.ToBob(sentBefore), "error channel", "receive for a name that the file cannot hold");
	Equal(lost.alice->Offer("1", "Net", "Bob", "#reefcrypt", Code(Channel)), "error channel", "offer");
	Equal(lost.alice->Rekey("1", "Net", "#reefcrypt", Code(Channel), 1), "error channel", "rekey");
	lost.bob.store.lost = "";
	Equal(lost.ToBob([&] { lost.alice.store.lost = ""; return lost.Offer(); }()).substr(0, 8), "offered ", "offer again");
	lost.bob.store.lost = "#reefcrypt";
	Equal(lost.Accept(true), "error channel", "another file since the question");
	Require(lost.bob.store.writes == 0 && lost.alice.store.writes == 0, "nothing is stored");
	lost.alice.store.lost = "Bob";
	Equal(lost.alice->Check("Net", "Bob"), "error none", "the key of another nick");

	Pair p;
	p.ToBob(p.Offer());
	p.bob.store.Set("Alice", std::string(64, '4'));
	Equal(p.Accept(true), "error replaced", "another private key since the question");
	Equal(p.Accept(true), "error none", "the offer is gone");

	Pair q;
	Equal(q.alice->Offer("1", "Net", "Bob", "#none", "419321591930"), "error nokey", "no channel key");
	Equal(q.alice->Offer("1", "Net", "Bob", "#reefcrypt", "419321591931"), "error changed", "the key is not the one that was shown");
	Equal(q.alice->Offer("1", "Net", "Bob", "Carol", "419321591930"), "error channel", "the key of a nick is not shared");
	Equal(q.alice->Offer("1", "Net", "#reefcrypt", "#reefcrypt", "419321591930"), "error invalid", "a channel is no recipient");
	q.alice.store.Set("#bad", "invalid");
	Equal(q.alice->Offer("1", "Net", "Bob", "#bad", "419321591930"), "error unreadable", "an unreadable channel key");
	const std::string longest = "#" + std::string(127, 'x'), nick(31, 'n');
	q.alice.store.Set(longest, Channel);
	q.alice.store.Set(nick, Private);
	const auto result = q.alice->Offer("1", "Net", nick, longest, Code(Channel));
	Require(StartsWith(result, "offer ") && std::string("NOTICE " + nick + " :").size() + result.size() - 6 + 2 + 128 <= 512, "the longest channel fits: " + result.substr(0, 20));
	const std::string longNick(200, 'n');
	q.alice.store.Set(longNick, Private);
	Equal(q.alice->Offer("1", "Net", longNick, longest, Code(Channel)), "error long", "a line that the server would cut");
}

void TestLimits()
{
	Pair p;
	for (int i = 0; i < 6; ++i)
		p.alice.store.Set("#c" + std::to_string(i), std::string(64, static_cast<char>('1' + i)));
	for (int i = 0; i < 4; ++i)
		Require(StartsWith(p.ToBob(p.Offer("#c" + std::to_string(i))), "offered "), "offers of one contact");
	Equal(p.ToBob(p.Offer("#c4")), "error full", "too many offers of one contact");
	Equal(p.ToBob(p.Offer("#c5")), "ignore", "reported once");
	Require(StartsWith(p.ToBob(p.Offer("#c0")), "offered new again "), "an offer that waits can be repeated");
	p.ToBob(p.Offer("#c0"));
	Equal(p.ToBob(p.Offer("#c0")), "error flood", "too many frames");
	Equal(p.ToBob(p.Offer("#c0")), "ignore", "the flood is reported once");
	Equal(p.bob->Pending("2", "Net", "Alice", "0"), "4", "offers that wait");
	Advance(61);
	Require(StartsWith(p.ToBob(p.Offer("#c0")), "offered "), "a minute later");
	Advance(540);
	Equal(p.bob->Pending("2", "Net", "Alice", "0"), "1", "offers expire after ten minutes");
	Advance(61);
	Equal(p.bob->Accept("2", "Net", "Alice", "#c0", Code(std::string(64, '1')), true), "error none", "an expired offer");

	// In total, with many contacts.
	Pair q;
	int offered = 0;
	for (int i = 0; i < 20; ++i)
	{
		const std::string nick = "nick" + std::to_string(i);
		const std::string key = std::string(62, 'a') + std::to_string(10 + i);
		q.bob.store.Set(nick, key);
		fish_aead::test::UsePeer(0);
		std::string frame;
		Require(fish_aead::Seal(Kind::KeyShare, ToKey(key), protocol::Encode(protocol::OfferType, ShareId, Bytes(1, 32), "#x"), frame), "seal");
		offered += StartsWith(q.ToBob(frame, nick), "offered ");
	}
	Require(offered == 16, "offers in total");
	int errors = 0;
	for (int i = 0; i < 100; ++i)
		errors += q.ToBob(Marker + "x", "stranger" + std::to_string(i)) != "ignore";
	Require(errors == 4, "lines about strangers");

	// Strangers do not hide what happens with contacts, nor do forged frames in their names.
	Pair s;
	for (int i = 0; i < 100; ++i)
		s.ToBob(Marker + "x", "stranger" + std::to_string(i));
	Equal(s.ToBob(Marker + "x"), "error invalid", "a contact after many strangers");
	for (int i = 0; i < 20; ++i)
	{
		s.bob.store.Set("known" + std::to_string(i), std::string(64, '7'));
		s.ToBob(Marker + "x", "known" + std::to_string(i));
	}
	s.bob.store.unverified.insert("Net alice");
	Equal(s.ToBob(s.Offer()), "error unverified", "an authentic frame after many forged ones");
	s.bob.store.canStore = false;
	Equal(s.ToBob(Marker + "x", "stranger"), "ignore", "a stranger while locked");

	// The limit belongs to the contact, whatever nick the server shows and on every connection.
	Pair t;
	for (int i = 0; i < 6; ++i)
	{
		const std::string nick = "alias" + std::to_string(i);
		t.bob.store.Set(nick, Private);
		t.alice.store.Set("#c" + std::to_string(i), std::string(64, static_cast<char>('1' + i)));
		const auto frame = t.Offer("#c" + std::to_string(i));
		const auto got = t.bob->Receive(std::to_string(i), "Net", nick, frame);
		Equal(got.substr(0, got.find(' ', 8)), i < 4 ? "offered new" : "error full", "offers under many nicks");
	}

	// The next call wipes what has expired, and the timer of the script knows when.
	Pair u;
	u.ToBob(u.Offer());
	Equal(u.bob->Unanswered("2"), "wait 600", "when the offer expires");
	Equal(u.bob->Unanswered("3"), "none", "nothing on another connection");
	Advance(600);
	Equal(u.bob->Unanswered("2"), "none", "wiped");
	Equal(u.alice->Unanswered("1"), "wait 30", "the sender waits a little longer");

	Pair r;
	int sent = 0;
	for (int i = 0; i < 70; ++i)
	{
		r.alice.store.Set("n" + std::to_string(i), Private);
		sent += StartsWith(r.alice->Offer("1", "Net", "n" + std::to_string(i), "#reefcrypt", Code(Channel)), "offer ");
	}
	Require(sent == 64, "sent offers that are remembered");
	r.alice.store.Set("#other", std::string(64, '6'));
	Equal(r.alice->Room("1", "Net", "#other", 1), "error full", "no room for another channel");
	Equal(r.alice->Rekey("1", "Net", "#other", Code(std::string(64, '6')), 1), "error full", "no new key without room for its offers");
	Require(r.alice.store.writes == 0, "the key is unchanged");
	Equal(r.alice->Room("2", "Net", "#other", 64), "ok", "another connection has its own room");
	Equal(r.alice->Room("1", "Net", "#ReefCrypt", 64), "ok", "offers of the old key make room");
	Equal(r.alice->Room("1", "Net", "#reefcrypt", 65), "error full", "too many");
	Equal(r.alice->Room("1", "Net", "#reefcrypt", 0), "error full", "nobody");
	const auto rekeyed = r.alice->Rekey("1", "Net", "#reefcrypt", Code(Channel), 64);
	Require(StartsWith(rekeyed, "ok "), "rekey with 64 old offers");
	for (int i = 0; i < 64; ++i)
		Require(StartsWith(r.alice->Offer("1", "Net", "n" + std::to_string(i), "#reefcrypt", LastWord(rekeyed)), "offer "), "every offer of the new key");
}

void TestNicksAndAnswers()
{
	Pair p;
	Equal(p.alice->Unanswered("1"), "none", "nothing was sent");
	const auto frame = p.Offer();
	Equal(p.alice->Unanswered("1"), "wait 630", "waiting");
	Equal(p.alice->Unanswered("2"), "none", "on another connection");
	p.ToBob(frame);
	Equal(p.bob->Nick("2", "Net", "Alice", "alice"), "ok", "only the case changes");
	Equal(p.bob->Nick("3", "Net", "Alice", "Eve"), "ok", "on another connection");
	Equal(p.bob->Nick("2", "Net", "Alice", "Eve"), "dropped 1", "the offer does not follow a nick");
	p.bob.store.Set("Eve", Private);
	Equal(p.bob->Accept("2", "Net", "Eve", "#reefcrypt", Code(Channel), true), "error none", "under the new nick");
	Equal(p.Accept(), "error none", "under the old nick");

	// An answer counts after a nick change of the contact.
	p.ToBob(p.Offer());
	const auto accepted = p.Accept();
	p.alice->Nick("1", "Net", "Bob", "Robert");
	p.alice.store.Set("Robert", Private);
	p.alice.store.unverified.insert("Net robert"); // A nick change does not copy the mark.
	Equal(p.alice->Receive("1", "Net", "Robert", accepted.substr(3)), "accepted #reefcrypt Bob", "accepted under a new nick");
	Equal(p.alice->Unanswered("1"), "none", "answered");
	// Without a visible nick change too, and for the other answer.
	p.bob.store.Set("#reefcrypt", std::string(64, 'f'));
	p.ToBob(p.Offer());
	const auto declined = p.bob->Decline("2", "Net", "Alice", "#reefcrypt");
	Equal(p.alice->Receive("1", "Net", "Robert", declined.substr(3)), "declined #reefcrypt Bob", "declined under another nick");
	for (const char* name : {"Bob", "[b]{o}|^b", "bob/relay", "-b", "1"})
		Require(ValidNick(name), std::string("a nick: ") + name);
	for (const char* name : {"", "#c", "&c", "+c", "!c", "@#ops", "@ops", "~#c", "%#c", "a b", "a,b", "a:b", "a*", "$a"})
		Require(!ValidNick(name), std::string("not a nick: ") + name);

	p.Offer();
	Advance(631);
	Equal(p.alice->Unanswered("1"), "late Bob #reefcrypt", "no answer");
	Equal(p.alice->Unanswered("1"), "none", "reported once");

	// Who has the key.
	Equal(p.alice->Left("Net", "Carol", "#reefcrypt"), "0", "somebody else leaves");
	Equal(p.alice->Left("Net", "Bob", "#other"), "0", "another channel");
	Equal(p.alice->Left("Other", "Bob", "#reefcrypt"), "0", "another network");
	Equal(p.alice->Left("Net", "bob", "#ReefCrypt"), "1", "Bob leaves");
	Equal(p.alice->Left("Net", "Bob", "#reefcrypt"), "0", "reminded once");
	Equal(p.alice->Left("Net", "Robert", "#reefcrypt"), "1", "a contact with a new nick");
	p.Offer();
	p.alice->Reset("1");
	Equal(p.alice->Unanswered("1"), "none", "a disconnect forgets sent offers");
	const auto rekeyed = p.alice->Rekey("1", "Net", "#reefcrypt", Code(Channel), 1);
	Require(StartsWith(rekeyed, "ok "), "rekey: " + rekeyed);
	Equal(p.alice->Left("Net", "Bob", "#reefcrypt"), "0", "Bob does not have the new key");

	Pair q;
	q.ToBob(q.Offer());
	q.bob->Reset("3");
	Equal(q.bob->Pending("2", "Net", "Alice", "0"), "1", "another connection was closed");
	q.bob->Reset("2");
	Equal(q.Accept(), "error none", "the connection was closed");
	q.ToBob(q.Offer());
	q.bob->ResetAll();
	Equal(q.Accept(), "error none", "everything was forgotten");
}

void TestRekey()
{
	Pair p;
	Equal(p.alice->Rekey("1", "Net", "#reefcrypt", "none", 1), "error changed", "rekey: there is a key");
	Equal(p.alice->Rekey("1", "Net", "#new", Code(Channel), 1), "error changed", "rekey: there is no key");
	Equal(p.alice->Rekey("1", "Net", "Bob", Code(Private), 1), "error channel", "rekey a nick");
	p.alice.store.changeBeforeWrite = std::string(64, 'f');
	Equal(p.alice->Rekey("1", "Net", "#reefcrypt", Code(Channel), 1), "error changed", "another mIRC was faster");
	p.alice.store.canStore = false;
	Equal(p.alice->Rekey("1", "Net", "#reefcrypt", Code(std::string(64, 'f')), 1), "error locked", "locked");
	p.alice.store.canStore = true;
	p.alice.store.canSend = false;
	Equal(p.alice->Rekey("1", "Net", "#reefcrypt", Code(std::string(64, 'f')), 1), "error connection", "no encryption");
	p.alice.store.canSend = true;
	Require(p.alice.store.writes == 0, "nothing was stored");
	const auto result = p.alice->Rekey("1", "Net", "#new", "none", 1);
	Equal(result, "ok " + Code(p.alice.store.ReadKey("Net", "#new")), "a first key");
	const auto again = p.alice->Rekey("1", "Net", "#new", LastWord(result), 1);
	Require(StartsWith(again, "ok ") && again != result, "another key");
	Require(StartsWith(p.ToBob(p.Offer("#new")), "offered new first " + LastWord(again) + " #new"), "the new key is offered");
}
}

int main(int argc, char** argv)
{
	if (argc < 2 || !OSSL_PROVIDER_load(nullptr, "default") || !OSSL_PROVIDER_load(nullptr, argv[1]))
		return 1;
	test::SetStart(VectorTime);
	TestVectors();
	TestParser();
	TestConsent();
	TestReplace();
	TestNewerOffer();
	TestIdentity();
	TestTrust();
	TestLimits();
	TestNicksAndAnswers();
	TestRekey();
	std::cout << "Key sharing tests passed (" << s_checks << " checks).\n";
	return 0;
}
