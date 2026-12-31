// Unit tests for the FiSH-AEAD-KX1 and KX2 key exchanges (docs/fish-aead-keyx-v1.md and v2).
// Built by tests/test-aead-keyx.ps1 with FISH_AEAD_KX_TEST, which enables the RNG and clock hooks.
#include "aead_keyx.h"
#include "fish-internal.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

using namespace fish_aead_kx;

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

template <std::size_t N>
std::array<unsigned char, N> Hex(const char* hex)
{
	std::array<unsigned char, N> bytes{};
	std::size_t length = 0;
	if (OPENSSL_hexstr2buf_ex(bytes.data(), bytes.size(), &length, hex, '\0') != 1 || length != N)
	{
		std::cerr << "Invalid hexadecimal test fixture " << hex << '\n';
		std::exit(2);
	}
	return bytes;
}

std::string ToHex(const unsigned char* data, std::size_t size)
{
	static const char digits[] = "0123456789abcdef";
	std::string hex;
	for (std::size_t i = 0; i < size; ++i)
	{
		hex += digits[data[i] >> 4];
		hex += digits[data[i] & 15];
	}
	return hex;
}

template <std::size_t N>
std::string ToHex(const std::array<unsigned char, N>& bytes)
{
	return ToHex(bytes.data(), N);
}

// ---------------------------------------------------------------- specification vectors

const char* const InitiatorPrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const char* const ResponderPrivate = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const char* const InitiatorPublic = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const char* const ResponderPublic = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const char* const SidHex = "000102030405060708090a0b0c0d0e0f";
const char* const CommitHex = "3a1d74db1619c7cf1b8a5ccd9e22267e4c90189e14c6198ed530411854d51399";
const char* const InitBody = "0101000102030405060708090a0b0c0d0e0f3a1d74db1619c7cf1b8a5ccd9e22267e4c90189e14c6198ed530411854d51399";
const char* const ReplyBody = "0102000102030405060708090a0b0c0d0e0fde9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const char* const SharedHex = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
const char* const TranscriptHex = "00183441d8b0cd6a75747ae3162624a82aadfe65ecfe5364403e87f7153bc3c9";
const char* const PrkHex = "ffa12491ba2dcd3b6d8aa738ae655b7beae71e40b089a1dc5dcb5b4f033bed1c";
const char* const KeyHex = "e189247eb15d06a5fa25b7179c0f9a182d7737f0675e54147b50adc00d7e0965";
const char* const InitiatorKeyHex = "8263a6944e8c493818bf1acd49fd9e3b18a758e8d33227f3c018952df58c9adc";
const char* const ResponderKeyHex = "6106a78e227a3728656a38492d96d3cfd215e87d13ed40900f5c203a9aaa9f52";
const char* const InitiatorMacHex = "b3e2254bd3e06917d279a3a5c07a75ee";
const char* const ResponderMacHex = "e5090011b5f3500366e736c528eeff36";
const char* const RefHex = "f9a3fde090dd3ac0";
const char* const RevealBody = "0103000102030405060708090a0b0c0d0e0ff9a3fde090dd3ac08520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6ab3e2254bd3e06917d279a3a5c07a75ee";
const char* const ConfirmBody = "0104000102030405060708090a0b0c0d0e0fe5090011b5f3500366e736c528eeff36";
const char* const AbortBody = "0105000102030405060708090a0b0c0d0e0f03";
const std::string WireInit = "DHAEAD1_INIT AQEAAQIDBAUGBwgJCgsMDQ4POh102xYZx88bilzNniImfkyQGJ4UxhmO1TBBGFTVE5k";
const std::string WireReply = "DHAEAD1_REPLY AQIAAQIDBAUGBwgJCgsMDQ4P3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08";
const std::string WireReveal = "DHAEAD1_REVEAL AQMAAQIDBAUGBwgJCgsMDQ4P-aP94JDdOsCFIPAJiTCnVHSLfdy0PvdaDb86DSY4GvTrpKmOqptOarPiJUvT4GkX0nmjpcB6de4";
const std::string WireConfirm = "DHAEAD1_CONFIRM AQQAAQIDBAUGBwgJCgsMDQ4P5QkAEbXzUANm5zbFKO7_Ng";
const std::string WireAbort = "DHAEAD1_ABORT AQUAAQIDBAUGBwgJCgsMDQ4PAw";
const std::string Code = "850382085019";

// RFC 7748 low-order points, and the non-canonical encodings p - 1, p and p + 1 below 2^255.
// Encodings with bit 255 set are not listed: X25519 clears that bit (RFC 7748 section 5), so
// they name other, ordinary points.
const char* const LowOrder[] = {
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
};

void CheckVectors()
{
	const auto xi = Hex<32>(InitiatorPrivate), xr = Hex<32>(ResponderPrivate);
	Bytes32 pi{}, pr{};
	Require(protocol::PublicKey(xi, pi) && ToHex(pi) == InitiatorPublic, "X_I");
	Require(protocol::PublicKey(xr, pr) && ToHex(pr) == ResponderPublic, "X_R");
	const auto sid = Hex<16>(SidHex);
	Bytes32 commit{};
	Require(protocol::Commitment(sid, pi, commit) && ToHex(commit) == CommitHex, "commit");
	Bytes32 s1{}, s2{};
	Require(protocol::SharedSecret(xi, pr, s1) && ToHex(s1) == SharedHex, "s from the initiator");
	Require(protocol::SharedSecret(xr, pi, s2) && s1 == s2, "s from the responder");
	const auto init = Hex<50>(InitBody), reply = Hex<50>(ReplyBody);
	Bytes32 th{};
	Require(protocol::TranscriptHash(init.data(), reply.data(), pi, th) && ToHex(th) == TranscriptHex, "TH");
	Bytes32 prk{}, k{}, ki{}, kr{};
	Require(protocol::Schedule(s1, th, prk, k, ki, kr), "key schedule");
	Require(ToHex(prk) == PrkHex, "PRK");
	Require(ToHex(k) == KeyHex, "K");
	Require(ToHex(ki) == InitiatorKeyHex, "k_I");
	Require(ToHex(kr) == ResponderKeyHex, "k_R");
	std::array<unsigned char, 16> macI{}, macR{};
	Require(protocol::Mac16(ki, th.data(), th.size(), macI) && ToHex(macI) == InitiatorMacHex, "mac_I");
	std::array<unsigned char, 48> macInput{};
	std::copy(th.begin(), th.end(), macInput.begin());
	std::copy(macI.begin(), macI.end(), macInput.begin() + 32);
	Require(protocol::Mac16(kr, macInput.data(), macInput.size(), macR) && ToHex(macR) == ResponderMacHex, "mac_R");
	Require(protocol::Encode(protocol::Init, init.data(), init.size()) == WireInit, "INIT text");
	Require(protocol::Encode(protocol::Reply, reply.data(), reply.size()) == WireReply, "REPLY text");
	const auto reveal = Hex<74>(RevealBody);
	Require(ToHex(reveal.data() + 18, 8) == RefHex, "ref inside REVEAL");
	Require(protocol::Encode(protocol::Reveal, reveal.data(), reveal.size()) == WireReveal, "REVEAL text");
	const auto confirm = Hex<34>(ConfirmBody);
	Require(protocol::Encode(protocol::Confirm, confirm.data(), confirm.size()) == WireConfirm, "CONFIRM text");
	const auto abort = Hex<19>(AbortBody);
	Require(protocol::Encode(protocol::Abort, abort.data(), abort.size()) == WireAbort, "ABORT text");

	std::array<unsigned char, 8> code{};
	Require(protocol::CodeBytes(k, code) && ToHex(code) == "3c19e3ad5a963b9b", "SAS bytes of K");
	std::string digits;
	Require(VerificationCode(KeyHex, digits) && digits == Code, "SAS of K");
	const char* const ReferenceKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
	Require(protocol::CodeBytes(Hex<32>(ReferenceKey), code) && ToHex(code) == "40bc7211cdcf931a", "SAS bytes of the AEAD v1 key");
	Require(VerificationCode(ReferenceKey, digits) && digits == "734841934618", "SAS of the AEAD v1 key");
	Require(VerificationCode("E189247EB15D06A5FA25B7179C0F9A182D7737F0675E54147B50ADC00D7E0965", digits) && digits == Code,
		"SAS ignores hexadecimal case");
	Require(!VerificationCode("e189", digits), "SAS rejects a short key");

	// Parse round trip of every vector.
	for (const auto* wire : {&WireInit, &WireReply, &WireReveal, &WireConfirm, &WireAbort})
	{
		protocol::Type type;
		std::string body;
		Require(protocol::Parse(*wire, type, body), "parse " + *wire);
		Require(protocol::Encode(type, reinterpret_cast<const unsigned char*>(body.data()), body.size()) == *wire,
			"re-encode " + *wire);
	}

	// Every low-order input gives an all-zero secret and is refused, with either private key.
	for (const auto* point : LowOrder)
	{
		Bytes32 secret{};
		Require(!protocol::SharedSecret(xi, Hex<32>(point), secret), std::string("low-order point refused: ") + point);
		Require(!protocol::SharedSecret(xr, Hex<32>(point), secret), std::string("low-order point refused (R): ") + point);
	}
	std::cout << "test vectors: ok\n";
}

// ---------------------------------------------------------------- simulated peers

class FakeStore : public KeyStore
{
public:
	std::map<std::string, std::string> aead;
	std::set<std::string> legacy, elsewhere;
	int installs = 0;
	bool readFails = false;

	static std::string Id(const std::string& network, const std::string& nick)
	{
		return network + ":" + FoldNick(nick);
	}

	bool ReadAeadKeyState(const std::string& network, const std::string& nick, KeyState& state) override
	{
		if (readFails)
			return false;
		const auto found = aead.find(Id(network, nick));
		return StateOfStoredValue(found == aead.end() ? std::string() : found->second, state);
	}

	bool HasLegacyKey(const std::string& legacyNetwork, const std::string& nick) override
	{
		return legacy.contains(Id(legacyNetwork, nick));
	}

	bool HasKeyElsewhere(const std::string& nick) override
	{
		return elsewhere.contains(FoldNick(nick));
	}

	bool InstallAeadKey(const std::string& network, const std::string& nick, const std::string& hex) override
	{
		++installs;
		aead[Id(network, nick)] = hex;
		return true;
	}

	std::string Key(const std::string& nick, const std::string& network = "Net") const
	{
		const auto found = aead.find(Id(network, nick));
		return found == aead.end() ? std::string() : found->second;
	}
};

struct Peer
{
	std::string nick;
	FakeStore store;
	Engine engine{store};
	Config config;

	explicit Peer(std::string a_nick) : nick(std::move(a_nick)) {}

	Result Start(const Peer& other, bool replace = false)
	{
		return engine.Start("1", "Net", other.nick, replace, config);
	}

	Result Receive(const Peer& from, const std::string& text)
	{
		return engine.Receive("1", "Net", "Net", from.nick, text, config);
	}
};

std::uint64_t s_clock = 1000000;

void Tick(std::uint64_t milliseconds)
{
	s_clock += milliseconds;
	test::SetClock(s_clock);
}

void QueueVectorExchange()
{
	test::QueuePrivateKey(Hex<32>(InitiatorPrivate));
	test::QueueSid(Hex<16>(SidHex));
	// The responder's key pair is generated when it answers.
	test::QueuePrivateKey(Hex<32>(ResponderPrivate));
}

void Expect(const Result& result, const std::string& event, const std::string& what)
{
	Require(result.event == event, what + ": expected " + event + ", got " + result.Format());
}

// One complete exchange: returns false if any step deviates.
void FullExchange(Peer& alice, Peer& bob, const std::string& label)
{
	const auto init = alice.Start(bob, true);
	Expect(init, "send", label + " start");
	const auto reply = bob.Receive(alice, init.text);
	Require(reply.event == "reply" || reply.event == "ask", label + " INIT answered: " + reply.Format());
	auto replyText = reply.text;
	if (reply.event == "ask")
	{
		const auto accepted = bob.engine.Accept("1", alice.nick);
		Expect(accepted, "send", label + " accept");
		replyText = accepted.text;
	}
	const auto reveal = alice.Receive(bob, replyText);
	Expect(reveal, "reveal", label + " REPLY");
	const auto confirm = bob.Receive(alice, reveal.text);
	Expect(confirm, "installed", label + " REVEAL");
	const auto done = alice.Receive(bob, confirm.text);
	Expect(done, "installed", label + " CONFIRM");
	Require(confirm.detail == done.detail, label + " both sides show the same code");
	Require(alice.store.Key(bob.nick) == bob.store.Key(alice.nick) && alice.store.Key(bob.nick).size() == 64,
		label + " both sides installed the same key");
	Require(alice.engine.Running() == 0 && bob.engine.Running() == 0, label + " no exchange left running");
}

void CheckVectorExchange()
{
	Peer alice("Alice"), bob("Bob");
	QueueVectorExchange();
	const auto init = alice.Start(bob);
	Require(init.Format() == "send - " + WireInit, "start sends the INIT vector: " + init.Format());
	Require(alice.engine.Status("1", "bob") == "wait_reply", "initiator waits for REPLY");
	const auto reply = bob.Receive(alice, WireInit);
	Require(reply.Format() == "reply auto " + WireReply, "responder answers automatically with the REPLY vector: " + reply.Format());
	Require(bob.engine.Status("1", "ALICE") == "wait_reveal", "responder waits for REVEAL");
	const auto reveal = alice.Receive(bob, WireReply);
	Require(reveal.Format() == "reveal - " + WireReveal, "REVEAL vector: " + reveal.Format());
	Require(alice.engine.Status("1", "Bob") == "wait_confirm", "initiator waits for CONFIRM");
	const auto confirm = bob.Receive(alice, WireReveal);
	Require(confirm.Format() == "installed " + Code + " " + WireConfirm, "responder installs and confirms: " + confirm.Format());
	Require(bob.store.Key("Alice") == KeyHex, "responder stored K");
	Require(alice.store.Key("Bob").empty(), "initiator has not installed before CONFIRM");
	const auto done = alice.Receive(bob, WireConfirm);
	Require(done.Format() == "installed " + Code, "initiator installs: " + done.Format());
	Require(alice.store.Key("Bob") == KeyHex, "initiator stored K");
	for (const auto& result : {init, reply, reveal, confirm, done})
	{
		const auto text = result.Format();
		Require(text.find(KeyHex) == std::string::npos && text.find(SharedHex) == std::string::npos
			&& text.find(InitiatorPrivate) == std::string::npos, "no key material in an engine result");
	}

	// Replays after completion are ignored, also within the 600-second window.
	Expect(bob.Receive(alice, WireInit), "ignore", "replayed INIT after completion");
	Expect(bob.Receive(alice, WireReveal), "ignore", "replayed REVEAL after completion");
	Expect(alice.Receive(bob, WireReply), "ignore", "replayed REPLY after completion");
	Expect(alice.Receive(bob, WireConfirm), "ignore", "replayed CONFIRM after completion");
	Expect(alice.Receive(bob, WireAbort), "ignore", "ABORT for a completed exchange (initiator)");
	// A forged ABORT soon after the responder installed is reported, the key is kept.
	const auto late = bob.Receive(alice, WireAbort);
	Require(late.Format() == "peer_abort_installed confirmation_failed", "ABORT after install: " + late.Format());
	Require(bob.store.Key("Alice") == KeyHex, "ABORT never removes a key");
	Tick(AbortAfterInstallSeconds * 1000ull);
	Expect(bob.Receive(alice, WireAbort), "ignore", "ABORT long after install");
	std::cout << "vector exchange: ok\n";
}

// Run INIT and REPLY with the vector keys, then return the peers ready for REVEAL.
void VectorUpToReveal(Peer& alice, Peer& bob)
{
	QueueVectorExchange();
	Expect(alice.Start(bob), "send", "start");
	Expect(bob.Receive(alice, WireInit), "reply", "INIT");
}

std::string Body(const char* hex)
{
	std::string body(std::strlen(hex) / 2, '\0');
	std::size_t length = 0;
	OPENSSL_hexstr2buf_ex(reinterpret_cast<unsigned char*>(body.data()), body.size(), &length, hex, '\0');
	return body;
}

std::string Wire(protocol::Type type, const std::string& body)
{
	return protocol::Encode(type, reinterpret_cast<const unsigned char*>(body.data()), body.size());
}

std::string Flip(std::string body, std::size_t index)
{
	body[index] = static_cast<char>(body[index] ^ 1);
	return body;
}

void CheckTampering()
{
	// Commitment in INIT: the REVEAL no longer matches it.
	{
		Peer alice("Alice"), bob("Bob");
		QueueVectorExchange();
		Expect(alice.Start(bob), "send", "start");
		Expect(bob.Receive(alice, Wire(protocol::Init, Flip(Body(InitBody), 20))), "reply", "tampered INIT is answered");
		const auto reveal = alice.Receive(bob, WireReply);
		Expect(reveal, "reveal", "REPLY");
		const auto failed = bob.Receive(alice, reveal.text);
		Require(failed.event == "failed" && failed.detail == "confirmation_failed", "commitment mismatch: " + failed.Format());
		Require(failed.text.starts_with("DHAEAD1_ABORT "), "commitment mismatch sends ABORT");
		Require(bob.store.installs == 0, "nothing installed after a commitment mismatch");
		const auto reported = alice.Receive(bob, failed.text);
		Require(reported.Format() == "peer_abort confirmation_failed", "initiator reports the ABORT: " + reported.Format());
		Require(alice.store.installs == 0 && alice.engine.Running() == 0, "initiator installed nothing");
	}
	// X_R in REPLY: different keys, mac_I fails at the responder.
	{
		Peer alice("Alice"), bob("Bob");
		VectorUpToReveal(alice, bob);
		const auto reveal = alice.Receive(bob, Wire(protocol::Reply, Flip(Body(ReplyBody), 30)));
		Expect(reveal, "reveal", "tampered REPLY");
		const auto failed = bob.Receive(alice, reveal.text);
		// The REVEAL's ref describes the tampered REPLY, so it looks like another client's answer.
		Require(failed.event == "other_client", "tampered REPLY: " + failed.Format());
		Require(bob.store.installs == 0, "nothing installed after a tampered REPLY");
	}
	// Individual fields of REVEAL.
	struct Case { std::size_t index; const char* event; const char* detail; const char* what; };
	const Case reveals[] = {
		{18, "other_client", "-", "ref"},
		{30, "failed", "confirmation_failed", "X_I (commitment mismatch)"},
		{60, "failed", "confirmation_failed", "mac_I"},
		{5, "ignore", "-", "sid"},
	};
	for (const auto& test : reveals)
	{
		Peer alice("Alice"), bob("Bob");
		VectorUpToReveal(alice, bob);
		const auto result = bob.Receive(alice, Wire(protocol::Reveal, Flip(Body(RevealBody), test.index)));
		Require(result.event == test.event && result.detail == test.detail,
			std::string("flipped ") + test.what + " in REVEAL: " + result.Format());
		Require(bob.store.installs == 0, std::string("nothing installed after flipping ") + test.what);
		Require(result.text.empty() || result.text.starts_with("DHAEAD1_ABORT "), "only ABORT is sent on failure");
	}
	// A flipped type byte is malformed.
	{
		Peer alice("Alice"), bob("Bob");
		VectorUpToReveal(alice, bob);
		Expect(bob.Receive(alice, Wire(protocol::Reveal, Flip(Body(RevealBody), 1))), "invalid", "flipped type in REVEAL");
		Require(bob.engine.Status("1", "Alice") == "wait_reveal", "a malformed message does not end the exchange");
	}
	// mac_R and sid in CONFIRM.
	{
		Peer alice("Alice"), bob("Bob");
		VectorUpToReveal(alice, bob);
		Expect(alice.Receive(bob, WireReply), "reveal", "REPLY");
		Expect(alice.Receive(bob, Wire(protocol::Confirm, Flip(Body(ConfirmBody), 5))), "ignore", "flipped sid in CONFIRM");
		const auto failed = alice.Receive(bob, Wire(protocol::Confirm, Flip(Body(ConfirmBody), 25)));
		Require(failed.event == "failed" && failed.detail == "confirmation_failed", "flipped mac_R: " + failed.Format());
		Require(failed.text.starts_with("DHAEAD1_ABORT "), "flipped mac_R sends ABORT");
		Require(alice.store.installs == 0, "initiator installed nothing after a bad mac_R");
	}
	// Flipped sid and type in REPLY and INIT.
	{
		Peer alice("Alice"), bob("Bob");
		QueueVectorExchange();
		Expect(alice.Start(bob), "send", "start");
		Expect(alice.Receive(bob, Wire(protocol::Reply, Flip(Body(ReplyBody), 3))), "ignore", "flipped sid in REPLY");
		Expect(alice.Receive(bob, Wire(protocol::Reply, Flip(Body(ReplyBody), 1))), "invalid", "flipped type in REPLY");
		Expect(alice.Receive(bob, WireReply), "reveal", "the genuine REPLY still works");
	}
	std::cout << "tampering: ok\n";
}

void CheckLowOrderAndReflection()
{
	// A REPLY with a low-order X_R, or with the initiator's own key.
	for (const auto* point : LowOrder)
	{
		Peer alice("Alice"), bob("Bob");
		QueueVectorExchange();
		Expect(alice.Start(bob), "send", "start");
		auto body = Body(ReplyBody);
		const auto x = Hex<32>(point);
		std::copy(x.begin(), x.end(), body.begin() + 18);
		const auto failed = alice.Receive(bob, Wire(protocol::Reply, body));
		Require(failed.event == "failed" && failed.detail == "confirmation_failed", std::string("low-order X_R ") + point);
		Require(alice.store.installs == 0 && alice.engine.Running() == 0, "nothing installed for a low-order X_R");
	}
	{
		Peer alice("Alice"), bob("Bob");
		QueueVectorExchange();
		Expect(alice.Start(bob), "send", "start");
		auto body = Body(ReplyBody);
		const auto x = Hex<32>(InitiatorPublic);
		std::copy(x.begin(), x.end(), body.begin() + 18);
		Expect(alice.Receive(bob, Wire(protocol::Reply, body)), "failed", "X_R equal to X_I");
	}
	// A malicious initiator commits to a low-order X_I and reveals it.
	for (const auto* point : LowOrder)
	{
		Peer bob("Bob"), mallory("Mallory");
		const auto sid = Hex<16>("101112131415161718191a1b1c1d1e1f");
		const auto x = Hex<32>(point);
		Bytes32 commit{};
		Require(protocol::Commitment(sid, x, commit), "commitment");
		std::string init(50, '\0');
		init[0] = 1; init[1] = protocol::Init;
		std::copy(sid.begin(), sid.end(), init.begin() + 2);
		std::copy(commit.begin(), commit.end(), init.begin() + 18);
		const auto reply = bob.Receive(mallory, Wire(protocol::Init, init));
		Expect(reply, "reply", "INIT with a low-order commitment");
		protocol::Type type;
		std::string replyBody;
		Require(protocol::Parse(reply.text, type, replyBody), "parse REPLY");
		Bytes32 ref{};
		std::string reveal(74, '\0');
		reveal[0] = 1; reveal[1] = protocol::Reveal;
		std::copy(sid.begin(), sid.end(), reveal.begin() + 2);
		// ref = first 8 bytes of SHA-256(REPLY).
		unsigned char digest[32];
		std::size_t length = 0;
		EVP_Q_digest(nullptr, "SHA256", nullptr, replyBody.data(), replyBody.size(), digest, &length);
		std::copy_n(digest, 8, reveal.begin() + 18);
		std::copy(x.begin(), x.end(), reveal.begin() + 26);
		const auto failed = bob.Receive(mallory, Wire(protocol::Reveal, reveal));
		Require(failed.event == "failed" && failed.detail == "confirmation_failed", std::string("low-order X_I ") + point + ": " + failed.Format());
		Require(bob.store.installs == 0, "nothing installed for a low-order X_I");
		(void)ref;
	}
	// Our own INIT reflected back is ignored, and a reflected REPLY or REVEAL does nothing.
	{
		Peer alice("Alice"), bob("Bob");
		QueueVectorExchange();
		const auto init = alice.Start(bob);
		Expect(alice.Receive(bob, init.text), "ignore", "reflected INIT");
		Require(alice.engine.Status("1", "Bob") == "wait_reply", "reflection keeps the exchange");
		const auto reply = bob.Receive(alice, init.text);
		Expect(bob.Receive(alice, reply.text), "ignore", "reflected REPLY");
		const auto reveal = alice.Receive(bob, reply.text);
		Expect(alice.Receive(bob, reveal.text), "ignore", "reflected REVEAL");
		const auto confirm = bob.Receive(alice, reveal.text);
		Expect(bob.Receive(alice, confirm.text), "ignore", "reflected CONFIRM");
		Expect(alice.Receive(bob, confirm.text), "installed", "genuine CONFIRM");
	}
	std::cout << "low-order points and reflection: ok\n";
}

void CheckParsing()
{
	Peer alice("Alice"), bob("Bob");
	const std::string valid[] = {WireInit, WireReply, WireReveal, WireConfirm, WireAbort};
	const protocol::Type types[] = {protocol::Init, protocol::Reply, protocol::Reveal, protocol::Confirm, protocol::Abort};
	const char* bodies[] = {InitBody, ReplyBody, RevealBody, ConfirmBody, AbortBody};
	std::vector<std::string> bad;
	for (std::size_t i = 0; i < 5; ++i)
	{
		const auto body = Body(bodies[i]);
		bad.push_back(Wire(types[i], body + "x"));          // one byte too long
		bad.push_back(Wire(types[i], body.substr(0, body.size() - 1)));  // one byte too short
		const auto token = valid[i].substr(0, valid[i].find(' '));
		std::string lower = token;
		for (auto& c : lower)
			c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
		bad.push_back(lower + valid[i].substr(token.size()));
		bad.push_back(token + "  " + valid[i].substr(token.size() + 1));  // two spaces
		bad.push_back(valid[i] + " x");                                  // trailing text
		bad.push_back(valid[i] + " ");
		bad.push_back(" " + valid[i]);
		bad.push_back(valid[i] + "=");                                   // padding
		bad.push_back(token);
		bad.push_back(token + " ");
	}
	// Non-canonical final characters: the 50-byte bodies leave 4 unused bits, the others 2 or 4.
	for (const auto& wire : valid)
	{
		std::string text = wire;
		char& last = text.back();
		const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
		last = alphabet[alphabet.find(last) + 1];
		bad.push_back(text);
	}
	// + and / instead of - and _.
	bad.push_back("DHAEAD1_REPLY AQIAAQIDBAUGBwgJCgsMDQ4P3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08");
	bad.push_back("DHAEAD1_CONFIRM AQQAAQIDBAUGBwgJCgsMDQ4P5QkAEbXzUANm5zbFKO7/Ng");
	bad.push_back("DHAEAD1_UNKNOWN AQUAAQIDBAUGBwgJCgsMDQ4PAw");
	bad.push_back("DHAEAD1_INIT\tAQEAAQIDBAUGBwgJCgsMDQ4POh102xYZx88bilzNniImfkyQGJ4UxhmO1TBBGFTVE5k");
	bad.push_back(WireInit.substr(0, 12) + " " + std::string(129 - 13, 'A'));  // 129 bytes
	bad.push_back(WireAbort.substr(0, WireAbort.size() - 2));  // truncated
	for (const auto& text : bad)
	{
		protocol::Type type;
		std::string body;
		const bool parsed = protocol::Parse(text, type, body);
		const bool wrongLength = parsed && body.size() != (type == protocol::Init || type == protocol::Reply ? 50u
			: type == protocol::Reveal ? 74u : type == protocol::Confirm ? 34u : 19u);
		Require(!parsed || wrongLength, "rejected: [" + text + "]");
	}
	Require(WireReveal.size() == 114, "REVEAL is the longest message");
	protocol::Type type;
	std::string body;
	Require(protocol::Parse(WireInit.substr(0, 13) + std::string(115, 'A'), type, body), "128 bytes are accepted by the parser");

	// Through the engine: one "invalid" line per peer per minute, then silence.
	Expect(bob.Receive(alice, bad.front()), "invalid", "first malformed message");
	Expect(bob.Receive(alice, bad.back()), "ignore", "second malformed message within a minute");
	Expect(alice.Receive(bob, bad.front()), "invalid", "another peer is reported separately");
	Tick(60000);
	Expect(bob.Receive(alice, bad.front()), "invalid", "a minute later");
	Require(bob.engine.Running() == 0 && bob.store.installs == 0, "malformed messages start nothing");

	// Version 0x02: an INIT gets ABORT unsupported_version, other types are ignored.
	auto v2 = Body(InitBody);
	v2[0] = 2;
	const auto unsupported = bob.Receive(alice, Wire(protocol::Init, v2));
	Require(unsupported.event == "unsupported" && unsupported.text == "DHAEAD1_ABORT AQUAAQIDBAUGBwgJCgsMDQ4PBA",
		"version 2 INIT: " + unsupported.Format());
	auto v2reply = Body(ReplyBody);
	v2reply[0] = 2;
	Expect(alice.Receive(bob, Wire(protocol::Reply, v2reply)), "ignore", "version 2 REPLY");
	Expect(alice.Receive(bob, Wire(protocol::Init, v2 + "longer body of a future version")), "unsupported", "version 2 INIT of another length");
	Require(bob.engine.Running() == 0, "nothing started by version 2");
	std::cout << "parsing: ok\n";
}

void CheckSimultaneous()
{
	// Both orders of arrival: exactly one exchange survives and both sides install.
	for (int order = 0; order < 2; ++order)
	{
		Peer alice("Alice"), bob("Bob");
		const auto initA = alice.Start(bob);
		const auto initB = bob.Start(alice);
		Expect(initA, "send", "alice starts");
		Expect(initB, "send", "bob starts");
		protocol::Type type;
		std::string bodyA, bodyB;
		protocol::Parse(initA.text, type, bodyA);
		protocol::Parse(initB.text, type, bodyB);
		const bool aliceSmaller = std::memcmp(bodyA.data() + 18, bodyB.data() + 18, 32) < 0;
		Peer& small = aliceSmaller ? alice : bob;
		Peer& large = aliceSmaller ? bob : alice;
		const auto& smallInit = aliceSmaller ? initA : initB;
		const auto& largeInit = aliceSmaller ? initB : initA;
		Result fromSmall, fromLarge;
		if (order == 0)
		{
			fromSmall = small.Receive(large, largeInit.text);
			fromLarge = large.Receive(small, smallInit.text);
		}
		else
		{
			fromLarge = large.Receive(small, smallInit.text);
			fromSmall = small.Receive(large, largeInit.text);
		}
		Expect(fromSmall, "ignore", "the smaller commitment keeps waiting");
		Require(fromLarge.Format().starts_with("reply simultaneous DHAEAD1_REPLY "), "the larger commitment answers: " + fromLarge.Format());
		const auto reveal = small.Receive(large, fromLarge.text);
		Expect(reveal, "reveal", "REPLY to the surviving exchange");
		const auto confirm = large.Receive(small, reveal.text);
		Expect(confirm, "installed", "simultaneous REVEAL");
		const auto done = small.Receive(large, confirm.text);
		Expect(done, "installed", "simultaneous CONFIRM");
		Require(confirm.detail == done.detail && alice.store.Key("Bob") == bob.store.Key("Alice"), "one key results");
		Require(alice.engine.Running() == 0 && bob.engine.Running() == 0, "nothing left running");
	}
	// The user's start counts as acceptance, also over an existing key, with the consent given at start.
	{
		Peer alice("Alice"), bob("Bob");
		alice.store.aead["Net:bob"] = std::string(64, '1');
		bob.store.aead["Net:alice"] = std::string(64, '1');
		Expect(alice.Start(bob), "error", "no consent: has_aead_key");
		FullExchange(alice, bob, "replace by consent");
		Require(alice.store.Key("Bob") != std::string(64, '1'), "the key was replaced");
	}
	std::cout << "simultaneous start: ok\n";
}

void CheckDuplicatesAndClients()
{
	Peer alice("Alice"), bob1("Bob"), bob2("Bob");
	const auto init = alice.Start(bob1);
	const auto reply1 = bob1.Receive(alice, init.text);
	Expect(bob1.Receive(alice, init.text), "ignore", "duplicated INIT while running");
	const auto reply2 = bob2.Receive(alice, init.text);
	Expect(reply1, "reply", "first client answers");
	Expect(reply2, "reply", "second client answers");
	const auto reveal = alice.Receive(bob1, reply1.text);
	Expect(reveal, "reveal", "the first REPLY is used");
	Expect(alice.Receive(bob2, reply2.text), "ignore", "a second REPLY for the same exchange");
	Expect(bob2.Receive(alice, reveal.text), "other_client", "the other client sees another ref");
	Require(bob2.store.installs == 0 && bob2.engine.Running() == 0, "the other client installs nothing");
	const auto confirm = bob1.Receive(alice, reveal.text);
	Expect(confirm, "installed", "the answering client installs");
	Expect(alice.Receive(bob1, confirm.text), "installed", "initiator installs");
	// ABORT with an unknown sid.
	Expect(alice.Receive(bob1, WireAbort), "ignore", "ABORT with an unknown sid");
	// A replayed INIT 10 minutes later only starts an exchange that cannot complete.
	Tick(CompletedSeconds * 1000ull);
	bob1.store.aead.clear();
	const auto replay = bob1.Receive(alice, init.text);
	Expect(replay, "reply", "an old INIT after the duplicate window");
	Require(bob1.engine.Status("1", "Alice") == "wait_reveal", "it only waits");
	bob1.engine.ResetAll();

	// Busy: an INIT from a peer while we wait for its CONFIRM.
	{
		Peer a("Alice"), b("Bob");
		const auto i = a.Start(b);
		const auto r = b.Receive(a, i.text);
		Expect(a.Receive(b, r.text), "reveal", "REPLY");
		// A fresh INIT from Alice while Bob is in wait_reveal with her.
		Peer d("Alice");
		const auto fresh = d.Start(b);
		const auto answer = b.Receive(d, fresh.text);
		Require(answer.event == "busy" && answer.text.starts_with("DHAEAD1_ABORT "), "busy while running: " + answer.Format());
		Require(b.engine.Status("1", "Alice") == "wait_reveal", "the running exchange continues");
		Require(d.Receive(b, answer.text).Format() == "peer_abort busy", "the second initiator sees busy");
	}
	std::cout << "duplicates and multiple clients: ok\n";
}

void CheckPolicy()
{
	// Existing AEAD key: never auto-accepted.
	{
		Peer alice("Alice"), bob("Bob");
		bob.store.aead["Net:alice"] = std::string(64, 'a');
		const auto init = alice.Start(bob);
		Require(bob.Receive(alice, init.text).Format() == "ask aead", "responder with an AEAD key asks");
		Require(bob.engine.Status("1", "Alice") == "wait_accept", "waits for acceptance");
		Expect(alice.Start(bob), "error", "initiator already running");
		Require(bob.Start(alice).detail == "pending", "start while a request is pending points to accept");
		const auto accepted = bob.engine.Accept("1", "alice");
		Expect(accepted, "send", "accept");
		const auto reveal = alice.Receive(bob, accepted.text);
		Expect(bob.Receive(alice, reveal.text), "installed", "install after accept");
		Require(bob.store.Key("Alice") != std::string(64, 'a'), "the AEAD key was replaced after acceptance");
	}
	// Legacy key, ask policy, off policy, decline.
	{
		Peer alice("Alice"), bob("Bob");
		bob.store.legacy.insert("Net:alice");
		Require(bob.Receive(alice, alice.Start(bob).text).Format() == "ask legacy", "legacy key asks");
		const auto declined = bob.engine.Decline("1", "Alice");
		Require(declined.event == "send" && declined.text.starts_with("DHAEAD1_ABORT "), "decline sends ABORT");
		Require(alice.Receive(bob, declined.text).Format() == "peer_abort declined", "initiator sees declined");
		Require(bob.engine.Decline("1", "Alice").event == "none", "nothing left to decline");
		Require(bob.engine.Accept("1", "Alice").Format() == "error none", "nothing left to accept");
	}
	{
		Peer alice("Alice"), bob("Bob");
		bob.config.policy = Policy::Ask;
		Require(bob.Receive(alice, alice.Start(bob).text).Format() == "ask policy", "ask policy");
	}
	{
		Peer alice("Alice"), bob("Bob");
		bob.store.elsewhere.insert("alice");
		Require(bob.Receive(alice, alice.Start(bob).text).Format() == "ask other", "a key on another network asks");
	}
	{
		Peer alice("Alice"), bob("Bob");
		bob.config.policy = Policy::Off;
		const auto refused = bob.Receive(alice, alice.Start(bob).text);
		Require(refused.Format() == "refused -", "off policy refuses without sending: " + refused.Format());
		Require(bob.engine.Running() == 0, "off policy keeps no state");
	}
	{
		Peer alice("Alice"), bob("Bob");
		bob.store.readFails = true;
		Require(bob.Receive(alice, alice.Start(bob).text).Format() == "ask aead", "an unreadable store is treated as a key");
	}
	// Another network's key does not count.
	{
		Peer alice("Alice"), bob("Bob");
		bob.store.aead["Other:alice"] = std::string(64, 'a');
		Expect(bob.Receive(alice, alice.Start(bob).text), "reply", "a key on another network does not block auto");
	}
	// Compare-and-set: the stored key changes during the exchange.
	{
		Peer alice("Alice"), bob("Bob");
		const auto init = alice.Start(bob);
		const auto reply = bob.Receive(alice, init.text);
		const auto reveal = alice.Receive(bob, reply.text);
		bob.store.aead["Net:alice"] = std::string(64, 'b');
		const auto conflict = bob.Receive(alice, reveal.text);
		Require(conflict.event == "failed" && conflict.detail == "key_conflict", "responder conflict: " + conflict.Format());
		Require(bob.store.Key("Alice") == std::string(64, 'b'), "the newer key is kept");
		Require(alice.Receive(bob, conflict.text).Format() == "peer_abort key_conflict", "initiator sees key_conflict");
	}
	{
		Peer alice("Alice"), bob("Bob");
		const auto init = alice.Start(bob);
		const auto reply = bob.Receive(alice, init.text);
		const auto reveal = alice.Receive(bob, reply.text);
		const auto confirm = bob.Receive(alice, reveal.text);
		alice.store.aead["Net:bob"] = std::string(64, 'c');
		const auto conflict = alice.Receive(bob, confirm.text);
		Require(conflict.event == "failed" && conflict.detail == "key_conflict", "initiator conflict: " + conflict.Format());
		Require(alice.store.Key("Bob") == std::string(64, 'c'), "the initiator keeps the newer key");
	}
	std::cout << "existing keys and policy: ok\n";
}

void CheckTimeoutsAndLimits()
{
	{
		Peer alice("Alice"), bob("Bob");
		alice.config.timeoutSeconds = 30;
		const auto init = alice.Start(bob);
		Require(alice.engine.Expired("1", "Bob").Format() == "running 30", "running with 30 seconds left");
		Tick(29999);
		Require(alice.engine.Status("1", "Bob") == "wait_reply", "still running 1 ms before the deadline");
		Tick(1);
		Require(alice.engine.Status("1", "Bob") == "none", "expired at the deadline");
		const auto reply = bob.Receive(alice, init.text);
		Expect(alice.Receive(bob, reply.text), "ignore", "a late REPLY is ignored");
		const auto expired = alice.engine.Expired("1", "Bob");
		Require(expired.event == "expired" && expired.detail == "wait_reply" && expired.text.starts_with("DHAEAD1_ABORT "),
			"expiry reported once: " + expired.Format());
		Require(alice.engine.Expired("1", "Bob").event == "none", "and only once");
		Require(bob.Receive(alice, expired.text).Format() == "peer_abort timeout", "the peer is told");
		Require(alice.store.installs == 0 && bob.store.installs == 0, "nothing installed after a timeout");
	}
	// Lost CONFIRM: the responder has the key, the initiator times out in wait_confirm.
	{
		Peer alice("Alice"), bob("Bob");
		const auto init = alice.Start(bob);
		const auto reply = bob.Receive(alice, init.text);
		const auto reveal = alice.Receive(bob, reply.text);
		Expect(bob.Receive(alice, reveal.text), "installed", "responder installs");
		Tick(DefaultTimeoutSeconds * 1000ull);
		const auto expired = alice.engine.Expired("1", "Bob");
		Require(expired.detail == "wait_confirm", "initiator expires waiting for CONFIRM: " + expired.Format());
		Require(alice.store.installs == 0, "the initiator installed nothing");
		Require(bob.Receive(alice, expired.text).event == "peer_abort_installed", "the responder is told to verify or rerun");
	}
	// The responder times out in both of its states.
	{
		Peer alice("Alice"), bob("Bob");
		bob.config.policy = Policy::Ask;
		bob.Receive(alice, alice.Start(bob).text);
		Tick(DefaultTimeoutSeconds * 1000ull);
		Require(bob.engine.Accept("1", "Alice").Format() == "error none", "an expired request cannot be accepted");
		Require(bob.engine.Expired("1", "Alice").detail == "wait_accept", "request expiry");
	}
	// Cancel and Reset.
	{
		Peer alice("Alice"), bob("Bob");
		const auto init = alice.Start(bob);
		const auto cancelled = alice.engine.Cancel("1", "bob", "cancelled");
		Require(cancelled.event == "send" && cancelled.detail == "wait_reply", "cancel: " + cancelled.Format());
		Require(alice.engine.Cancel("1", "Bob", "cancelled").event == "none", "nothing left to cancel");
		const auto reply = bob.Receive(alice, init.text);
		Require(bob.Receive(alice, cancelled.text).Format() == "peer_abort cancelled", "cancel reaches the peer");
		Expect(alice.Receive(bob, reply.text), "ignore", "a REPLY after cancel");
		alice.Start(bob);
		alice.engine.Reset("2");
		Require(alice.engine.Running() == 1, "reset of another connection keeps the exchange");
		alice.engine.Reset("1");
		Require(alice.engine.Running() == 0, "reset of the connection wipes it");
	}
	// Connections are separate.
	{
		Peer alice("Alice"), bob("Bob");
		Expect(alice.engine.Start("1", "Net", "Bob", false, alice.config), "send", "connection 1");
		Expect(alice.engine.Start("2", "Net2", "Bob", false, alice.config), "send", "connection 2");
		Require(alice.engine.Running() == 2, "one exchange per connection and peer");
	}
	// Table limit of 16.
	{
		Peer bob("Bob");
		std::vector<std::unique_ptr<Peer>> others;
		for (std::size_t i = 0; i < MaxEntries; ++i)
		{
			others.push_back(std::make_unique<Peer>("Nick" + std::to_string(i)));
			Expect(bob.Receive(*others.back(), others.back()->Start(bob).text), "reply", "entry " + std::to_string(i));
		}
		Peer extra("Extra");
		const auto busy = bob.Receive(extra, extra.Start(bob).text);
		Require(busy.Format().starts_with("busy shown DHAEAD1_ABORT "), "17th INIT is busy: " + busy.Format());
		Peer extra2("Extra2");
		Require(bob.Receive(extra2, extra2.Start(bob).text).detail == "quiet", "one local line per minute");
		Require(bob.engine.Start("1", "Net", "Someone", false, bob.config).Format() == "error full", "start with a full table");
		Require(extra.Receive(bob, busy.text).Format() == "peer_abort busy", "busy reaches the initiator");
	}
	// Invalid arguments.
	{
		Peer alice("Alice");
		Require(alice.engine.Start("1", "Net", "", false, alice.config).Format() == "error invalid", "empty nick");
		Require(alice.engine.Start("x", "Net", "Bob", false, alice.config).Format() == "error invalid", "bad cid");
		Require(alice.engine.Start("1", "", "Bob", false, alice.config).Format() == "error network", "no network");
		Require(alice.engine.Start("1", "Net work", "Bob", false, alice.config).Format() == "error network", "bad network");
		Require(alice.engine.Start("1", "Net", "#chan,Bob", false, alice.config).Format() == "error invalid", "list target");
	}
	std::cout << "timeouts, cancel and limits: ok\n";
}

void CheckNickFolding()
{
	Require(FoldNick("Nick[A]\\~") == "nick{a}|^", "RFC 1459 folding");
	Peer alice("Alice"), bob("[Bob]");
	const auto init = alice.Start(bob);
	Require(alice.engine.Status("1", "{bob}") == "wait_reply", "folded lookup");
	Peer bobAlias("{BOB}");
	const auto reply = bob.Receive(alice, init.text);
	Expect(alice.Receive(bobAlias, reply.text), "reveal", "a REPLY from the folded nick");
	std::cout << "nick folding: ok\n";
}

void CheckVerifiedFlag(const std::wstring& iniPath)
{
	std::filesystem::remove(iniPath);
	CBlowIni ini(iniPath);
	const std::string keyA(KeyHex), keyB = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
	std::string tagA, tagB;
	Require(VerifiedTag(keyA, tagA) && tagA.size() == 16, "tag of key A");
	Require(VerifiedTag(keyB, tagB) && tagB != tagA, "tags differ per key");
	std::string nickTag, otherNickTag;
	Require(VerifiedNickTag("e189247eb15d06a5fa25b7179c0f9a182d7737f0675e54147b50adc00d7e0965", "Bob[", nickTag) && nickTag == "6166a0df5d1eef85", "tag of a key and a nick");
	Require(VerifiedNickTag(keyA, "bOB[", otherNickTag) && VerifiedNickTag(keyA, "Bob[", nickTag) && otherNickTag == nickTag, "the case of a nick does not matter");
	Require(VerifiedNickTag(keyA, "Bob{", otherNickTag) && otherNickTag != nickTag && nickTag != tagA, "tags differ per nick");
	std::string again;
	Require(VerifiedTag("E189247EB15D06A5FA25B7179C0F9A182D7737F0675E54147B50ADC00D7E0965", again) && again == tagA,
		"tag ignores hexadecimal case");
	Require(tagA.find(keyA.substr(0, 16)) == std::string::npos, "the tag is not a prefix of the key");

	for (const char* contact : {"Bob", "[Bob]"})
	{
		Require(ini.SetAeadKey("Net", contact, keyA), "store key A");
		Require(ini.GetAeadVerified("Net", contact).empty(), "a new key is unverified");
		Require(ini.SetAeadVerified("Net", contact, tagA), "mark verified");
		Require(ini.GetAeadVerified("Net", contact) == tagA, "verified mark stored");
		Require(ini.GetAeadKey("Net", contact) == keyA, "the key is unchanged by the mark");
		Require(ini.HasAeadKeyForTarget(contact), "the contact still has an AEAD key");
		Require(ini.SetAeadKey("Net", contact, keyB), "store key B");
		Require(ini.GetAeadVerified("Net", contact).empty(), "changing the key clears the mark");
		Require(ini.SetAeadVerified("Net", contact, tagB), "mark B verified");
		Require(ini.SetAeadKey("Net", contact, keyB), "store the same key again");
		Require(ini.GetAeadVerified("Net", contact).empty(), "setting a key by hand clears the mark");
		Require(ini.SetAeadVerified("Net", contact, tagB), "mark B verified again");
		Require(ini.SetAeadKey("Net", contact, {}), "remove the key");
		Require(ini.GetAeadVerified("Net", contact).empty(), "removing the key clears the mark");
		Require(!ini.HasAeadKeyForTarget(contact), "no AEAD key after removal");
	}
	// A mark left behind by an older version that removed the key does not match a new key.
	Require(ini.SetAeadKey("Net", "Carol", keyA) && ini.SetAeadVerified("Net", "Carol", tagA), "verified Carol");
	::WritePrivateProfileStringW(L"Net:Carol", L"aead_key", nullptr, iniPath.c_str());
	Require(ini.GetAeadVerified("Net", "Carol") == tagA, "stale mark present");
	Require(ini.SetAeadKey("Net", "Carol", keyB), "new key for Carol");
	Require(ini.GetAeadVerified("Net", "Carol").empty(), "stale mark cleared on the next key");
	// Only the documented characters are written.
	Require(!ini.SetAeadVerified("Net", "Bob", "not hex!"), "the mark must be hexadecimal");
	Require(!ini.SetAeadVerified("Bad Net", "Bob", tagA), "the network is checked");
	// The legacy key of the contact is independent.
	Require(ini.WriteBlowKey(std::string("Net"), std::string("Dave"), std::string("legacykey")) && ini.SetAeadKey("Net", "Dave", keyA)
		&& ini.SetAeadVerified("Net", "Dave", tagA), "legacy and AEAD key for Dave");
	bool cbc = false;
	Require(ini.GetBlowKey("Net", "Dave", cbc) == "legacykey", "the legacy key reads unchanged next to aead_verified");
	std::filesystem::remove(iniPath);
	std::cout << "verified flag: ok\n";
}

// ---------------------------------------------------------------- hybrid exchange (KX2)

const char* const HybridR = "00010203040506070000000000000000";
const char* const HybridSid = "000102030405060716bf362ecdbb1481";
const char* const HybridCommit = "de2f4d4a2dff41a9e0caa9b58523d9c0acecc85c9474991c4dd5e825d2fe2253";
const char* const EkDigest = "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9";
const char* const CtDigest = "dbf4e9aa48b078ad46ec1c9c47bda8c2d2fec9d0e7a21bd48d2238a2abedb856";
const char* const KemSecretHex = "9cddd089ffe70e3996e76f7c8d06746df34d07e8657bc0fcf2bb0e1c3084aea1";
const char* const HybridRef = "e75251a3f7ed900e";
const char* const HybridTranscript = "08c3a45b9d913c97cead69b2ab3ff6366cd62d0f5a41f5c5057a641994413cae";
const char* const HybridPrk = "aac9de3fd5e0a0d3f21125c324ff845585db0893376be1dba3a1a0f7fc8701ae";
const char* const HybridKey = "ea638bce90fa4db75523a445154f0df02dcabb532c41448a607c837ef39888fb";
const char* const HybridInitiatorKey = "37f7534eb486443de4d3c610ffc68c82f81ce9d431a27c6f48fc25c657ef8ca8";
const char* const HybridResponderKey = "1e368a3948aeaeb465b8edb27529f69fe66f139b669646bfbbe0a3a267174a0f";
const char* const HybridInitiatorMac = "c704ea221bfeadc35e6bd0dfc2a9cb8b";
const char* const HybridResponderMac = "3e32408f3a49a202bf9e12e10e452a5d";
const std::string HybridCode = "960374258627";
const std::string HybridWireInit = "DHAEAD1_INIT AQEAAQIDBAUGBxa_Ni7NuxSB3i9NSi3_Qangyqm1hSPZwKzsyFyUdJkcTdXoJdL-IlM";
const std::string HybridWireReply = "DHAEAD2_REPLY AgIAAQIDBAUGBxa_Ni7NuxSB3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08";
const std::string HybridWireReveal = "DHAEAD2_REVEAL AgMAAQIDBAUGBxa_Ni7NuxSB51JRo_ftkA6FIPAJiTCnVHSLfdy0PvdaDb86DSY4GvTrpKmOqptOascE6iIb_q3DXmvQ38Kpy4s";
const std::string HybridWireConfirm = "DHAEAD2_CONFIRM AgQAAQIDBAUGBxa_Ni7NuxSBPjJAjzpJogK_nhLhDkUqXQ";
const char* const EkTextsDigest = "6af69da9fda1eafcda7dce770f8324e668a1a290b52ab0a7068855aca0922d68";
const char* const CtTextsDigest = "245a553ab303966c44dead1f7ac9b403a1176646a377e6a0366d406cc580bbd0";

using Texts = std::vector<std::string>;

std::string Digest(const std::string& data)
{
	unsigned char digest[32];
	std::size_t length = 0;
	EVP_Q_digest(nullptr, "SHA256", nullptr, data.data(), data.size(), digest, &length);
	return ToHex(digest, length);
}

std::string HybridBody(const std::string& text)
{
	protocol::Type type;
	std::string body;
	Require(protocol::ParseHybrid(text, type, body), "parse " + text);
	return body;
}

std::string HybridWire(protocol::Type type, const std::string& body)
{
	return protocol::EncodeHybrid(type, reinterpret_cast<const unsigned char*>(body.data()), body.size());
}

// The same text with one bit of the body flipped.
std::string FlipWire(const std::string& text, std::size_t index)
{
	protocol::Type type;
	std::string body;
	Require(protocol::ParseHybrid(text, type, body), "parse " + text);
	return HybridWire(type, Flip(body, index));
}

std::string Join(const Texts& texts)
{
	std::string joined;
	for (const auto& text : texts)
		joined += (joined.empty() ? "" : "\n") + text;
	return joined;
}

// The bytes carried by the six parts.
std::string PartData(const Texts& texts)
{
	std::string data;
	for (const auto& text : texts)
		data += HybridBody(text).substr(27);
	return data;
}

struct HybridPeer : Peer
{
	explicit HybridPeer(std::string a_nick, Hybrid mode = Hybrid::Auto) : Peer(std::move(a_nick)) { config.hybrid = mode; }
};

Texts TakeParts(Peer& from, const Peer& to, const std::string& label)
{
	Texts texts;
	for (unsigned left = HybridParts; left-- > 0;)
	{
		const auto part = from.engine.Next("1", to.nick);
		Require(part.event == "part" && part.detail == std::to_string(left), label + " part: " + part.Format());
		Require(part.Format().size() < 900 && part.text.size() <= MaxHybridTextLength, label + " part fits");
		texts.push_back(part.text);
	}
	Expect(from.engine.Next("1", to.nick), "none", label + " has no further part");
	return texts;
}

// Delivers every part. The last answer is returned.
Result Deliver(Peer& to, const Peer& from, const Texts& texts, const std::string& label)
{
	Result last;
	for (std::size_t i = 0; i < texts.size(); ++i)
	{
		last = to.Receive(from, texts[i]);
		if (i + 1 < texts.size())
			Expect(last, "received", label + " part " + std::to_string(i));
	}
	return last;
}

struct HybridRun
{
	std::string init, reply;
	Texts ek, ct;
	std::string reveal;
};

// Everything up to the given point with alice as initiator.
void UpToEk(Peer& alice, Peer& bob, HybridRun& run)
{
	run.init = alice.Start(bob).text;
	const auto reply = bob.Receive(alice, run.init);
	Require(reply.event == "reply" && reply.text.starts_with("DHAEAD2_REPLY "), "the offer is answered: " + reply.Format());
	run.reply = reply.text;
	Require(alice.Receive(bob, run.reply).Format() == "parts 6", "the initiator starts its parts");
	run.ek = TakeParts(alice, bob, "EK");
}

void UpToCt(Peer& alice, Peer& bob, HybridRun& run)
{
	UpToEk(alice, bob, run);
	Require(Deliver(bob, alice, run.ek, "EK").Format() == "parts 6", "the responder starts its parts");
	run.ct = TakeParts(bob, alice, "CT");
}

void UpToReveal(Peer& alice, Peer& bob, HybridRun& run)
{
	UpToCt(alice, bob, run);
	const auto reveal = Deliver(alice, bob, run.ct, "CT");
	Expect(reveal, "reveal", "complete ciphertext");
	run.reveal = reveal.text;
}

void NothingInstalled(const Peer& alice, const Peer& bob, const std::string& what)
{
	Require(alice.store.installs == 0 && bob.store.installs == 0, "nothing installed: " + what);
}

void ExpectFailed(const Result& result, const std::string& detail, const std::string& what)
{
	Require(result.event == "failed" && result.detail == detail && result.text.starts_with("DHAEAD1_ABORT "),
		what + ": " + result.Format());
}

// Finishes a run whose REVEAL is genuine, and checks both keys.
void Complete(Peer& alice, Peer& bob, const HybridRun& run, const std::string& label)
{
	const auto confirm = bob.Receive(alice, run.reveal);
	Expect(confirm, "installed", label + " REVEAL");
	const auto done = alice.Receive(bob, confirm.text);
	Expect(done, "installed", label + " CONFIRM");
	Require(confirm.detail == done.detail && alice.store.Key(bob.nick) == bob.store.Key(alice.nick)
		&& alice.store.Key(bob.nick).size() == 64, label + " same key and code");
	Require(alice.engine.Method("1", bob.nick).Format() == "hybrid -"
		&& bob.engine.Method("1", alice.nick).Format() == "hybrid -", label + " reported as hybrid");
	Require(alice.engine.Running() == 0 && bob.engine.Running() == 0, label + " nothing left running");
}

void CheckHybridVectors()
{
	auto sid = Hex<16>(HybridR);
	Require(!protocol::IsOffer(sid) && protocol::MarkOffer(sid) && ToHex(sid) == HybridSid, "sid with the offer");
	Require(protocol::IsOffer(sid) && !protocol::IsOffer(Hex<16>(SidHex)), "offer recognised, ordinary ID not");
	for (std::size_t i = 0; i < sid.size(); ++i)
	{
		auto changed = sid;
		changed[i] ^= 1;
		Require(!protocol::IsOffer(changed), "a changed offer is not an offer");
	}
	Bytes32 pi{}, commit{};
	Require(protocol::PublicKey(Hex<32>(InitiatorPrivate), pi) && protocol::Commitment(sid, pi, commit)
		&& ToHex(commit) == HybridCommit, "hybrid commit");

	// The complete exchange with the keys, seed and randomness of the vectors.
	HybridPeer alice("Alice"), bob("Bob");
	test::QueuePrivateKey(Hex<32>(InitiatorPrivate));
	test::QueueSid(Hex<16>(HybridR));
	test::QueuePrivateKey(Hex<32>(ResponderPrivate));
	std::array<unsigned char, 64> seed{};
	for (std::size_t i = 0; i < seed.size(); ++i)
		seed[i] = static_cast<unsigned char>(i);
	test::QueueKemSeed(seed);
	Bytes32 randomness{};
	for (std::size_t i = 0; i < randomness.size(); ++i)
		randomness[i] = static_cast<unsigned char>(0x40 + i);
	test::QueueKemRandomness(randomness);

	const auto init = alice.Start(bob);
	Require(init.Format() == "send - " + HybridWireInit, "hybrid INIT text: " + init.Format());
	const auto reply = bob.Receive(alice, HybridWireInit);
	Require(reply.Format() == "reply auto " + HybridWireReply, "hybrid REPLY text: " + reply.Format());
	Require(bob.engine.Status("1", "Alice") == "wait_ek", "responder waits for EK");
	Require(alice.Receive(bob, HybridWireReply).Format() == "parts 6", "REPLY starts the parts");
	Require(alice.engine.Status("1", "Bob") == "wait_ct", "initiator waits for CT");
	const auto ekTexts = TakeParts(alice, bob, "EK");
	Require(Digest(Join(ekTexts)) == EkTextsDigest, "EK texts");
	const auto ek = PartData(ekTexts);
	Require(ek.size() == protocol::EncapsulationKeySize && Digest(ek) == EkDigest, "ek");
	Require(ToHex(reinterpret_cast<const unsigned char*>(HybridBody(ekTexts[0]).data()) + 18, 8) == HybridRef, "ref in EK");
	Require(Deliver(bob, alice, ekTexts, "EK").Format() == "parts 6", "the complete ek is answered");
	Require(bob.engine.Status("1", "Alice") == "wait_reveal", "responder waits for REVEAL");
	const auto ctTexts = TakeParts(bob, alice, "CT");
	Require(Digest(Join(ctTexts)) == CtTextsDigest, "CT texts");
	const auto ct = PartData(ctTexts);
	Require(ct.size() == protocol::CiphertextSize && Digest(ct) == CtDigest, "ct");
	const auto reveal = Deliver(alice, bob, ctTexts, "CT");
	Require(reveal.Format() == "reveal - " + HybridWireReveal, "hybrid REVEAL text: " + reveal.Format());
	Require(alice.engine.Status("1", "Bob") == "wait_confirm", "initiator waits for CONFIRM");
	const auto confirm = bob.Receive(alice, HybridWireReveal);
	Require(confirm.Format() == "installed " + HybridCode + " " + HybridWireConfirm, "hybrid CONFIRM text: " + confirm.Format());
	Require(alice.store.installs == 0, "initiator has not installed before CONFIRM");
	const auto done = alice.Receive(bob, HybridWireConfirm);
	Require(done.Format() == "installed " + HybridCode, "initiator installs: " + done.Format());
	Require(alice.store.Key("Bob") == HybridKey && bob.store.Key("Alice") == HybridKey, "both sides stored K");
	Require(HybridWireInit.size() == 80 && HybridWireReply.size() == 81 && HybridWireReveal.size() == 114
		&& HybridWireConfirm.size() == 62 && ekTexts[0].size() == 311 && ctTexts[0].size() == 311, "text lengths");

	// The values in between.
	const auto bytes = [](const std::string& text) { return reinterpret_cast<const unsigned char*>(text.data()); };
	protocol::Type type;
	std::string initBody;
	Require(protocol::Parse(HybridWireInit, type, initBody), "parse INIT");
	const auto replyBody = HybridBody(HybridWireReply);
	Bytes32 th{}, prk{}, k{}, ki{}, kr{};
	Require(protocol::HybridTranscriptHash(bytes(initBody), bytes(replyBody), bytes(ek), bytes(ct), pi, th)
		&& ToHex(th) == HybridTranscript, "hybrid TH");
	Require(protocol::HybridSchedule(Hex<32>(SharedHex), Hex<32>(KemSecretHex), th, prk, k, ki, kr), "hybrid key schedule");
	Require(ToHex(prk) == HybridPrk && ToHex(k) == HybridKey && ToHex(ki) == HybridInitiatorKey
		&& ToHex(kr) == HybridResponderKey, "hybrid PRK, K, k_I, k_R");
	std::array<unsigned char, 16> macI{}, macR{};
	Require(protocol::Mac16(ki, th.data(), th.size(), macI) && ToHex(macI) == HybridInitiatorMac, "hybrid mac_I");
	std::array<unsigned char, 48> macInput{};
	std::copy(th.begin(), th.end(), macInput.begin());
	std::copy(macI.begin(), macI.end(), macInput.begin() + 32);
	Require(protocol::Mac16(kr, macInput.data(), macInput.size(), macR) && ToHex(macR) == HybridResponderMac, "hybrid mac_R");

	// Replays after completion.
	Expect(bob.Receive(alice, HybridWireInit), "ignore", "replayed hybrid INIT");
	Expect(bob.Receive(alice, ekTexts[0]), "ignore", "replayed EK");
	Expect(bob.Receive(alice, HybridWireReveal), "ignore", "replayed hybrid REVEAL");
	Expect(alice.Receive(bob, HybridWireConfirm), "ignore", "replayed hybrid CONFIRM");
	std::cout << "hybrid test vectors: ok\n";
}

void CheckHybridParsing()
{
	HybridPeer alice("Alice"), bob("Bob");
	HybridRun run;
	UpToReveal(alice, bob, run);
	Texts bad{"DHAEAD2_EK", "DHAEAD2_EK ", "DHAEAD2_INIT " + HybridWireInit.substr(13), "DHAEAD2_ABORT AgUAAQIDBAUGBxa_Ni7NuxSBAw"};
	const Texts valid{run.reply, run.ek[0], run.ek[5], run.ct[0], run.ct[5], run.reveal, HybridWireConfirm};
	protocol::Type type;
	std::string body;
	for (const auto& text : valid)
	{
		Require(protocol::ParseHybrid(text, type, body) && HybridWire(type, body) == text, "round trip " + text);
		Require(IsExchangeNotice(text), "exchange notice " + text);
		Require(!protocol::Parse(text, type, body), "the 1.2 parser refuses " + text);
		const auto space = text.find(' ');
		protocol::ParseHybrid(text, type, body);
		bad.push_back(HybridWire(type, body + "x"));
		bad.push_back(HybridWire(type, body.substr(0, body.size() - 1)));
		bad.push_back(HybridWire(type, Flip(body, 0))); // version 3
		bad.push_back(HybridWire(type, Flip(body, 1))); // another type
		bad.push_back(text + " ");
		bad.push_back(text + "=");
		bad.push_back(text.substr(0, space) + " " + text.substr(space));
		bad.push_back("DHAEAD1_" + text.substr(8));
		bad.push_back("dhaead2_" + text.substr(8));
	}
	auto part = HybridBody(run.ek[0]);
	part[26] = 6;
	bad.push_back(HybridWire(protocol::EncapsulationKey, part)); // index out of range
	part[26] = 5;
	bad.push_back(HybridWire(protocol::EncapsulationKey, part)); // length of another index
	for (const auto& text : bad)
		Require(!protocol::ParseHybrid(text, type, body), "rejected: [" + text + "]");

	Expect(bob.Receive(alice, bad.front()), "invalid", "malformed hybrid message");
	Expect(bob.Receive(alice, bad[4]), "ignore", "only one line per minute");
	Require(IsExchangeNotice(WireInit) && IsExchangeNotice(WireAbort), "1.2 exchange notices");
	for (const auto* text : {"DHAEAD1_INIT", "DHAEAD1_INIT ", "DHAEAD2_EK two words", "DHAEAD2_ my secret", "DHAEAD2_EK a+b",
		"DHAEAD1_hello there", "hello", ""})
		Require(!IsExchangeNotice(text), std::string("not an exchange notice: ") + text);
	std::cout << "hybrid parsing: ok\n";
}

void CheckHybridParts()
{
	// Any order, with duplicates and conflicting copies after the first one.
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToEk(alice, bob, run);
		for (const auto i : {5, 2, 0, 4, 1})
		{
			Expect(bob.Receive(alice, run.ek[i]), "received", "EK out of order");
			Expect(bob.Receive(alice, run.ek[i]), "ignore", "identical duplicate");
			Expect(bob.Receive(alice, FlipWire(run.ek[i], 40)), "ignore", "conflicting duplicate");
		}
		Require(bob.engine.Status("1", "Alice") == "wait_ek", "five parts are not enough");
		Expect(bob.engine.Next("1", "Alice"), "none", "nothing to send yet");
		Require(bob.Receive(alice, run.ek[3]).Format() == "parts 6", "the last missing part");
		Expect(bob.Receive(alice, run.ek[3]), "ignore", "EK in a later state");
		run.ct = TakeParts(bob, alice, "CT");
		std::reverse(run.ct.begin(), run.ct.end());
		const auto reveal = Deliver(alice, bob, run.ct, "CT reversed");
		Expect(reveal, "reveal", "ciphertext in reverse order");
		run.reveal = reveal.text;
		Expect(alice.Receive(bob, run.ct[0]), "ignore", "CT in a later state");
		Complete(alice, bob, run, "parts out of order");
	}
	// Wrong ref, sid, peer and direction.
	{
		HybridPeer alice("Alice"), bob("Bob"), carol("Carol");
		HybridRun run;
		UpToEk(alice, bob, run);
		Expect(bob.Receive(alice, FlipWire(run.ek[0], 5)), "ignore", "EK with another sid");
		Expect(bob.Receive(carol, run.ek[0]), "ignore", "EK from another nick");
		Expect(alice.Receive(bob, run.ek[0]), "ignore", "reflected EK");
		Expect(bob.engine.Receive("2", "Net", "Net", "Alice", run.ek[0], bob.config), "ignore", "EK on another connection");
		Expect(bob.Receive(alice, FlipWire(run.ek[0], 18)), "other_client", "EK for the REPLY of another client");
		Require(bob.engine.Running() == 0, "the other client drops out");
		NothingInstalled(alice, bob, "wrong ref in EK");
	}
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToCt(alice, bob, run);
		Expect(alice.Receive(bob, FlipWire(run.ct[0], 18)), "ignore", "CT with another ref");
		Expect(alice.Receive(bob, FlipWire(run.ct[0], 5)), "ignore", "CT with another sid");
		const auto reveal = Deliver(alice, bob, run.ct, "CT after bad ones");
		Expect(reveal, "reveal", "bad parts did not take the place of good ones");
		run.reveal = reveal.text;
		Complete(alice, bob, run, "after rejected CT parts");
	}
	// CT and REVEAL are refused while our own parts are still leaving.
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToReveal(alice, bob, run);
		HybridPeer alice2("Alice"), bob2("Bob");
		const auto init = alice2.Start(bob2).text;
		const auto reply = bob2.Receive(alice2, init).text;
		alice2.Receive(bob2, reply);
		auto forged = HybridBody(run.ct[0]);
		const auto body = HybridBody(alice2.engine.Next("1", "Bob").text);
		std::copy_n(body.begin() + 2, 24, forged.begin() + 2); // sid and ref of this exchange
		Expect(alice2.Receive(bob2, HybridWire(protocol::Ciphertext, forged)), "ignore", "CT before our key has left");
		for (int i = 0; i < 5; ++i)
			alice2.engine.Next("1", "Bob");
		Expect(alice2.Receive(bob2, HybridWire(protocol::Ciphertext, forged)), "received", "CT after our key has left");
	}
	// A missing part ends in a timeout, and the deadline is 90 seconds after REPLY at least.
	{
		HybridPeer alice("Alice"), bob("Bob");
		alice.config.timeoutSeconds = bob.config.timeoutSeconds = 30;
		HybridRun run;
		run.init = alice.Start(bob).text;
		Tick(20000);
		run.reply = bob.Receive(alice, run.init).text;
		Require(bob.engine.Expired("1", "Alice").Format() == "running 90", "the responder has 90 seconds");
		Expect(alice.Receive(bob, run.reply), "parts", "REPLY after 20 seconds");
		Require(alice.engine.Expired("1", "Bob").Format() == "running 90", "the initiator has 90 seconds");
		run.ek = TakeParts(alice, bob, "EK");
		run.ek.pop_back();
		Deliver(bob, alice, run.ek, "five of six");
		Tick(89999);
		Require(alice.engine.Status("1", "Bob") == "wait_ct" && bob.engine.Status("1", "Alice") == "wait_ek", "still waiting");
		Tick(1);
		const auto expired = bob.engine.Expired("1", "Alice");
		Require(expired.detail == "wait_ek" && expired.text.starts_with("DHAEAD1_ABORT "), "responder expiry: " + expired.Format());
		Require(alice.engine.Expired("1", "Bob").detail == "wait_ct", "initiator expiry");
		NothingInstalled(alice, bob, "missing part");
	}
	{
		HybridPeer alice("Alice"), bob("Bob");
		const auto init = alice.Start(bob).text;
		Tick(10000);
		bob.Receive(alice, init);
		Require(bob.engine.Expired("1", "Alice").Format() == "running 180", "a longer timeout is not shortened");
	}
	// Cancel and reset stop the parts.
	for (const bool reset : {false, true})
	{
		HybridPeer alice("Alice"), bob("Bob");
		alice.Receive(bob, bob.Receive(alice, alice.Start(bob).text).text);
		Expect(alice.engine.Next("1", "Bob"), "part", "first part");
		if (reset)
			alice.engine.Reset("1");
		else
			Require(alice.engine.Cancel("1", "Bob", "cancelled").detail == "wait_ct", "cancel while sending parts");
		Expect(alice.engine.Next("1", "Bob"), "none", "no part after the end");
		Require(alice.engine.Running() == 0, "nothing left");
	}
	std::cout << "hybrid parts and deadline: ok\n";
}

void CheckHybridTampering()
{
	// ek: a small change keeps it valid, and the MAC fails. Out of range, OpenSSL refuses it.
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToEk(alice, bob, run);
		run.ek[5] = FlipWire(run.ek[5], 27 + 193); // last byte of the seed in ek
		Expect(Deliver(bob, alice, run.ek, "changed EK"), "parts", "changed but valid ek");
		run.ct = TakeParts(bob, alice, "CT");
		const auto reveal = Deliver(alice, bob, run.ct, "CT");
		Expect(reveal, "reveal", "the initiator cannot notice");
		ExpectFailed(bob.Receive(alice, reveal.text), "confirmation_failed", "changed ek");
		NothingInstalled(alice, bob, "changed ek");
	}
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToEk(alice, bob, run);
		auto body = HybridBody(run.ek[0]);
		std::fill(body.begin() + 27, body.end(), '\xff');
		run.ek[0] = HybridWire(protocol::EncapsulationKey, body);
		ExpectFailed(Deliver(bob, alice, run.ek, "EK out of range"), "confirmation_failed", "ek out of range");
		Require(bob.engine.Running() == 0, "the exchange ended");
		NothingInstalled(alice, bob, "ek out of range");
	}
	for (std::size_t part = 0; part < HybridParts; ++part)
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToCt(alice, bob, run);
		run.ct[part] = FlipWire(run.ct[part], 60);
		const auto reveal = Deliver(alice, bob, run.ct, "changed CT");
		Expect(reveal, "reveal", "a changed ct is not noticed by the initiator");
		const auto failed = bob.Receive(alice, reveal.text);
		ExpectFailed(failed, "confirmation_failed", "changed ct");
		Require(alice.Receive(bob, failed.text).Format() == "peer_abort confirmation_failed", "the initiator is told");
		NothingInstalled(alice, bob, "changed ct");
	}
	// REVEAL: ref, X_I, mac_I. CONFIRM: mac_R.
	for (const std::size_t index : {18u, 30u, 60u})
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToReveal(alice, bob, run);
		Expect(bob.Receive(alice, FlipWire(run.reveal, 5)), "ignore", "REVEAL with another sid");
		ExpectFailed(bob.Receive(alice, FlipWire(run.reveal, index)), "confirmation_failed", "changed REVEAL");
		Expect(bob.Receive(alice, run.reveal), "ignore", "no second attempt");
		NothingInstalled(alice, bob, "changed REVEAL");
	}
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToReveal(alice, bob, run);
		const auto confirm = bob.Receive(alice, run.reveal);
		ExpectFailed(alice.Receive(bob, FlipWire(confirm.text, 25)), "confirmation_failed", "changed CONFIRM");
		Require(alice.store.installs == 0, "initiator installed nothing");
	}
	// Commitment in INIT, and a changed X_R.
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		protocol::Type type;
		std::string body;
		Require(protocol::Parse(alice.Start(bob).text, type, body), "parse INIT");
		const auto reply = bob.Receive(alice, Wire(protocol::Init, Flip(body, 20)));
		Expect(alice.Receive(bob, reply.text), "parts", "REPLY");
		Deliver(bob, alice, TakeParts(alice, bob, "EK"), "EK");
		const auto reveal = Deliver(alice, bob, TakeParts(bob, alice, "CT"), "CT");
		ExpectFailed(bob.Receive(alice, reveal.text), "confirmation_failed", "changed commitment");
		NothingInstalled(alice, bob, "changed commitment");
	}
	for (const auto* point : LowOrder)
	{
		HybridPeer alice("Alice"), bob("Bob");
		auto body = HybridBody(bob.Receive(alice, alice.Start(bob).text).text);
		const auto x = Hex<32>(point);
		std::copy(x.begin(), x.end(), body.begin() + 18);
		ExpectFailed(alice.Receive(bob, HybridWire(protocol::Reply, body)), "confirmation_failed", "low-order X_R");
	}
	// Messages of the other exchange with the right sid.
	{
		HybridPeer alice("Alice"), bob("Bob");
		HybridRun run;
		UpToReveal(alice, bob, run);
		auto body = HybridBody(run.reveal);
		body[0] = 1;
		Expect(bob.Receive(alice, Wire(protocol::Reveal, body)), "ignore", "1.2 REVEAL in the hybrid wait_reveal");
		auto confirm = HybridBody(bob.Receive(alice, run.reveal).text);
		confirm[0] = 1;
		Expect(alice.Receive(bob, Wire(protocol::Confirm, confirm)), "ignore", "1.2 CONFIRM for a hybrid exchange");
		confirm[0] = 2;
		Expect(alice.Receive(bob, HybridWire(protocol::Confirm, confirm)), "installed", "hybrid CONFIRM");
	}
	std::cout << "hybrid tampering: ok\n";
}

void CheckOfferRemoved()
{
	// The attacker changes sid, so that the responder does not see the offer.
	{
		HybridPeer alice("Alice"), bob("Bob");
		protocol::Type type;
		std::string body;
		Require(protocol::Parse(alice.Start(bob).text, type, body), "parse INIT");
		const auto reply = bob.Receive(alice, Wire(protocol::Init, Flip(body, 17)));
		Require(reply.text.starts_with("DHAEAD1_REPLY "), "without an offer the 1.2 exchange is answered");
		Expect(alice.Receive(bob, reply.text), "ignore", "the REPLY has another sid");
		Require(protocol::Parse(reply.text, type, body), "parse REPLY");
		const auto reveal = alice.Receive(bob, Wire(protocol::Reply, Flip(body, 17)));
		Expect(reveal, "reveal", "the attacker restores sid in REPLY");
		Require(protocol::Parse(reveal.text, type, body), "parse REVEAL");
		// The best the attacker can do is to repair sid and ref in REVEAL.
		body = Flip(body, 17);
		std::string replyBody;
		Require(protocol::Parse(reply.text, type, replyBody), "parse REPLY again");
		const auto digest = Hex<32>(Digest(replyBody).c_str());
		std::copy_n(digest.begin(), 8, body.begin() + 18);
		ExpectFailed(bob.Receive(alice, Wire(protocol::Reveal, body)), "confirmation_failed", "the commitment covers sid");
		NothingInstalled(alice, bob, "offer removed from INIT");
	}
	// The attacker turns DHAEAD2_REPLY into DHAEAD1_REPLY.
	{
		HybridPeer alice("Alice"), bob("Bob");
		auto body = HybridBody(bob.Receive(alice, alice.Start(bob).text).text);
		body[0] = 1;
		const auto reveal = alice.Receive(bob, Wire(protocol::Reply, body));
		Require(reveal.event == "reveal" && reveal.text.starts_with("DHAEAD1_REVEAL "), "the initiator goes on with X25519");
		const auto downgraded = bob.Receive(alice, reveal.text);
		Require(downgraded.Format().starts_with("downgraded changed DHAEAD1_ABORT "), "responder: " + downgraded.Format());
		Require(alice.Receive(bob, downgraded.text).Format() == "peer_abort confirmation_failed", "the initiator is told");
		Require(alice.engine.Running() == 0 && bob.engine.Running() == 0, "both ended");
		NothingInstalled(alice, bob, "REPLY downgraded");
	}
	// Another client on Bob's nick without the hybrid exchange answers first: it must not be disturbed.
	{
		HybridPeer alice("Alice"), bob("Bob");
		Peer old("Bob");
		const auto init = alice.Start(bob).text;
		const auto reply = bob.Receive(alice, init);
		const auto oldReply = old.Receive(alice, init);
		const auto reveal = alice.Receive(old, oldReply.text);
		Expect(alice.Receive(bob, reply.text), "ignore", "the hybrid REPLY comes too late");
		Require(bob.Receive(alice, reveal.text).Format() == "downgraded unknown", "the hybrid client drops out and sends nothing");
		const auto confirm = old.Receive(alice, reveal.text);
		Expect(alice.Receive(old, confirm.text), "installed", "the exchange with the other client completes");
	}
	std::cout << "removed offer: ok\n";
}

void CheckHybridNegotiation()
{
	// A 1.2 client (which never offers and ignores the mark) in both directions.
	{
		HybridPeer alice("Alice");
		Peer bob("Bob");
		FullExchange(alice, bob, "hybrid client starts with 1.2");
		Require(alice.engine.Method("1", "Bob").Format() == "x25519 peer", "the initiator is told");
		FullExchange(bob, alice, "1.2 starts with a hybrid client");
		Require(alice.engine.Method("1", "bob").Format() == "x25519 peer", "the responder is told");
		Require(alice.engine.Method("2", "Bob").event == "none", "per connection");
		HybridPeer off("Carol", Hybrid::Off);
		FullExchange(alice, off, "peer turned hybrid off");
		Require(off.engine.Method("1", "Alice").Format() == "x25519 off", "turned off here");
		Require(!off.Start(bob).text.empty(), "off starts");
	}
	// ML-KEM unavailable on one side.
	{
		HybridPeer alice("Alice"), bob("Bob");
		test::SetHybridAvailable(0);
		const auto init = alice.Start(bob);
		test::SetHybridAvailable(-1);
		protocol::Type type;
		std::string body;
		Require(protocol::Parse(init.text, type, body), "parse INIT");
		Sid sid;
		std::copy_n(body.begin() + 2, sid.size(), sid.begin());
		Require(!protocol::IsOffer(sid), "no offer without ML-KEM");
		const auto reply = bob.Receive(alice, init.text);
		Require(reply.text.starts_with("DHAEAD1_REPLY "), "answered with X25519");
		const auto confirm = bob.Receive(alice, alice.Receive(bob, reply.text).text);
		Expect(alice.Receive(bob, confirm.text), "installed", "X25519 exchange without ML-KEM");
		Require(alice.engine.Method("1", "Bob").Format() == "x25519 openssl " + OpenSslVersion(), "initiator without ML-KEM");
		Require(bob.engine.Method("1", "Alice").Format() == "x25519 peer", "responder of a client without ML-KEM");
	}
	{
		HybridPeer alice("Alice"), bob("Bob");
		const auto init = alice.Start(bob);
		test::SetHybridAvailable(0);
		const auto reply = bob.Receive(alice, init.text);
		test::SetHybridAvailable(-1);
		Require(reply.text.starts_with("DHAEAD1_REPLY "), "an offer without ML-KEM here gets X25519");
		Expect(bob.Receive(alice, alice.Receive(bob, reply.text).text), "installed", "responder without ML-KEM installs");
		Require(bob.engine.Method("1", "Alice").Format() == "x25519 openssl " + OpenSslVersion(), "responder without ML-KEM");
	}
	// require: never X25519 alone.
	{
		HybridPeer alice("Alice", Hybrid::Require), bob("Bob", Hybrid::Require);
		HybridRun run;
		UpToReveal(alice, bob, run);
		Complete(alice, bob, run, "both require");
	}
	{
		HybridPeer alice("Alice", Hybrid::Require);
		Peer bob("Bob");
		const auto stopped = alice.Receive(bob, bob.Receive(alice, alice.Start(bob).text).text);
		Require(stopped.Format().starts_with("hybrid_required peer DHAEAD1_ABORT "), "initiator requires: " + stopped.Format());
		Require(bob.Receive(alice, stopped.text).Format() == "peer_abort declined", "the 1.2 client is told");
		const auto refused = alice.Receive(bob, bob.Start(alice).text);
		Require(refused.Format().starts_with("hybrid_required peer DHAEAD1_ABORT "), "responder requires: " + refused.Format());
		Require(alice.engine.Running() == 0, "nothing left running");
		NothingInstalled(alice, bob, "require");
		test::SetHybridAvailable(0);
		Require(alice.Start(bob).Format() == "error no_hybrid", "require without ML-KEM does not start");
		HybridPeer carol("Carol");
		Require(alice.Receive(carol, carol.Start(alice).text).Format().starts_with("hybrid_required openssl "), "nor answer");
		test::SetHybridAvailable(-1);
		alice.config.policy = Policy::Off;
		Expect(alice.Receive(carol, bob.Start(carol).text), "refused", "aead_keyx_accept=off sends nothing");
	}
	std::cout << "hybrid negotiation: ok\n";
}

void CheckHybridSimultaneousAndConsent()
{
	for (int round = 0; round < 8; ++round)
	{
		HybridPeer alice("Alice"), bob("Bob");
		const auto initA = alice.Start(bob), initB = bob.Start(alice);
		auto fromA = alice.Receive(bob, initB.text), fromB = bob.Receive(alice, initA.text);
		Peer& responder = fromA.event == "reply" ? static_cast<Peer&>(alice) : bob;
		Peer& initiator = fromA.event == "reply" ? static_cast<Peer&>(bob) : alice;
		const auto& reply = fromA.event == "reply" ? fromA : fromB;
		Require(reply.Format().starts_with("reply simultaneous DHAEAD2_REPLY ")
			&& (fromA.event == "ignore") != (fromB.event == "ignore"), "one hybrid exchange survives");
		Expect(initiator.Receive(responder, reply.text), "parts", "REPLY");
		Deliver(responder, initiator, TakeParts(initiator, responder, "EK"), "EK");
		HybridRun run;
		run.reveal = Deliver(initiator, responder, TakeParts(responder, initiator, "CT"), "CT").text;
		Complete(initiator, responder, run, "crossing hybrid starts");
	}
	// Existing key: consent, compare-and-set, and time for the parts after a late acceptance.
	{
		HybridPeer alice("Alice"), bob("Bob");
		bob.store.aead["Net:alice"] = std::string(64, 'a');
		Require(bob.Receive(alice, alice.Start(bob).text).Format() == "ask aead", "a hybrid INIT asks too");
		Tick(170000);
		const auto accepted = bob.engine.Accept("1", "Alice");
		Require(accepted.text.starts_with("DHAEAD2_REPLY "), "accepted as hybrid");
		Require(bob.engine.Expired("1", "Alice").Format() == "running 90", "90 seconds after a late acceptance");
		Expect(alice.Receive(bob, accepted.text), "parts", "REPLY");
		Deliver(bob, alice, TakeParts(alice, bob, "EK"), "EK");
		const auto reveal = Deliver(alice, bob, TakeParts(bob, alice, "CT"), "CT");
		bob.store.aead["Net:alice"] = std::string(64, 'b');
		ExpectFailed(bob.Receive(alice, reveal.text), "key_conflict", "the key changed meanwhile");
		Require(bob.store.Key("Alice") == std::string(64, 'b'), "the newer key is kept");
	}
	std::cout << "hybrid crossing starts and consent: ok\n";
}

void CheckHybridLimits()
{
	// Two exchanges send parts at the same time on a connection, the third is refused.
	{
		HybridPeer bob("Bob");
		std::vector<std::unique_ptr<HybridPeer>> others;
		std::vector<Texts> keys;
		for (int i = 0; i < 4; ++i)
		{
			others.push_back(std::make_unique<HybridPeer>("Nick" + std::to_string(i)));
			HybridRun run;
			UpToEk(*others[i], bob, run);
			keys.push_back(run.ek);
		}
		Expect(Deliver(bob, *others[0], keys[0], "first"), "parts", "first sender");
		Expect(Deliver(bob, *others[1], keys[1], "second"), "parts", "second sender");
		const auto busy = Deliver(bob, *others[2], keys[2], "third");
		ExpectFailed(busy, "busy", "third sender");
		Require(others[2]->Receive(bob, busy.text).Format() == "peer_abort busy", "the third is told");
		TakeParts(bob, *others[0], "first");
		Expect(Deliver(bob, *others[3], keys[3], "fourth"), "parts", "free again once the parts have left");
	}
	// The same limit for exchanges we started, per connection.
	{
		HybridPeer alice("Alice");
		std::vector<std::unique_ptr<HybridPeer>> others;
		for (int i = 0; i < 3; ++i)
		{
			others.push_back(std::make_unique<HybridPeer>("Nick" + std::to_string(i)));
			const auto reply = others[i]->Receive(alice, alice.Start(*others[i]).text);
			const auto result = alice.Receive(*others[i], reply.text);
			if (i < 2)
				Expect(result, "parts", "own exchange " + std::to_string(i));
			else
				ExpectFailed(result, "busy", "own third exchange");
		}
		HybridPeer other("Other");
		const auto init = alice.engine.Start("2", "Net", "Other", false, alice.config);
		const auto reply = other.Receive(alice, init.text);
		Expect(alice.engine.Receive("2", "Net", "Net", "Other", reply.text, alice.config), "parts", "another connection is separate");
	}
	// A line that would not fit is never cut.
	for (const std::size_t length : {62u, 63u})
	{
		HybridPeer alice("Alice"), bob(std::string(length, 'b'));
		const auto result = alice.Receive(bob, bob.Receive(alice, alice.Start(bob).text).text);
		if (length == 62)
			Expect(result, "parts", "nick of 62 bytes");
		else
			ExpectFailed(result, "error", "nick of 63 bytes");
	}
	std::cout << "hybrid limits: ok\n";
}
}

int main(int argc, char** argv)
{
	// blow.ini wraps keys with Blowfish ECB, which needs the legacy provider like the injector loads.
	if (argc < 3 || !OSSL_PROVIDER_load(nullptr, argv[2]) || !OSSL_PROVIDER_load(nullptr, "default"))
	{
		std::cerr << "usage: aead-keyx-test <scratch blow.ini path> <legacy provider path>\n";
		return 2;
	}
	Tick(0);
	CheckVectors();
	CheckVectorExchange();
	CheckTampering();
	CheckLowOrderAndReflection();
	CheckParsing();
	CheckSimultaneous();
	CheckDuplicatesAndClients();
	CheckPolicy();
	CheckTimeoutsAndLimits();
	CheckNickFolding();
	Require(HybridAvailable(), "the bundled OpenSSL has ML-KEM-768");
	CheckHybridVectors();
	CheckHybridParsing();
	CheckHybridParts();
	CheckHybridTampering();
	CheckOfferRemoved();
	CheckHybridNegotiation();
	CheckHybridSimultaneousAndConsent();
	CheckHybridLimits();
	const std::string path = argv[1];
	CheckVerifiedFlag(std::wstring(path.begin(), path.end()));
	std::cout << "FiSH AEAD key exchange tests passed (" << s_checks << " checks)\n";
	return 0;
}
