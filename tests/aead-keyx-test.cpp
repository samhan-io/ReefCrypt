// Unit tests for the FiSH-AEAD-KX1 key exchange (docs/fish-aead-keyx-v1.md).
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
	const std::string path = argv[1];
	CheckVerifiedFlag(std::wstring(path.begin(), path.end()));
	std::cout << "FiSH AEAD key exchange tests passed (" << s_checks << " checks)\n";
	return 0;
}
