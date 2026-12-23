// How fish_inject recognizes an IRC connection, with a stand-in for the engine. The rule: only what
// mIRC sends counts, and nothing that a server or a proxy sends can turn the engine off.
#include "inject-main.h"
#include "inject-socket.h"
#include <cstdio>
#include <string>
#include <vector>

using namespace std::string_literals;

static int s_failures = 0;

static void Check(bool a_ok, const std::string& a_what)
{
	if(!a_ok)
	{
		std::fprintf(stderr, "FAIL: %s\n", a_what.c_str());
		++s_failures;
	}
}


// Puts a mark before every message, so that a line that passes the engine by is noticed.
static char* Mark(const char* a_line, const char* a_mark)
{
	const std::string l_line(a_line);
	const size_t l_pos = l_line.find("PRIVMSG ");
	const size_t l_text = l_pos == std::string::npos ? l_pos : l_line.find(" :", l_pos);
	return l_text == std::string::npos ? nullptr : _strdup((l_line.substr(0, l_text + 2) + a_mark + l_line.substr(l_text + 2)).c_str());
}
static std::vector<std::string> s_received;
static char* Incoming(HANDLE, const char* a_line, size_t)
{
	s_received.push_back(a_line);
	return s_received.back().ends_with(" NICK HIDE\r\n") ? _strdup("") : Mark(a_line, "<in>");
}
// Leaves #open alone, like a channel without a key.
static char* Outgoing(HANDLE, const char* a_line, size_t) { return std::string(a_line).find("PRIVMSG #open ") == std::string::npos ? Mark(a_line, "<out>") : nullptr; }
static void Closed(HANDLE) {}
static void Free(const char* a_string) { std::free(const_cast<char*>(a_string)); }

static const fish_inject_engine_t s_engine = { FISH_INJECT_ENGINE_VERSION, Incoming, Outgoing, Closed, Free, false, "test" };


// The same steps as the hooks in inject-main.cpp.
class Connection
{
public:
	Connection() : m_engines(std::make_shared<CInjectEngines>()), m_socket(1, m_engines) { m_engines->Register(nullptr, &s_engine); }

	// What reaches the server.
	std::string Send(const std::string& a_data)
	{
		if(m_socket.GetState() == MSCK_NOT_IRC || !m_socket.OnSending(m_tls, a_data.data(), a_data.size()))
			return a_data;
		return m_socket.GetSendBuffer();
	}

	// What reaches mIRC.
	std::string Receive(const std::string& a_data)
	{
		if(m_socket.GetState() != MSCK_IRC_IDENTIFIED)
		{
			m_socket.OnPassedThrough(a_data.data(), a_data.size());
			return a_data;
		}
		m_socket.OnReceiving(m_tls, a_data.data(), a_data.size());
		return m_socket.HasReceivedLine() ? m_socket.ReadFromRecvBuffer(1 << 20) : "";
	}

	void Handshake()
	{
		const std::string l_hello = "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03"s + std::string(500, '\x7f');
		Check(Send(l_hello) == l_hello && m_socket.IsSSL() && m_socket.GetState() == MSCK_TLS_HANDSHAKE, "a TLS handshake is recognized");
		m_socket.OnSSLHandshakeComplete();
		m_tls = true;
	}

	bool IsIrc() const { return m_socket.GetState() == MSCK_IRC_IDENTIFIED; }
	bool IsOther() const { return m_socket.GetState() == MSCK_NOT_IRC; }
	bool IsWebSocket() const { return m_socket.GetState() == MSCK_WEBSOCKET; }

	void CheckEngine(const std::string& a_what)
	{
		Check(IsIrc(), a_what + ": recognized");
		Check(Send("PRIVMSG #c :secret\r\n") == "PRIVMSG #c :<out>secret\r\n", a_what + ": the engine sees what is sent");
		Check(Receive(":a!b@c PRIVMSG #c :hi\r\n") == ":a!b@c PRIVMSG #c :<in>hi\r\n", a_what + ": the engine sees what is received");
	}

private:
	PInjectEngines m_engines;
	CSocketInfo m_socket;
	bool m_tls = false;
};

static const std::string REGISTER = "NICK me\r\nUSER me 0 * :me\r\n";
static const std::string FLOOD = [] {
	std::string l_lines;
	for(int i = 0; i < 1000; ++i)
		l_lines += ":srv NOTICE * :*** Looking up your hostname\r\n";
	return l_lines;
}();


static void TestRegistration()
{
	const std::pair<const char*, std::vector<std::string>> l_cases[] = {
		{ "CAP LS", { "CAP LS\r\n" } },
		{ "CAP LS 302", { "CAP LS 302\r\n" } },
		{ "LF only", { "CAP LS 302\n" } },
		{ "NICK and USER", { REGISTER } },
		{ "NICK and USER in two packets", { "NICK me\r\n", "USER me 0 * :me\r\n" } },
		{ "PASS first", { "PASS secret\r\n", REGISTER } },
		{ "USER first", { "USER me 0 * :my name\r\n", "NICK me\r\n" } },
		{ "WEBIRC first", { "WEBIRC pw gw host 127.0.0.1\r\n", "CAP LS 302\r\n" } },
		{ "the answer to an early PING", { "PONG :x\r\n", "CAP LS 302\r\n" } },
		{ "a long answer to an early PING", { "PONG :" + std::string(9000, 'x') + "\r\n", "CAP LS 302\r\n" } },
		{ "an early PING that looks like HTTP", { "PONG :x HTTP/1.1\r\n", "CAP LS 302\r\n" } },
		{ "the answer to an early CTCP", { "NOTICE srv :\1VERSION mIRC\1\r\n", "CAP LS 302\r\n" } },
		{ "unknown lines first", { "foo\r\n", "bar baz\r\n", "CAP LS 302\r\n" + REGISTER } },
		{ "an unknown line in the same packet", { "foo\r\nCAP LS 302\r\n" + REGISTER } },
		{ "split in a line", { "CAP LS 302\r\nNI", "CK me\r\nUSER me 0 * :me\r\n" } },
		{ "split after the registration", { REGISTER + "MO", "DE me +i\r\n" } },
		{ "lower case from a script", { "nick me\r\nuser me 0 * :me\r\n" } },
		{ "only USERHOST", { "user me x x x\r\n", "USERHOST me\r\n" } },
	};
	for(const bool l_tls : { false, true })
	{
		for(const auto& [l_name, l_packets] : l_cases)
		{
			const std::string l_what = l_name + (l_tls ? " (TLS)"s : ""s);
			Connection l_connection;
			if(l_tls)
				l_connection.Handshake();
			for(const auto& l_packet : l_packets)
			{
				Check(l_connection.Receive(FLOOD) == FLOOD || l_connection.IsIrc(), l_what + ": early lines pass");
				Check(l_connection.Send(l_packet) == l_packet, l_what + ": the registration is unchanged");
			}
			l_connection.CheckEngine(l_what);

			Connection l_bytes;
			if(l_tls)
				l_bytes.Handshake();
			std::string l_sent, l_all;
			for(const auto& l_packet : l_packets)
				l_all += l_packet;
			for(const char l_char : l_all)
				l_sent += l_bytes.Send(std::string(1, l_char));
			Check(l_sent == l_all, l_what + ": unchanged in single bytes");
			l_bytes.CheckEngine(l_what + " in single bytes");
		}
	}

	Connection l_connection;
	Check(l_connection.Send("CAP LS 302\r\nPRIVMSG x :secret\r\n") == "CAP LS 302\r\nPRIVMSG x :<out>secret\r\n", "a message in the packet of the registration");
}


static void TestReceived()
{
	// mIRC has the start of the line, so the rest is not a line of its own.
	Connection l_split;
	l_split.Receive(":srv NOTICE * :half ");
	l_split.Send("CAP LS 302\r\n");
	Check(l_split.Receive(":a!b@c PRIVMSG me :x").empty(), "the rest of a line waits for its end");
	Check(l_split.Receive("y\r\n:a!b@c PRIVMSG me :z\r\n") == ":a!b@c PRIVMSG me :xy\r\n:a!b@c PRIVMSG me :<in>z\r\n", "only whole lines reach the engine");

	Connection l_whole;
	l_whole.Receive(":srv NOTICE * :whole\r\n");
	l_whole.Send("CAP LS 302\r\n");
	l_whole.CheckEngine("after a whole line");
}


static void TestStartTls()
{
	Connection l_accepted;
	l_accepted.Send("CAP LS 302\r\n");
	l_accepted.Send("CAP END\r\nSTARTTLS\r\n");
	Check(l_accepted.Receive(FLOOD) == FLOOD, "lines during STARTTLS reach mIRC");
	Check(l_accepted.Receive(":a!b@c PRIVMSG me :x\r\n") == ":a!b@c PRIVMSG me :<in>x\r\n", "lines during STARTTLS reach the engine");
	l_accepted.Receive(":srv 670 me :go ahead\r\n:a!b@c PRIVMSG me :injec");
	l_accepted.Handshake();
	l_accepted.CheckEngine("after STARTTLS");

	Connection l_refused;
	l_refused.Send("CAP LS 302\r\n");
	l_refused.Send("STARTTLS\r\n");
	l_refused.Receive(FLOOD);
	Check(l_refused.Send("PRIVMSG x :a\r\n") == "PRIVMSG x :<out>a\r\n", "a message right after STARTTLS");
	l_refused.CheckEngine("after a refused STARTTLS");
}


static void TestProxies()
{
	const std::string l_socks5 = "\x05\x02\x00\x02"s;
	const std::string l_ipv4 = "\x05\x01\x00\x01\x7f\x00\x00\x01\x1a\x0b"s;
	const std::string l_domain = "\x05\x01\x00\x03\x04host\x1a\x0b"s;
	const std::string l_ipv6 = "\x05\x01\x00\x04"s + std::string(16, '\n') + "\x1a\x0b"s;
	const std::string l_password = "\x01\x04user\x04pass"s;
	const std::pair<const char*, std::vector<std::string>> l_cases[] = {
		{ "SOCKS4", { "\x04\x01\x1a\x0b\x7f\x00\x00\x01user\0"s } },
		{ "SOCKS4 without a name", { "\x04\x01\x1a\x0b\x7f\x00\x00\x01\0"s } },
		{ "SOCKS4a", { "\x04\x01\x1a\x0b\x00\x00\x00\x01user\0irc.example\0"s } },
		{ "SOCKS5", { l_socks5, l_ipv4 } },
		{ "SOCKS5 with a host name", { l_socks5, l_domain } },
		{ "SOCKS5 with IPv6", { l_socks5, l_ipv6 } },
		{ "SOCKS5 with a password", { l_socks5, l_password, l_ipv4 } },
		{ "HTTP", { "CONNECT irc.example:6667 HTTP/1.0\r\n\r\n" } },
		{ "HTTP with a password", { "CONNECT irc.example:6667 HTTP/1.0\r\nProxy-Authorization: Basic eDp5\r\n\r\n" } },
	};
	// Good, bad, short, long and endless answers: none of them counts.
	const std::vector<std::string> l_answers = { "\0"s, "\x05\x00"s, "HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 500 x\r\n", FLOOD, std::string(100000, '\0') };
	for(const auto& [l_name, l_requests] : l_cases)
		for(const bool l_tls : { false, true })
			for(const bool l_bytes : { false, true })
				for(const auto& l_answer : l_answers)
				{
					const std::string l_what = l_name + (l_tls ? " and TLS"s : ""s) + (l_bytes ? " in single bytes" : "");
					Connection l_connection;
					for(const auto& l_request : l_requests)
					{
						if(l_bytes)
							for(const char l_char : l_request)
								Check(l_connection.Send(std::string(1, l_char)) == std::string(1, l_char), l_what + ": unchanged");
						else
							Check(l_connection.Send(l_request) == l_request, l_what + ": unchanged");
						Check(l_connection.Receive(l_answer) == l_answer, l_what + ": the answer passes");
					}
					if(l_tls)
						l_connection.Handshake();
					Check(l_connection.Send("CAP LS 302\r\n") == "CAP LS 302\r\n", l_what + ": unchanged registration");
					l_connection.Receive("CAP * LS :\r\n"); // Can be the rest of the proxy's answer.
					l_connection.CheckEngine(l_what);
				}
}


static void TestOther()
{
	std::string l_binary;
	unsigned int l_random = 1;
	for(int i = 0; i < 1000000; ++i)
		l_binary += static_cast<char>((l_random = l_random * 1103515245 + 12345) >> 16);
	const std::string l_message = "PRIVMSG #c :secret\r\n";
	const std::string l_text = "USER guide\nUSER bob\nNICK bob\nUser must log in first\nCAP and gown\nuser a is an admin\n" + l_message;
	const std::pair<const char*, std::vector<std::string>> l_cases[] = {
		{ "HTTP", { "GET /x HTTP/1.1\r\nHost: h\r\n\r\n", REGISTER, l_message } },
		{ "HTTP with a long header", { "GET /x HTTP/1.1\r\n", "Cookie: " + std::string(70000, 'x'), "\r\n\r\n", REGISTER, l_message } },
		{ "a WebSocket of a script", { "GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: chat\r\nX: .ircv3.net\r\n\r\n", l_message, "\x82\x85" "abcdefghi" } },
		{ "a WebSocket without a protocol", { "GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n", l_message } },
		{ "HTTP that names the protocol", { "GET / HTTP/1.1\r\nSec-WebSocket-Protocol: text.ircv3.net\r\n\r\n", l_message } },
		{ "HTTP in one packet", { "POST /x HTTP/1.1\r\nHost: h\r\n\r\n" + REGISTER + l_message } },
		{ "FTP", { "USER bob\r\n", "PASS x\r\n", "STOR x\r\n", l_message } },
		{ "SMTP", { "EHLO me\r\n", "MAIL FROM:<a>\r\n", l_text } },
		{ "chat", { "hello there\n", "nick bob\n", "pass the salt\n", "cap it at ten\n", l_message } },
		{ "binary data", { l_binary, REGISTER, l_message } },
		{ "DCC acknowledgements", { "\0\0\x10\0"s, "\0\0\x20\0"s, REGISTER, l_message } },
		{ "text file", { l_text, l_text, "the end" } },
		{ "text file with a registration", { "RFC\n" + REGISTER + "is how to register\n", l_message, "the end" } },
		{ "text without a line end", { std::string(9000, 'x'), std::string(9000, 'x'), l_message } },
		{ "starts like SOCKS5", { "\x05\x01\x00\x07"s + l_binary, l_message } },
		{ "starts like SOCKS4", { "\x04\x01"s + std::string(9000, 'x'), l_message } },
	};
	for(const bool l_tls : { false, true })
	{
		for(const auto& [l_name, l_packets] : l_cases)
		{
			Connection l_connection;
			if(l_tls)
				l_connection.Handshake();
			for(const auto& l_packet : l_packets)
			{
				Check(l_connection.Send(l_packet) == l_packet, l_name + ": sent unchanged"s);
				Check(l_connection.Receive(l_packet) == l_packet, l_name + ": received unchanged"s);
			}
			Check(!l_connection.IsIrc(), l_name + ": not IRC"s);
		}
	}

	std::string l_lines;
	for(int i = 0; i < 200; ++i)
		l_lines += "User must log in\n";
	Connection l_text_file;
	Check(l_text_file.Send(l_lines) == l_lines && l_text_file.IsOther(), "a longer text is ruled out");

	Connection l_http, l_file;
	l_http.Send("GET / HTTP/1.1\r\nHost: h\r\n\r\n");
	l_file.Send(l_binary);
	Check(l_http.IsOther() && l_file.IsOther(), "ruled out, so nothing more is collected");
}


// A frame. mIRC masks its frames, servers do not.
static std::string Frame(const std::string& a_text, bool a_masked = true, int a_first = 0x82)
{
	std::string l_frame(1, static_cast<char>(a_first));
	const char l_mask = a_masked ? '\x80' : '\0';
	if(a_text.size() < 126)
		l_frame += static_cast<char>(a_text.size() | l_mask);
	else if(a_text.size() < 65536)
		l_frame += static_cast<char>(126 | l_mask);
	else
		l_frame += static_cast<char>(127 | l_mask) + "\0\0\0\0\0"s + static_cast<char>(a_text.size() >> 16);
	if(a_text.size() >= 126)
		l_frame += { static_cast<char>(a_text.size() >> 8), static_cast<char>(a_text.size()) };
	const std::string l_key = a_masked ? "\x9f\x00\x0a\xff"s : "\0\0\0\0"s;
	if(a_masked)
		l_frame += l_key;
	for(size_t i = 0; i < a_text.size(); ++i)
		l_frame += static_cast<char>(a_text[i] ^ l_key[i % 4]);
	return l_frame;
}

// What mIRC 7.86 sends for ws://irc.example/chat, and an answer.
static const std::string UPGRADE = "GET /chat HTTP/1.1\r\nHost: irc.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
	"Sec-WebSocket-Key: JDguff9Nc/Jap7Y8s7n2Qg==\r\nSec-WebSocket-Version: 13\r\n"
	"Sec-WebSocket-Protocol: binary.ircv3.net,text.ircv3.net\r\nOrigin: *\r\n\r\n";
static const std::string SWITCHING = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
static const std::string CLOSE = "\x88\x80\0\0\0\0"s;


static void TestWebSocket()
{
	const std::string l_register = Frame("CAP LS 302") + Frame("NICK me") + Frame("USER me 0 * :me");
	const std::string l_secret = Frame("PRIVMSG #c :secret"), l_open = Frame("PRIVMSG #open :text");
	for(const bool l_tls : { false, true })
		for(const size_t l_size : { 1, 7, 20, 100000 })
		{
			const std::string l_what = "WebSocket in packets of " + std::to_string(l_size) + (l_tls ? " (TLS)" : "");
			Connection l_connection;
			if(l_tls)
				l_connection.Handshake();
			const auto l_send = [&](const std::string& a_data) {
				std::string l_sent;
				for(size_t i = 0; i < a_data.size(); i += l_size)
					l_sent += l_connection.Send(a_data.substr(i, l_size));
				return l_sent;
			};
			const auto l_receive = [&](const std::string& a_data) {
				for(size_t i = 0; i < a_data.size(); i += l_size)
					Check(l_connection.Receive(a_data.substr(i, l_size)) == a_data.substr(i, l_size), l_what + ": received unchanged");
			};
			Check(l_send(UPGRADE) == UPGRADE && l_connection.IsWebSocket(), l_what + ": the request of mIRC");
			s_received.clear();
			l_receive(SWITCHING + Frame(":srv 001 me :Hi", false) + Frame(":a!b@c PRIVMSG me : 005 x", false) + Frame("hi", false, 0x89)
				+ Frame("@t=1 :srv 005 me NETWORK=A", false, 0x01) + Frame("hi", false, 0x89) + Frame("BC :x\r\n:srv 005 me B=1 :y\r\n", false, 0x80)
				+ Frame(":srv 005 me " + std::string(200, 'x'), false, 0x81));
			Check(s_received == std::vector<std::string>{ ":srv 001 me :Hi\r\n", "@t=1 :srv 005 me NETWORK=ABC :x\r\n", ":srv 005 me B=1 :y\r\n", ":srv 005 me " + std::string(200, 'x') + "\r\n" },
				l_what + ": the engine learns the network");
			s_received.clear();
			l_receive(Frame(":a!b@c NICK d", false) + Frame(" @t=1  :a!b@c  ni\rck :e\0 x"s, false) + Frame(":a!b@c PRIVMSG me :x NICK y", false) + Frame(":a NICKS d", false) + Frame("@t=1 : a!b@c NICK f", false) + Frame(": NICK g", false));
			Check(s_received == std::vector<std::string>{ ":a!b@c NICK d\r\n", " @t=1  :a!b@c  nick :e\r\n", "@t=1 : a!b@c NICK f\r\n" }, l_what + ": the engine sees nick changes");
			Check(l_send(l_register) == l_register, l_what + ": the registration is unchanged");
			Check(l_send(l_secret).empty(), l_what + ": a message with a key is not sent");
			Check(l_send(l_open + l_secret + l_open) == l_open + l_open, l_what + ": the others are unchanged");
			const std::string l_long = Frame("PRIVMSG #open :" + std::string(70000, 'x')) + Frame("", true, 0x8a);
			Check(l_send(l_long) == l_long, l_what + ": a long message and a pong are unchanged");
			for(const std::string l_text : { "PRIVMSG #open,#c :secret", "PRIVMSG #open :x\r\nPRIVMSG #c :secret", "PRIVMSG #open :x\rPRIVMSG #c :secret", "@a=b PRIVMSG #c :secret\r\n" })
				Check(l_send(Frame(l_text)).empty(), l_what + ": not sent: " + l_text);

			// In several frames, with a pong between them.
			const std::string l_pong = Frame("x", true, 0x8a);
			Check(l_send(Frame("PRIVMSG #", true, 0x02) + l_pong + Frame("c :secret", true, 0x80)) == l_pong, l_what + ": a message in several frames is not sent");
			const std::string l_start = Frame("PRIVMSG #op", true, 0x02), l_end = Frame("en :x", true, 0x80);
			Check(l_send(l_start + l_pong + l_end) == l_pong + l_start + l_end, l_what + ": other messages in several frames are unchanged");
		}

	// Whatever cannot be read ends the connection, and nothing follows.
	for(const std::string l_bad : { "PRIVMSG #c :secret\r\n"s, Frame("x", true, 0xc2), Frame("x", true, 0x80), Frame("x", true, 0x83), Frame("x", true, 0x02) + Frame("x"),
		"\x82\xff\0\0\0\0\0\x20\0\0"s, "\x82\xff\x7f\xff\xff\xff\xff\xff\xff\xff"s, Frame(std::string(126, 'x'), true, 0x89) })
	{
		Connection l_sent;
		l_sent.Send(UPGRADE);
		Check(l_sent.Send(l_open + l_bad) == l_open + CLOSE && l_sent.Send(l_open).empty(), "what mIRC sends cannot be read");

		Connection l_received;
		l_received.Send(UPGRADE);
		Check(l_received.Receive(SWITCHING + l_bad) == SWITCHING + l_bad, "a wrong answer passes");
		Check(l_received.Send(l_open) == CLOSE && l_received.Send(l_open).empty(), "what the server sends cannot be read");
	}

	// A line that the engine wants to hide from mIRC ends the connection.
	Connection l_hidden;
	l_hidden.Send(UPGRADE);
	const std::string l_shown = SWITCHING + Frame(":a!b@c NICK HIDE", false);
	Check(l_hidden.Send(l_open) == l_open && l_hidden.Receive(l_shown) == l_shown, "mIRC gets the line");
	Check(l_hidden.Send(l_open) == CLOSE && l_hidden.Send(l_open).empty(), "nothing is sent after a line that should be hidden");

	// No answer of the server changes what this connection is.
	for(const std::string l_answer : { "HTTP/1.1 400 x\r\n\r\n"s, "HTTP/1.1 101"s, FLOOD, std::string(70000, 'x') })
	{
		Connection l_connection;
		l_connection.Send(UPGRADE.substr(0, 20));
		l_connection.Receive(l_answer);
		l_connection.Send(UPGRADE.substr(20));
		l_connection.Receive(l_answer);
		Check(l_connection.IsWebSocket() && l_connection.Send(l_secret).find(l_secret) == std::string::npos, "a message with a key after a false answer");
	}

	Connection l_proxy;
	l_proxy.Send("CONNECT irc.example:80 HTTP/1.0\r\n\r\n");
	l_proxy.Send(UPGRADE);
	Check(l_proxy.IsWebSocket(), "WebSocket through a proxy");
}


int main()
{
	TestRegistration();
	TestReceived();
	TestStartTls();
	TestProxies();
	TestOther();
	TestWebSocket();
	if(!s_failures)
		std::puts("IRC detection tests passed");
	return s_failures ? 1 : 0;
}
