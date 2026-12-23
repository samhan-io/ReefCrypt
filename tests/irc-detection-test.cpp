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
static char* Incoming(HANDLE, const char* a_line, size_t) { return Mark(a_line, "<in>"); }
static char* Outgoing(HANDLE, const char* a_line, size_t) { return Mark(a_line, "<out>"); }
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
			m_socket.OnPassedThrough(a_data.back());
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
	l_http.Send("GET / HTTP/1.1\r\n");
	l_file.Send(l_binary);
	Check(l_http.IsOther() && l_file.IsOther(), "ruled out, so nothing more is collected");
}


int main()
{
	TestRegistration();
	TestReceived();
	TestStartTls();
	TestProxies();
	TestOther();
	if(!s_failures)
		std::puts("IRC detection tests passed");
	return s_failures ? 1 : 0;
}
