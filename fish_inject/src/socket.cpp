#include "inject-main.h"
#include "inject-socket.h"
#include <algorithm>
#include <set>
#include <vector>


CSocketInfo::CSocketInfo(SOCKET s, const PInjectEngines& engines) :
	m_socket(s),
	m_engines(engines),
	m_state(MSCK_INITIALIZING),
	m_ssl(false), m_usedSTARTTLS(false),
	m_firstLine(true), m_longLine(false), m_registering(false), m_socks5(false), m_midLine(false), m_skipLine(false), m_skipReported(false), m_unknownLines(0),
	m_webSocketOpen(false), m_webSocketBroken(false),
	m_linesSent(0), m_linesReceived(0),
	m_linesEncrypted(0), m_linesDecrypted(0)
{
	INJECT_DEBUG_MSG("NEW CONNECTION");
}


void CSocketInfo::OnSSLHandshakeComplete()
{
	INJECT_DEBUG_MSG("");

	if (m_state == MSCK_TLS_HANDSHAKE)
	{
		m_state = m_usedSTARTTLS ? MSCK_IRC_IDENTIFIED : MSCK_INITIALIZING;
		m_midLine = false;
	}
}


// A ClientHello, which is always shorter than 64 KB. mIRC cannot send NUL in an IRC line.
static bool IsClientHello(const char* a_data, size_t a_len)
{
	// http://en.wikipedia.org/wiki/Transport_Layer_Security#TLS_record
	return a_len > 6 && a_data[0] == 22 && a_data[1] == 3 && a_data[5] == 1 && a_data[6] == 0;
}


static std::vector<std::string> SplitWords(const std::string& a_line)
{
	std::vector<std::string> words;
	for (size_t start = a_line.find_first_not_of(" \r"); start != std::string::npos;)
	{
		const size_t end = std::min(a_line.find_first_of(" \r", start), a_line.size());
		words.push_back(a_line.substr(start, end - start));
		start = a_line.find_first_not_of(" \r", end);
	}
	return words;
}


// Lines that an IRC client needs to register, and no other protocol has. FTP and POP3 also have
// USER, but with a single name. Scripts can register in lower case. mIRC sends USERHOST by itself
// after the welcome, which is a second chance to notice an unusual registration.
static bool IsRegistration(const std::vector<std::string>& a_words)
{
	const auto is = [&a_words](size_t a_pos, const char* a_text) { return _stricmp(a_words[a_pos].c_str(), a_text) == 0; };

	if (a_words.size() >= 5 && is(0, "USER"))
		return a_words[0] == "USER" || a_words[4][0] == ':';
	if (a_words.size() < 2)
		return false;
	if (is(0, "CAP"))
		return is(1, "LS") || is(1, "LIST") || is(1, "REQ") || is(1, "END");
	return a_words.size() == 2 && a_words[0] == "USERHOST";
}


// The method matters: a server chooses the words of the PONG that mIRC answers to a PING.
static bool IsHttpRequest(const std::vector<std::string>& a_words)
{
	static const char* const METHODS[] = { "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS" };
	return a_words.size() >= 3 && a_words.back().compare(0, 5, "HTTP/") == 0
		&& std::find(std::begin(METHODS), std::end(METHODS), a_words[0]) != std::end(METHODS);
}


// The WebSocket request that mIRC sends for a server address with ws: or wss:. It asks for
// "binary.ircv3.net,text.ircv3.net", which no other use of WebSocket does.
static bool IsIrcWebSocketRequest(const std::string& a_head)
{
	bool upgrade = false, irc = false;
	for (size_t start = 0, end; (end = a_head.find("\r\n", start)) != std::string::npos; start = end + 2)
	{
		std::string line = a_head.substr(start, end - start);
		std::transform(line.begin(), line.end(), line.begin(), [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
		const auto has = [&line](const char* a_name, const char* a_value) {
			return line.compare(0, strlen(a_name), a_name) == 0 && line.find(a_value, strlen(a_name)) != std::string::npos;
		};
		upgrade = upgrade || has("upgrade:", "websocket");
		irc = irc || has("sec-websocket-protocol:", ".ircv3.net");
	}
	return upgrade && irc;
}


// Commands are in capitals. Text files and chats rarely look like that.
static bool IsCommand(const std::string& a_word)
{
	return a_word.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == std::string::npos;
}


// The size of the complete proxy request at the start of a_data, 0 if it is incomplete, or npos if
// there is none. ar_socks5 is true between the greeting and the last request of SOCKS5.
static size_t GetProxyRequestSize(const std::string& a_data, bool& ar_socks5)
{
	const auto byte = [&a_data](size_t a_pos) { return a_pos < a_data.size() ? static_cast<unsigned char>(a_data[a_pos]) : 0u; };
	const auto complete = [&a_data](size_t a_size) { return a_data.size() >= a_size ? a_size : 0; };

	if (ar_socks5 && byte(0) == 1) // user name and password
	{
		const size_t password = 2 + byte(1);
		return a_data.size() > password ? complete(password + 1 + byte(password)) : 0;
	}
	if (ar_socks5 && byte(0) == 5)
	{
		if (a_data.size() < 5)
			return 0;
		const size_t address = byte(3) == 1 ? 4 : byte(3) == 4 ? 16 : 1 + byte(4);
		const size_t size = complete(4 + address + 2);
		if (size)
			ar_socks5 = false;
		return size;
	}
	if (byte(0) == 5)
	{
		const size_t size = a_data.size() < 2 ? 0 : complete(2 + byte(1));
		if (size)
			ar_socks5 = true;
		return size;
	}
	if (byte(0) == 4 && (a_data.size() < 2 || byte(1) == 1))
	{
		// SOCKS4a: the address 0.0.0.x means that a host name follows the user name.
		const bool name = byte(4) == 0 && byte(5) == 0 && byte(6) == 0 && byte(7) != 0;
		size_t end = a_data.size() < 9 ? std::string::npos : a_data.find('\0', 8);
		if (name && end != std::string::npos)
			end = a_data.find('\0', end + 1);
		return end == std::string::npos ? 0 : end + 1;
	}
	if (a_data.compare(0, 8, std::string("CONNECT ").substr(0, a_data.size())) == 0)
	{
		const size_t end = a_data.find("\r\n\r\n");
		return end == std::string::npos ? 0 : end + 4;
	}
	return std::string::npos;
}


// Decides from the data that mIRC sends whether this is an IRC connection. Nothing that the server
// sends counts, because the server could then turn off the encryption. For the same reason, a line
// that is not known (from a script, for example) does not decide anything: the registration can
// still follow. Called for all data that is sent until there is a decision.
void CSocketInfo::Identify(const char* a_data, size_t a_len)
{
	// Only for a line without an end or an incomplete proxy request.
	const size_t MAX_UNDECIDED = 8192;
	const size_t MAX_HTTP_HEAD = 65536;
	// A script can send some before the registration. A server cannot cause them: mIRC answers with
	// commands in capitals.
	const size_t MAX_UNKNOWN_LINES = 100;

	if (!m_ssl && IsClientHello(a_data, a_len))
	{
		m_ssl = true;
		m_state = MSCK_TLS_HANDSHAKE;
		m_undecided.clear();
		return;
	}
	m_undecided.append(a_data, a_len);

	// What follows the requests to a proxy is what counts, whatever the proxy answers.
	while (m_firstLine && !m_ssl && !m_undecided.empty())
	{
		const size_t size = GetProxyRequestSize(m_undecided, m_socks5);
		if (size == std::string::npos)
			break;
		if (size == 0)
		{
			if (m_undecided.size() > MAX_UNDECIDED)
				Discard();
			return;
		}
		m_undecided.erase(0, size);
	}

	// Binary data. mIRC cannot send NUL in an IRC line.
	if (m_undecided.find('\0') != std::string::npos)
		return Discard();

	size_t start = 0;
	if (m_longLine)
	{
		start = m_undecided.find('\n');
		m_longLine = start == std::string::npos;
		start = m_longLine ? m_undecided.size() : start + 1;
	}
	for (size_t end; (end = m_undecided.find('\n', start)) != std::string::npos; start = end + 1)
	{
		const auto words = SplitWords(m_undecided.substr(start, end - start));
		if (words.empty())
			continue;
		if (m_firstLine && IsHttpRequest(words))
		{
			// Only the complete request tells whether this is IRC over WebSocket.
			const size_t head = m_undecided.find("\r\n\r\n", start);
			if (words[0] == "GET" && head == std::string::npos && m_undecided.size() <= MAX_HTTP_HEAD)
				return;
			if (words[0] != "GET" || head == std::string::npos || head + 4 != m_undecided.size()
				|| !IsIrcWebSocketRequest(m_undecided.substr(start, head + 2 - start)))
				return Discard();
			INJECT_DEBUG_MSG("WebSocket");
			m_state = MSCK_WEBSOCKET;
			m_undecided.clear();
			return;
		}
		m_firstLine = false;
		const bool command = IsCommand(words[0]);
		m_registering = IsRegistration(words) || (m_registering && command);
		if (!m_registering && !command && ++m_unknownLines > MAX_UNKNOWN_LINES)
			return Discard();
	}
	m_undecided.erase(0, start);

	// An IRC connection holds back an incomplete line. Text files would lose their end, so wait for
	// the end of a line.
	if (m_registering && m_undecided.empty() && !m_longLine)
		m_state = MSCK_IRC_IDENTIFIED;
	else if (m_undecided.size() > MAX_UNDECIDED)
	{
		// Do not collect more, but the answer to a long PING must not rule out IRC either.
		m_undecided.clear();
		m_longLine = true;
		m_firstLine = false;
		m_registering = false;
	}
}


// Same rules as FindCommand in fish_10: spaces, "@tags" and ":source" may precede the command.
static size_t FindCommand(const std::string& line)
{
	size_t command = line.find_first_not_of(' ');
	for (const char mark : {'@', ':'})
	{
		if (command != std::string::npos && line[command] == mark)
			command = line.find_first_not_of(' ', line.find(' ', command));
	}
	return command;
}


// Each recipient needs its own engine dispatch: keys and even the engine may differ.
static std::vector<std::string> SplitRecipients(const std::string& line)
{
	const size_t command = FindCommand(line);
	if (command == std::string::npos)
		return {};
	size_t targets = command;
	if (_strnicmp(line.c_str() + command, "PRIVMSG ", 8) == 0)
		targets += 8;
	else if (_strnicmp(line.c_str() + command, "NOTICE ", 7) == 0)
		targets += 7;
	else
		return {};

	const size_t first = line.find_first_not_of(' ', targets);
	const size_t end = line.find(' ', first);
	const size_t message = line.find_first_not_of(' ', end);
	if (message == std::string::npos || line.find(',', first) >= end)
		return {};

	std::vector<std::string> lines;
	size_t start = first;
	while (start <= end)
	{
		const size_t comma = line.find(',', start);
		const size_t stop = comma < end ? comma : end;
		// Skip empty names. Passing such a list on whole would hide its real targets from the engines.
		if (start != stop)
			lines.push_back(line.substr(0, targets) + line.substr(start, stop - start) + " " + line.substr(message));
		start = stop + 1;
	}
	return lines;
}


// Returns what to send instead of a command, or the command itself if no engine changes anything.
std::string CSocketInfo::ProcessOutgoingCommand(const std::string& a_command)
{
	auto recipients = SplitRecipients(a_command);
	if (recipients.empty())
		recipients.push_back(a_command);

	std::string result;
	bool modified = false;
	for (auto& recipient : recipients)
	{
		if (m_engines->OnOutgoingLine(m_socket, recipient))
		{
			INJECT_DEBUG_MSG("encrypted:");
			INJECT_DEBUG_MSG(recipient);
			++m_linesEncrypted;
			modified = true;
		}
		result += recipient;
	}

	// Keep the original target list when all engines pass it through.
	return modified ? result : a_command;
}


// Where the text of a command starts: ":" or the first word behind the target. Without a text, npos.
// ar_head is everything in front of the text, without spaces at its end, or empty if there is no target.
static size_t FindText(const std::string& line, std::string& ar_head)
{
	ar_head.clear();
	const size_t command = FindCommand(line);
	if (command == std::string::npos)
		return std::string::npos;
	const auto next = [&line](size_t word) { return line.find_first_not_of(" \r\n", line.find(' ', word)); };
	const size_t target = next(command);
	if (target == std::string::npos)
		return target;
	size_t text = next(target);
	// The C commands name a channel between the nick and the text.
	if (text != std::string::npos && line[text] != ':' && (_strnicmp(line.c_str() + command, "CPRIVMSG ", 9) == 0 || _strnicmp(line.c_str() + command, "CNOTICE ", 8) == 0))
		text = next(text);
	ar_head = line.substr(0, text);
	ar_head.erase(ar_head.find_last_not_of(" \r\n") + 1);
	return text;
}


// Whether text behind a CR is a command of its own. Any other word is text that somebody wrote.
static bool StartsWithCommand(const std::string& line)
{
	const size_t start = FindCommand(line);
	if (start == std::string::npos)
		return false;
	const std::string word = line.substr(start, line.find_first_of(" \r\n", start) - start);
	for (const char* known : {"PRIVMSG", "NOTICE", "TOPIC", "CPRIVMSG", "CNOTICE", "SATOPIC", "WALLCHOPS", "WALLHOPS", "WALLVOICES"})
	{
		if (_stricmp(word.c_str(), known) == 0)
			return true;
	}
	for (const char* known : {"JOIN", "PART", "QUIT", "NICK", "MODE", "KICK", "INVITE", "WHO", "WHOIS", "WHOWAS", "NAMES", "LIST", "AWAY", "ISON", "USERHOST",
		"PING", "PONG", "PASS", "USER", "CAP", "AUTHENTICATE", "OPER", "MONITOR", "WATCH", "TAGMSG"})
	{
		if (word == known)
			return true;
	}
	return false;
}


// Many servers also end a line at a lone CR, so other commands can follow it. The names behind the CR are
// not recipients of the command in front. But if text for a recipient is encrypted or blocked, everything
// behind the CR belongs to that text. The others get their own command only, and what follows is sent once.
//
// A command that comes back unchanged does not prove that its recipient has no key: there may be no text,
// or a text that is never encrypted, such as a CTCP request or a key exchange. So the engines first get
// the command with all that follows. If that changes nothing either, and its text does not start like any
// other text, they get what follows as a text of its own. Only a recipient for whom both stay as they are
// is open.
std::string CSocketInfo::ProcessOutgoingLine(const std::string& a_line)
{
	std::string result;
	std::set<std::string> open; // Commands with a recipient that were already found to be open.
	for (size_t start = 0; start < a_line.size();)
	{
		const size_t cr = a_line.find('\r', start);
		if (cr == std::string::npos || cr + 1 == a_line.size() || a_line[cr + 1] == '\n')
			return result + ProcessOutgoingCommand(a_line.substr(start));

		const std::string command = a_line.substr(start, cr + 1 - start);
		start = cr + 1;
		if (command.find_first_not_of(" \r") == std::string::npos)
		{
			result += command;
			continue;
		}
		// The first text or command behind the CR.
		const size_t next = std::min(a_line.find_first_not_of(" \r\n", start), a_line.size());
		const bool textFollows = next < a_line.size() && !StartsWithCommand(a_line.substr(next, a_line.find('\r', next) - next));

		auto recipients = SplitRecipients(command);
		std::string list;
		// A list without a text: what follows can be the text for some of its names.
		if (recipients.empty() && textFollows && FindText(command, list) == std::string::npos)
			recipients = SplitRecipients(list + " \r");
		if (recipients.empty())
			recipients.push_back(command);

		std::string sent;
		bool modified = false, more = false;
		for (const std::string& recipient : recipients)
		{
			std::string head;
			const size_t text = FindText(recipient, head);
			const bool known = open.contains(head);
			if (text != std::string::npos && !known)
			{
				std::string whole = recipient + a_line.substr(start);
				// A text of one word needs no colon, but with the rest it does.
				if (recipient[text] != ':' && recipient.find_first_not_of(" \r", recipient.find_first_of(" \r", text)) == std::string::npos)
					whole.insert(text, 1, ':');
				const std::string processed = ProcessOutgoingCommand(whole);
				if (processed != whole)
				{
					modified = true;
					sent += processed; // Nothing if it is blocked.
					continue;
				}
			}

			std::string processed = ProcessOutgoingCommand(recipient);
			const bool changed = processed != recipient;
			modified |= changed;
			if (changed && processed.empty() && (text != std::string::npos || textFollows))
				continue;

			// The plaintext prefix is removed, so the line gets shorter. Then the user wants plain text.
			const bool plain = changed && processed.find_last_not_of("\r\n") < recipient.find_last_not_of("\r\n");
			const size_t first = text == std::string::npos ? text : text + (recipient[text] == ':');
			const bool ordinary = first < recipient.size() && isalnum(static_cast<unsigned char>(recipient[first])) && recipient.compare(first, 2, "DH") != 0;
			// A server that only knows LF must not read what follows as part of this text.
			if (!changed && recipients.size() > 1)
				processed += '\n';
			if (!known && !plain && !changed && ordinary)
				open.insert(head);
			else if (!known && !plain && !head.empty() && textFollows)
			{
				// The space keeps the text from looking like one that is never encrypted.
				const std::string probe = head + " : " + a_line.substr(next);
				const std::string answer = ProcessOutgoingCommand(probe);
				if (answer != probe)
				{
					modified = true;
					if (!processed.empty() && processed.back() != '\n')
						processed += '\n';
					sent += processed + answer;
					continue;
				}
				open.insert(head);
			}
			sent += processed;
			more = true;
		}
		// Keep the original target list when all engines pass it through.
		result += modified ? sent : command;
		// Everybody got the rest as a part of the message, or nobody gets anything.
		if (!more)
			return result;
	}
	return result;
}


bool CWebSocketReader::Read(const char* a_data, size_t a_len, std::vector<Message>& ar_messages)
{
	// Far more than any IRC line needs.
	const size_t MAX_MESSAGE = 1024 * 1024;

	m_buffer.append(a_data, a_len);

	size_t start = 0;
	const auto byte = [&](size_t a_pos) { return static_cast<unsigned char>(m_buffer[start + a_pos]); };
	while (m_buffer.size() - start >= 2)
	{
		const size_t available = m_buffer.size() - start;
		const int opcode = byte(0) & 0x0f;
		const bool last = (byte(0) & 0x80) != 0, control = opcode >= 8, masked = (byte(1) & 0x80) != 0;
		size_t size = byte(1) & 0x7f, head = 2;
		// mIRC does not ask for extensions, so the reserved bits have no meaning.
		if ((byte(0) & 0x70) != 0 || (opcode > 2 && opcode < 8) || opcode > 10 || (control && (!last || size > 125)))
			return false;
		// Only a message that has begun can continue, and it has to end before the next one.
		if (!control && (opcode == 0) == m_message.raw.empty())
			return false;
		if (size >= 126)
		{
			head += size == 126 ? 2 : 8;
			if (available < head)
				break;
			size = 0;
			for (size_t i = 2; i < head; ++i)
			{
				if (size > MAX_MESSAGE)
					return false;
				size = size << 8 | byte(i);
			}
		}
		if (size + m_message.text.size() > MAX_MESSAGE)
			return false;
		const size_t mask = head;
		head += masked ? 4 : 0;
		if (available < head + size)
			break;

		Message frame{ m_buffer.substr(start, head + size), m_buffer.substr(start + head, size), control };
		for (size_t i = 0; masked && i < size; ++i)
			frame.text[i] ^= m_buffer[start + mask + i % 4];
		start += head + size;
		if (control)
		{
			ar_messages.push_back(std::move(frame));
			continue;
		}
		m_message.raw += frame.raw;
		m_message.text += frame.text;
		if (last)
		{
			ar_messages.push_back(std::move(m_message));
			m_message = {};
		}
	}
	m_buffer.erase(0, start);
	return true;
}


bool CSocketInfo::IsUnchangedByEngines(const std::string& a_text)
{
	for (size_t start = 0; start < a_text.size();)
	{
		const size_t end = std::min(a_text.find('\n', start), a_text.size());
		std::string line = a_text.substr(start, end - start);
		start = end + 1;
		while (!line.empty() && line.back() == '\r')
			line.pop_back();
		if (line.empty())
			continue;
		line += "\r\n";
		++m_linesSent;
		// The engine first gets the whole list of recipients, for a message that names all of them.
		std::string whole = line;
		if (m_engines->OnOutgoingLine(m_socket, whole) || ProcessOutgoingLine(line) != line)
			return false;
	}
	return true;
}


// Messages on WebSocket connections are not encrypted yet. Every message that an engine would
// change is dropped, and the others are sent as they are.
void CSocketInfo::OnSendingWebSocket(const char* a_data, size_t a_len)
{
	m_sendBuffer.clear();
	if (m_webSocketBroken)
		return;

	std::vector<CWebSocketReader::Message> messages;
	const bool readable = m_webSocketReceived.has_value() && m_webSocketSent.Read(a_data, a_len, messages);
	for (const auto& message : messages)
	{
		if (message.control || IsUnchangedByEngines(message.text))
			m_sendBuffer += message.raw;
	}
	if (!readable)
	{
		// Nothing can be checked from here on. Ask the server to close the connection.
		m_webSocketBroken = true;
		m_sendBuffer += std::string("\x88\x80\0\0\0\0", 6);
	}
}


// Only for the lines that tell the engines about the server and about new nicks. mIRC gets the data in any case.
void CSocketInfo::OnReceivingWebSocket(const char* a_data, size_t a_len)
{
	const size_t MAX_HTTP_HEAD = 65536;

	if (!m_webSocketReceived)
		return;

	std::string data(a_data, a_len);
	if (!m_webSocketOpen)
	{
		m_webSocketAnswer += data;
		const size_t end = m_webSocketAnswer.find("\r\n\r\n");
		if (end == std::string::npos)
		{
			if (m_webSocketAnswer.size() > MAX_HTTP_HEAD)
				m_webSocketReceived.reset();
			return;
		}
		data = m_webSocketAnswer.substr(end + 4);
		m_webSocketAnswer.clear();
		m_webSocketOpen = true;
	}

	std::vector<CWebSocketReader::Message> messages;
	if (!m_webSocketReceived->Read(data.data(), data.size(), messages))
		m_webSocketReceived.reset();
	for (const auto& message : messages)
	{
		if (message.control)
			continue;
		for (size_t start = 0; start < message.text.size();)
		{
			const size_t end = std::min(message.text.find('\n', start), message.text.size());
			std::string line = message.text.substr(start, end - start);
			start = end + 1;
			++m_linesReceived;
			// Read the line like mIRC: without any CR, and up to a NUL.
			line.erase(std::min(line.find('\0'), line.size()));
			line.erase(std::remove(line.begin(), line.end(), '\r'), line.end());
			// Unlike a server, it ignores spaces between the ':' and the source.
			size_t command = line.find_first_not_of(' ');
			if (command != std::string::npos && line[command] == '@')
				command = line.find_first_not_of(' ', line.find(' ', command));
			if (command != std::string::npos && line[command] == ':')
				command = line.find_first_not_of(' ', line.find(' ', line.find_first_not_of(' ', command + 1)));
			command = std::min(command, line.size());
			if (line.compare(command, 4, "001 ") == 0 || line.compare(command, 4, "005 ") == 0 || _strnicmp(line.c_str() + command, "NICK ", 5) == 0)
			{
				line += "\r\n";
				// The engine wants to hide this line, but mIRC already has it. Send nothing more, see OnSendingWebSocket.
				if (m_engines->OnIncomingLine(m_socket, line) && line.empty())
					return m_webSocketReceived.reset();
			}
		}
	}
}


/**
 * Please make sure a_data is valid before calling me.
 * @return Modified data placed in m_sendBuffer yes/no
 **/
bool CSocketInfo::OnSending(bool a_ssl, const char* a_data, size_t a_len)
{
	_ASSERT(!a_ssl || m_ssl);

	// SSL_write can also finish the handshake by itself.
	if (a_ssl)
		OnSSLHandshakeComplete();

	if (m_state == MSCK_INITIALIZING)
	{
		Identify(a_data, a_len);
	}
	else if (m_state == MSCK_IRC_IDENTIFIED && !m_ssl && IsClientHello(a_data, a_len))
	{
		INJECT_DEBUG_MSG("STARTTLS");

		m_ssl = true;
		m_usedSTARTTLS = true;
		m_state = MSCK_TLS_HANDSHAKE;
		// What arrived in plain text must not appear on the encrypted connection.
		m_receivingBuffer.clear();
		m_receivedBuffer.clear();
		m_skipLine = false;
		m_sendingBuffer.clear();
	}

	else if (m_state == MSCK_WEBSOCKET)
	{
		OnSendingWebSocket(a_data, a_len);
		return true;
	}

	if(m_state == MSCK_IRC_IDENTIFIED)
	{
		m_sendingBuffer.append(a_data, a_len);

		std::string l_chunk;
		std::string::size_type l_pos;
		while((l_pos = m_sendingBuffer.find("\n")) != std::string::npos)
		{
			std::string l_line = m_sendingBuffer.substr(0, l_pos + 1);
			m_sendingBuffer.erase(0, l_pos + 1);

			INJECT_DEBUG_MSG(l_line);

			l_chunk += ProcessOutgoingLine(l_line);
			++m_linesSent;
		}

		m_sendBuffer = l_chunk;

		return true;
	}

	return false;
}


// For data that goes to mIRC as it is, because this is not known to be an IRC connection (yet).
void CSocketInfo::OnPassedThrough(const char* a_data, size_t a_len)
{
	m_midLine = a_data[a_len - 1] != '\n';
	if (m_state == MSCK_WEBSOCKET)
		OnReceivingWebSocket(a_data, a_len);
}


// Only for IRC connections.
void CSocketInfo::OnReceiving(bool a_ssl, const char* a_data, size_t a_len)
{
	_ASSERT(m_ssl == a_ssl);

	if (m_state != MSCK_IRC_IDENTIFIED)
		return;

	if (m_midLine)
	{
		// mIRC already has the start of this line. The rest alone could look like another line.
		const char* const l_end = std::find(a_data, a_data + a_len, '\n');
		const size_t l_rest = l_end - a_data + (l_end != a_data + a_len ? 1 : 0);
		m_receivedBuffer.append(a_data, l_rest);
		if (l_end == a_data + a_len)
			return;
		m_midLine = false;
		a_data += l_rest;
		a_len -= l_rest;
	}

	if (m_skipLine)
	{
		const char* const l_end = std::find(a_data, a_data + a_len, '\n');
		if (l_end == a_data + a_len)
			return;
		m_skipLine = false;
		a_len -= l_end + 1 - a_data;
		a_data = l_end + 1;
	}

	size_t l_start = 0;
	std::string::size_type l_pos = m_receivingBuffer.size(); // No LF in front of this.
	m_receivingBuffer.append(a_data, a_len);

	for (; (l_pos = m_receivingBuffer.find('\n', l_pos)) != std::string::npos; l_start = ++l_pos)
	{
		std::string l_line = m_receivingBuffer.substr(l_start, l_pos + 1 - l_start);

		INJECT_DEBUG_MSG(l_line);

		++m_linesReceived;

		if (m_engines->OnIncomingLine(m_socket, l_line))
		{
			INJECT_DEBUG_MSG("decrypted:");
			INJECT_DEBUG_MSG(l_line);

			++m_linesDecrypted;
		}

		m_receivedBuffer += l_line;
	}
	m_receivingBuffer.erase(0, l_start);

	// Far more than any line, with all its tags. Without the check by the engine, no part of it may reach mIRC.
	constexpr size_t MAX_LINE = 1024 * 1024;
	if (m_receivingBuffer.size() > MAX_LINE)
	{
		m_receivingBuffer = {};
		m_skipLine = true;
		if (!m_skipReported)
			m_receivedBuffer += ":ReefCrypt NOTICE * :*** ReefCrypt: the server sent a line of more than 1 MiB. It is not shown.\r\n";
		m_skipReported = true;
	}
}


std::string CSocketInfo::GetSendBuffer()
{
	return std::move(m_sendBuffer);
}


bool CSocketInfo::HasReceivedLine() const
{
	return (m_receivedBuffer.find("\n") != std::string::npos);
}


std::string CSocketInfo::ReadFromRecvBuffer(size_t a_max)
{
	std::string l_tmp = m_receivedBuffer.substr(0, a_max);
	m_receivedBuffer.erase(0, a_max);
	return std::move(l_tmp);
}


void CSocketInfo::Discard()
{
	INJECT_DEBUG_MSG("");

	m_state = MSCK_NOT_IRC;
	m_undecided.clear();
}


std::string CSocketInfo::GetStats() const
{
	std::stringstream s;

	s << "[" << GetState() << (m_ssl ? "S" : "") << " s:" << m_linesSent << " r:" << m_linesReceived << " e:" << m_linesEncrypted << " d:" << m_linesDecrypted << "]";

	return s.str();
}


CSocketInfo::~CSocketInfo()
{
}
