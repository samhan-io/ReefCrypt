#include "inject-main.h"
#include "inject-socket.h"
#include <algorithm>
#include <vector>


CSocketInfo::CSocketInfo(SOCKET s, const PInjectEngines& engines) :
	m_socket(s),
	m_engines(engines),
	m_state(MSCK_INITIALIZING),
	m_ssl(false), m_usedSTARTTLS(false),
	m_firstLine(true), m_longLine(false), m_registering(false), m_socks5(false), m_midLine(false), m_unknownLines(0),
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
	return a_words.size() == 3 && a_words[2].compare(0, 5, "HTTP/") == 0
		&& std::find(std::begin(METHODS), std::end(METHODS), a_words[0]) != std::end(METHODS);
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
			return Discard();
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


// Many servers also end a line at a lone CR, so a second command can follow it. Returns the start of
// this command, or npos.
static size_t FindSecondLine(const std::string& line)
{
	const size_t cr = line.find('\r');
	return cr != std::string::npos && cr + 1 < line.size() && line[cr + 1] != '\n' ? cr + 1 : std::string::npos;
}


// Returns what to send instead of a_line, or a_line itself if no engine changes anything.
std::string CSocketInfo::ProcessOutgoingLine(const std::string& a_line)
{
	// A CR in the text is encrypted with the text. In front of it, the command ends there, and the names
	// behind it are not recipients of this command.
	std::string before;
	std::string rest = a_line;
	for (size_t second; (second = FindSecondLine(rest)) != std::string::npos
		&& second <= rest.find(" :", std::min(FindCommand(rest), rest.size())); rest.erase(0, second))
		before += ProcessOutgoingLine(rest.substr(0, second));
	if (!before.empty())
		return before + ProcessOutgoingLine(rest);

	auto recipients = SplitRecipients(a_line);
	if (recipients.empty())
		recipients.push_back(a_line);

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
		else if (FindSecondLine(recipient) != std::string::npos)
		{
			std::string lines;
			for (size_t start = 0; start < recipient.size();)
			{
				size_t end = recipient.find('\r', start);
				end = end == std::string::npos || recipient[end + 1] == '\n' ? recipient.size() : end + 1;
				lines += ProcessOutgoingLine(recipient.substr(start, end - start));
				start = end;
			}
			if (lines != recipient)
			{
				recipient = lines;
				modified = true;
			}
		}
		result += recipient;
	}

	// Keep the original target list when all engines pass it through.
	return modified ? result : a_line;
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
		m_sendingBuffer.clear();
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
void CSocketInfo::OnPassedThrough(char a_last)
{
	m_midLine = a_last != '\n';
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

	m_receivingBuffer.append(a_data, a_len);

	std::string::size_type l_pos;
	while((l_pos = m_receivingBuffer.find("\n")) != std::string::npos)
	{
		std::string l_line = m_receivingBuffer.substr(0, l_pos + 1);
		m_receivingBuffer.erase(0, l_pos + 1);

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
