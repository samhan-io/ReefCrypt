#include "fish-internal.h"
#include "fish-inject-engine.h"
#include "mircdll.h"
#include "aead.h"
#include "aead_keyx.h"
#include "aead_share.h"
#include "master.h"
#include "master_dialog.h"
#include <algorithm>
#include <atomic>
#include "mircsendmessageapi.h"
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstring>
#include <ctime>
#include <set>
#include <thread>
#include <openssl/crypto.h>

static CRITICAL_SECTION s_iniLock;

static std::shared_ptr<CBlowIni> GetBlowIni()
{
	static std::shared_ptr<CBlowIni> ls_instance;

	if(!ls_instance)
	{
		::EnterCriticalSection(&s_iniLock);
		// the lock makes sure we only ever get one CBlowIni instance.
		if(!ls_instance) ls_instance = std::make_shared<CBlowIni>();
		::LeaveCriticalSection(&s_iniLock);
	}

	return ls_instance;
}


std::map<HANDLE, std::string> s_socketMap;
// Contacts whose ECB messages were already reported on a connection. Uses s_socketMapLock.
static std::set<std::pair<HANDLE, std::string>> s_ecbWarnings;
// AEAD contacts already reported as needing a newer version for notices. Uses s_socketMapLock.
static std::set<std::pair<HANDLE, std::string>> s_aeadNoticeHints;
// Longest topic that the server of a connection accepts, if it says so. Uses s_socketMapLock.
static std::map<HANDLE, size_t> s_topicLengths;
// The address that the user connected to, as reported by the script.
static std::map<HANDLE, std::string> s_serverMap;
struct Welcome
{
	std::string nick, source;
	DWORD time = 0;
};
// The last 001 line of each connection, until the script has reported the address of its server.
static std::map<HANDLE, Welcome> s_welcomeMap;
constexpr DWORD s_welcomeMs = 10000;
// Nicks that a contact with a key changed to, and the kinds of these keys. Text for such a nick needs a
// key or the permission of the user. A new key for the nick, or the user who removes one, ends this.
enum KeyKind { KEY_BLOWFISH = 1, KEY_AEAD = 2 };
struct Renamed
{
	int keys = 0;
	HANDLE socket = nullptr; // Only to count, and null after the connection ends.
};
static std::map<std::wstring, Renamed> s_renamed;
constexpr size_t s_maxRenamed = 10000, s_maxRenamedPerSocket = 1000;
// Connections on which the user knows that nick changes are hidden.
static std::set<HANDLE> s_hiddenNickMap;
static CRITICAL_SECTION s_socketMapLock;
static DWORD s_maxMircReturnBytes = MIRC_PARAM_DATA_LENGTH_LOW;
static HWND s_mircWindow = nullptr;
static std::atomic<bool> s_engineRegistered{false};


static std::string SocketNetwork(HANDLE a_socket)
{
	::EnterCriticalSection(&s_socketMapLock);
	const auto l_network = s_socketMap.find(a_socket);
	const std::string l_name = l_network != s_socketMap.end() ? l_network->second : std::string();
	::LeaveCriticalSection(&s_socketMapLock);
	return l_name;
}


// Reads TOPICLEN from a 005 line. The server may send it in another line than NETWORK.
static void StoreTopicLength(HANDLE a_socket, std::string_view a_line)
{
	constexpr std::string_view Token = " TOPICLEN=";
	const size_t l_pos = a_line.find(Token);
	if(l_pos == std::string_view::npos)
		return;
	const char* const l_begin = a_line.data() + l_pos + Token.size();
	size_t l_length = 0;
	const auto l_parsed = std::from_chars(l_begin, a_line.data() + a_line.size(), l_length);

	::EnterCriticalSection(&s_socketMapLock);
	if(l_parsed.ec == std::errc())
		s_topicLengths[a_socket] = l_length;
	else
		s_topicLengths.erase(a_socket); // An empty value means that there is no limit.
	::LeaveCriticalSection(&s_socketMapLock);
}


static std::string SocketServer(HANDLE a_socket)
{
	::EnterCriticalSection(&s_socketMapLock);
	const auto l_server = s_serverMap.find(a_socket);
	const std::string l_name = l_server != s_serverMap.end() ? l_server->second : std::string();
	::LeaveCriticalSection(&s_socketMapLock);
	return l_name;
}


// The names in a list of targets. Empty names and a colon in front, which servers reject, are left out.
static std::vector<std::string> SplitTargets(std::string_view a_targets)
{
	std::vector<std::string> l_names;
	for(size_t l_start = 0; (l_start = a_targets.find_first_not_of(",:", l_start)) != std::string_view::npos;)
	{
		const size_t l_end = std::min(a_targets.find(',', l_start), a_targets.size());
		l_names.emplace_back(a_targets.substr(l_start, l_end - l_start));
		l_start = l_end;
	}
	return l_names;
}


// The nick of ":source 001 nick :text", which the script also gets.
static void StoreWelcome(HANDLE a_socket, std::string_view a_line)
{
	const size_t l_sourceEnd = a_line.find(' ');
	const size_t l_nick = a_line.find_first_not_of(' ', l_sourceEnd + 4);
	if(l_sourceEnd == std::string_view::npos || a_line.substr(l_sourceEnd, 5) != " 001 " || l_nick == std::string_view::npos)
		return;
	Welcome l_welcome;
	l_welcome.nick = a_line.substr(l_nick, a_line.find_first_of(" \r\n", l_nick) - l_nick);
	l_welcome.source = a_line.substr(1, a_line.find_first_of("!@ ") - 1);
	l_welcome.time = ::GetTickCount();
	::EnterCriticalSection(&s_socketMapLock);
	s_welcomeMap[a_socket] = std::move(l_welcome);
	::LeaveCriticalSection(&s_socketMapLock);
}


// The TOPICLEN of a connection, or the longest line if the server did not send one.
static size_t TopicLength(HANDLE a_socket)
{
	::EnterCriticalSection(&s_socketMapLock);
	const auto l_length = s_topicLengths.find(a_socket);
	const size_t l_result = l_length != s_topicLengths.end() ? l_length->second : 512;
	::LeaveCriticalSection(&s_socketMapLock);
	return l_result;
}


// Finds the connection that just received this 001 line. If it could be one of several, none gets the address.
static bool ReportServer(const std::string& a_nick, const std::string& a_source, const std::string& a_server)
{
	std::vector<HANDLE> l_found;
	const DWORD l_now = ::GetTickCount();
	::EnterCriticalSection(&s_socketMapLock);
	for(const auto& [l_socket, l_welcome] : s_welcomeMap)
	{
		if(l_now - l_welcome.time <= s_welcomeMs && l_welcome.nick == a_nick && l_welcome.source == a_source)
			l_found.push_back(l_socket);
	}
	for(const HANDLE l_socket : l_found)
	{
		s_welcomeMap.erase(l_socket);
		s_serverMap.erase(l_socket);
	}
	if(l_found.size() == 1)
		s_serverMap[l_found.front()] = a_server;
	::LeaveCriticalSection(&s_socketMapLock);
	return l_found.size() == 1;
}


static std::string AeadNetworkName(const std::string& a_network)
{
	// mIRC filters the NETWORK token before exposing it to scripts as $network.
	std::string l_name;
	for(char l_char : a_network)
	{
		if((l_char >= 'A' && l_char <= 'Z') || (l_char >= 'a' && l_char <= 'z')
			|| (l_char >= '0' && l_char <= '9') || l_char == '_' || l_char == '.' || l_char == '-')
			l_name += l_char;
	}
	return l_name;
}


static std::string_view WithoutIrcTerminator(std::string_view a_line)
{
	if(a_line.ends_with('\n'))
		a_line.remove_suffix(1);
	if(a_line.ends_with('\r'))
		a_line.remove_suffix(1);
	return a_line;
}


// Servers accept spaces and a ":source" before the command, after an optional "@tags" word.
// Returns npos if there is no command. Keep in step with SplitRecipients in fish_inject.
static size_t FindCommand(std::string_view a_line)
{
	size_t l_pos = a_line.find_first_not_of(' ');
	for(const char l_mark : {'@', ':'})
	{
		if(l_pos != std::string_view::npos && a_line[l_pos] == l_mark)
			l_pos = a_line.find_first_not_of(' ', a_line.find(' ', l_pos));
	}
	return l_pos;
}


// The same for a line of the server, where mIRC also ignores spaces between the ':' and the source.
static size_t FindIncomingCommand(std::string_view a_line)
{
	size_t l_pos = a_line.find_first_not_of(' ');
	if(l_pos != std::string_view::npos && a_line[l_pos] == '@')
		l_pos = a_line.find_first_not_of(' ', a_line.find(' ', l_pos));
	if(l_pos == std::string_view::npos || a_line[l_pos] != ':')
		return l_pos;
	return a_line.find_first_not_of(' ', a_line.find(' ', a_line.find_first_not_of(' ', l_pos + 1)));
}


static char* CopyIrcLine(std::string_view a_line)
{
	char* l_result = new char[a_line.size() + 1];
	if(!a_line.empty())
		memcpy(l_result, a_line.data(), a_line.size());
	l_result[a_line.size()] = '\0';
	return l_result;
}


static void EchoToMirc(const std::string& a_text)
{
	if(!s_mircWindow)
		return;

	CMIRCSendMessageAPI l_api(s_mircWindow);
	if(!l_api.Connect() || !l_api.SendCommand("/echo -ac highlight " + a_text))
		::OutputDebugStringA("ReefCrypt: could not echo an error message to mIRC.\n");
}


// A key or setting was not saved. One line for all writes of one command.
static void ReportBlockedWrite()
{
	using Clock = std::chrono::steady_clock;
	static std::atomic<Clock::rep> ls_next{0};
	if(Clock::now().time_since_epoch().count() < ls_next)
		return;
	EchoToMirc("*** ReefCrypt: blow.ini was NOT changed, because another mIRC is writing to it. Try again.");
	ls_next = (Clock::now().time_since_epoch() + std::chrono::seconds(2)).count();
}


// Names from IRC go into an mIRC command: keep a safe subset only.
static std::string SafeName(std::string_view a_name)
{
	std::string l_name;
	for(const char c : a_name)
		l_name += (std::isalnum(static_cast<unsigned char>(c)) || std::strchr("#&+!_-.~", c)) && c ? c : '?';
	return l_name;
}


// True the first time a contact is reported on a connection.
static bool FirstReport(std::set<std::pair<HANDLE, std::string>>& a_reported, HANDLE a_socket, std::string a_contact)
{
	for(char& c : a_contact)
		c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
	::EnterCriticalSection(&s_socketMapLock);
	const bool l_first = a_reported.emplace(a_socket, std::move(a_contact)).second;
	::LeaveCriticalSection(&s_socketMapLock);
	return l_first;
}


// Messages are readable in either mode, so without this a CBC contact that sends ECB goes unnoticed.
static void WarnEcbFromCbcContact(HANDLE a_socket, const std::string& a_contact, std::string_view a_sender)
{
	if(FirstReport(s_ecbWarnings, a_socket, a_contact))
		EchoToMirc("*** ReefCrypt: " + SafeName(a_sender) + " sent a message in ECB mode, but the key for " + SafeName(a_contact)
			+ " is set to CBC. ECB is weaker. To use CBC, the sender has to set the key with cbc: in front.");
}


// Messages that start with this text are sent without encryption. Empty: no such prefix.
static std::string PlainPrefix(const CBlowIni& a_ini)
{
	return a_ini.GetString(L"plain_prefix", L"+p ");
}


static char* DropAeadMessage(const char* a_reason)
{
	EchoToMirc(std::string("*** ReefCrypt AEAD: ") + a_reason);
	// A non-null, empty replacement consumes the original outgoing IRC line.
	return CopyIrcLine({});
}


// Read a display mark from [FiSH]. mIRC $chr(N) and $+ syntax is supported.
static std::string IniMark(const CBlowIni& a_ini, const wchar_t* a_key)
{
	const std::wstring l_markWide = a_ini.GetStringW(a_key);
	std::string l_mark;

	if(a_ini.NoLegacy())
	{
		std::string l_markDumb;
		// if the .ini file is UTF-8 encoded, UnicodeToCp would double-encode
		// the characters, so try this dumbfolded approach of conversion.

		for (const wchar_t ch : l_markWide)
		{
			if(ch && ch <= std::numeric_limits<unsigned char>::max()) l_markDumb += (unsigned char)ch;
		}

		if(l_markDumb.empty() || !Utf8Validate(l_markDumb.c_str()))
		{
			l_mark = UnicodeToCp(CP_UTF8, l_markWide);
		}
		else
		{
			l_mark = l_markDumb;
		}
	}
	else
	{
		l_mark = UnicodeToCp(CP_UTF8, l_markWide);
	}

	return SimpleMIRCParser(l_mark);
}


// AEAD marks cannot be disabled. An empty or missing setting uses the default.
static std::string AeadMark(const CBlowIni& a_ini)
{
	const std::string l_mark = IniMark(a_ini, L"aead_mark");
	return l_mark.find_first_not_of(' ') == std::string::npos ? "[AEAD]" : l_mark;
}


// The AEAD mark with a note and a date inside its final bracket: "[AEAD OLD 2026-12-21 23:14]".
static std::string DatedMark(const std::string& a_mark, std::string_view a_note, std::string_view a_date)
{
	const bool l_bracket = a_mark.ends_with(']');
	std::string l_result = a_mark.substr(0, a_mark.size() - l_bracket);
	l_result.append(" ").append(a_note).append(a_date);
	return l_bracket ? l_result + "]" : l_result;
}


// Local time of an authenticated timestamp. Always 16 characters, zeros if there is no such date.
static std::string LocalDate(std::int64_t a_timestamp)
{
	const __time64_t l_time = a_timestamp;
	tm l_local = {};
	char l_text[32];
	if(_localtime64_s(&l_local, &l_time) || std::strftime(l_text, sizeof(l_text), "%Y-%m-%d %H:%M", &l_local) != 16)
		return "0000-00-00 00:00";
	return l_text;
}


static constexpr std::string_view OldTopicNote = "OLD TOPIC ", WrongDateNote = "WRONG DATE ";


static std::string UnauthenticatedMark(const CBlowIni& a_ini)
{
	const std::string l_mark = IniMark(a_ini, L"aead_unauthenticated_mark");
	return l_mark.find_first_not_of(' ') == std::string::npos ? "[UNAUTHENTICATED]" : l_mark;
}


// Key exchange notices are public by design: "DH1080_INIT <key>", "DHAEAD1_INIT <data>" and those
// of other scripts. One word that starts with DH and contains "_", then data. "DHL parcel" is text.
static bool IsKeyExchangeNotice(std::string_view a_text)
{
	const size_t l_end = a_text.find(' ');
	if(l_end == std::string_view::npos || a_text.find_first_not_of(' ', l_end) != l_end + 1)
		return false;
	const auto l_word = a_text.substr(0, l_end);
	return l_word.starts_with("DH") && l_word.find('_') != std::string_view::npos
		&& std::all_of(l_word.begin(), l_word.end(), [](unsigned char c) { return c == '_' || (c < 0x80 && std::isalnum(c)); });
}


// "DH1080_INIT <key>" or "DH1080_FINISH <key>", then " CBC" or nothing, and the forms of Mircryption with
// "_cbc" behind the command, see docs/dh1080.md. A key of 135 bytes has 181 characters, or 180 without the
// final "A". Clients that do not pad it send up to 4 less, for 3 bytes that are zero.
static bool IsDh1080Notice(std::string_view a_text)
{
	const size_t l_end = std::min(a_text.find(' '), a_text.size());
	const auto l_command = a_text.substr(0, l_end);
	const bool l_plain = l_command == "DH1080_INIT" || l_command == "DH1080_FINISH";
	if((!l_plain && l_command != "DH1080_INIT_cbc" && l_command != "DH1080_FINISH_cbc") || l_end == a_text.size())
		return false;
	auto l_key = a_text.substr(l_end + 1);
	if(l_plain && l_key.ends_with(" CBC"))
		l_key.remove_suffix(4);
	return l_key.size() >= 177 && l_key.size() <= 181 && l_key.find_first_not_of(
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") == std::string_view::npos;
}


// The same for a contact with an AEAD key. Only the exact shape of the known exchanges counts, so
// that typed text never passes for one.
static bool IsKeyNotice(std::string_view a_text)
{
	if(a_text.starts_with("DH1080_"))
		return IsDh1080Notice(a_text);
	const std::string_view l_share = fish_aead::KindMarker(fish_aead::Kind::KeyShare);
	if(!a_text.starts_with(l_share))
		return fish_aead_kx::IsExchangeNotice(a_text);
	return a_text.size() > l_share.size() && a_text.find_first_not_of(
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", l_share.size()) == std::string_view::npos;
}


// Removes status prefixes such as @ from a channel and the server from nick@server.
static std::string_view AeadTarget(std::string_view a_target);


// mIRC also shows a PRIVMSG or NOTICE with extra spaces, a missing colon or a lowercase command,
// and a NOTICE without a target. Rewrites one to the usual form, so that such a line cannot avoid
// the marks. Returns false for other commands.
static bool NormalizeTextLine(std::string& a_line)
{
	const std::string_view l_line = a_line;
	size_t l_start[3], l_end = l_line.find(' '); // command, target, text
	const size_t l_prefixEnd = l_end;
	std::string_view l_words[2];
	bool l_noTarget = false;
	for(int i = 0; i < 3; ++i)
	{
		l_start[i] = l_line.find_first_not_of(' ', l_end);
		if(l_start[i] == std::string_view::npos)
			return false;
		if(i == 1 && l_words[0].size() == 6)
			l_noTarget = l_line[l_start[1]] == ':' || l_line.find_first_not_of(" \r\n", l_line.find(' ', l_start[1])) == std::string_view::npos;
		if(i == 2 || l_noTarget)
			break;
		l_end = l_line.find(' ', l_start[i]);
		if(l_end == std::string_view::npos)
			return false;
		l_words[i] = l_line.substr(l_start[i], l_end - l_start[i]);
		if(i == 0 && !(l_words[0].size() == 7 && !_strnicmp(l_words[0].data(), "PRIVMSG", 7))
			&& !(l_words[0].size() == 6 && !_strnicmp(l_words[0].data(), "NOTICE", 6)))
			return false;
	}
	if(l_noTarget)
	{
		// mIRC shows "NOTICE * :text" in the same way.
		l_words[1] = "*";
		l_start[2] = l_start[1];
	}
	auto l_text = l_line.substr(l_start[2]);
	if(l_text.starts_with(':'))
		l_text.remove_prefix(1);
	std::string l_result(l_line.substr(0, l_prefixEnd));
	for(const auto l_word : l_words)
		l_result.append(" ").append(l_word);
	l_result.append(" :").append(l_text);
	a_line = std::move(l_result);
	return true;
}


// STATUSMSG targets such as @#chan reach only some members of #chan and share its key.
// Returns the shorter names to look up, the channel last, or nothing for any other target.
// "&#chan" may also be a local channel, so callers look for a key of the literal name first.
static std::vector<std::string> StatusTargetNames(std::string_view a_target)
{
	const size_t l_end = a_target.find_first_not_of("~&@%+!");
	if(l_end == std::string_view::npos || l_end == 0)
		return {};
	std::vector<std::string> l_names;
	// "&", "+" and "!" also begin channel names, as in "@&local".
	if(l_end > 1 && std::strchr("&+!", a_target[l_end - 1]))
		l_names.emplace_back(a_target.substr(l_end - 1));
	if(a_target[l_end] == '#')
		l_names.emplace_back(a_target.substr(l_end));
	return l_names;
}


// The names whose key applies to an outgoing target, the literal one first.
static std::vector<std::string> KeyNames(const std::string& a_target)
{
	auto l_names = StatusTargetNames(a_target);
	l_names.insert(l_names.begin(), a_target);
	// nick@server, nick%host and nick!user@host
	const size_t l_nickEnd = a_target.find_first_of("!@%");
	if(l_names.size() == 1 && l_nickEnd != std::string::npos && l_nickEnd > 0 && !std::strchr("#&+", a_target[0]))
		l_names.push_back(a_target.substr(0, l_nickEnd));
	return l_names;
}


struct TargetKey
{
	std::string key;
	bool cbc = false, unreadable = false, aliasBroken = false;
	~TargetKey()
	{
		if(!key.empty())
			OPENSSL_cleanse(key.data(), key.size());
	}
	// Text for this target must not leave unencrypted.
	bool Exists() const { return !key.empty() || unreadable || aliasBroken; }
};


static TargetKey FindTargetKey(const CBlowIni& a_ini, const std::string& a_network, const std::string& a_target)
{
	TargetKey l_result;
	for(const auto& l_name : KeyNames(a_target))
	{
		l_result.key = a_ini.GetBlowKey(a_network, l_name, l_result.cbc, &l_result.unreadable, &l_result.aliasBroken);
		if(l_result.Exists())
			break;
	}
	return l_result;
}


// The user allowed plain text for this contact on this network and server. A server chooses its
// NETWORK name, so the name alone must not be enough.
static bool PlainTextAllowed(const CBlowIni& a_ini, HANDLE a_socket, const std::string& a_target)
{
	const std::string l_server = SocketServer(a_socket);
	if(l_server.empty())
		return false;
	const std::string l_network = SocketNetwork(a_socket);
	const auto l_names = KeyNames(a_target);
	// A key for any of the names ends the permission, which is stored for the plain name.
	return std::none_of(l_names.begin(), l_names.end(), [&](const auto& a_name) { return a_ini.HasNetworkKey(l_network, a_name); })
		&& !_stricmp(a_ini.GetPlainTextServer(l_network, l_names.back()).c_str(), l_server.c_str());
}


// Another network, or a similar spelling of the name, has a key. NETWORK is supplied by the server,
// so a missing or different name must not make a contact with a key silently switch to plain text.
static bool HasKeyElsewhere(const CBlowIni& a_ini, const std::string& a_target, bool a_topics = false)
{
	const auto l_names = KeyNames(a_target);
	return std::any_of(l_names.begin(), l_names.end(), [&](const auto& a_name) { return a_ini.HasBlowKeyForTarget(a_name, a_topics); });
}


static std::wstring FoldNick(const std::string& a_nick)
{
	std::wstring l_nick = UnicodeFromCp(CP_UTF8, a_nick);
	l_nick.resize(std::min<size_t>(l_nick.size(), 100)); // No network has longer ones.
	if(!l_nick.empty())
		::LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, l_nick.c_str(), static_cast<int>(l_nick.size()), l_nick.data(), static_cast<int>(l_nick.size()));
	// Equal for IRC: {}|^ are the lowercase forms of []\~.
	static constexpr std::wstring_view Pairs = L"[{]}\\|~^";
	for(wchar_t& l_char : l_nick)
	{
		if(const size_t l_found = Pairs.find(l_char); l_found != Pairs.npos)
			l_char = Pairs[l_found | 1];
	}
	return l_nick;
}


// The kinds of keys of the contact that changed its nick to this one, or 0.
static int RenamedKeys(const std::string& a_target)
{
	const std::string l_nick = KeyNames(a_target).back();
	if(l_nick.empty() || std::strchr("#&", l_nick.front()))
		return 0;
	::EnterCriticalSection(&s_socketMapLock);
	const auto l_entry = s_renamed.find(FoldNick(l_nick));
	const int l_keys = l_entry != s_renamed.end() ? l_entry->second.keys : 0;
	::LeaveCriticalSection(&s_socketMapLock);
	return l_keys;
}


// The nick got a key, which protects it from then on, or the user removed its key.
static void ForgetRenamed(const std::string& a_nick, int a_kinds = KEY_BLOWFISH | KEY_AEAD)
{
	::EnterCriticalSection(&s_socketMapLock);
	if(const auto l_entry = s_renamed.find(FoldNick(a_nick)); l_entry != s_renamed.end() && !(l_entry->second.keys &= ~a_kinds))
		s_renamed.erase(l_entry);
	::LeaveCriticalSection(&s_socketMapLock);
}


// A message to this name goes to a nick of this name only: not to a channel, a list, a part of the
// name (zed@server) or a DCC chat. Servers do not allow other nicks.
static bool IsOnlyNick(const std::string& a_name)
{
	return KeyNames(a_name).size() == 1 && !std::strchr("#&=", a_name.front()) && a_name.find_first_of("!@%,") == std::string::npos;
}


static bool IsWebSocket(HANDLE a_socket);


// mIRC renames the query window with the nick, so text for the contact goes to the new one. NickTracker
// copies the key after this, if it is on and finds the key. Expects ":source command ...".
// Returns false if mIRC must not see the line: then the window keeps the old name, which has the key.
static bool StoreNickChange(HANDLE a_socket, std::string_view a_line)
{
	const size_t l_command = a_line.find_first_not_of(' ', a_line.find(' '));
	if(l_command == std::string_view::npos || _strnicmp(a_line.data() + l_command, "NICK ", 5))
		return true;
	// mIRC also accepts more colons and spaces here.
	const size_t l_start = a_line.find_first_not_of(" :", l_command + 5);
	if(l_start == std::string_view::npos)
		return true;
	const std::string l_new(a_line.substr(l_start, a_line.find_first_of(" \r\n", l_start) - l_start));
	const std::string l_old(a_line.substr(1, a_line.find_first_of("!@ ") - 1));
	const std::wstring l_name = FoldNick(l_new);
	if(l_new.empty() || l_old.empty() || l_name == FoldNick(l_old))
		return true;
	const auto l_ini = GetBlowIni();
	const bool l_aead = l_ini->HasAeadKeyForTarget(l_old);
	if(!l_aead && PlainTextAllowed(*l_ini, a_socket, l_old))
		return true;
	const int l_keys = RenamedKeys(l_old) | (l_aead ? KEY_AEAD : 0) | (l_ini->HasBlowKeyForTarget(l_old) ? KEY_BLOWFISH : 0);
	if(!l_keys)
		return true;
	const bool l_isNick = IsOnlyNick(l_new);
	::EnterCriticalSection(&s_socketMapLock);
	const auto l_count = [&] { return std::count_if(s_renamed.begin(), s_renamed.end(), [&](const auto& a_entry) { return a_entry.second.socket == a_socket; }); };
	const bool l_store = l_isNick && (s_renamed.contains(l_name)
		|| (s_renamed.size() < s_maxRenamed && l_count() < static_cast<ptrdiff_t>(s_maxRenamedPerSocket)));
	if(l_store)
	{
		auto& l_entry = s_renamed[l_name];
		if(!l_entry.keys)
			l_entry.socket = a_socket;
		l_entry.keys |= l_keys;
	}
	const bool l_tell = !l_store && s_hiddenNickMap.insert(a_socket).second;
	::LeaveCriticalSection(&s_socketMapLock);
	// The user allowed plain text for somebody else, or before this contact had the nick.
	if(l_store && PlainTextAllowed(*l_ini, a_socket, l_new))
		l_ini->SetPlainTextServer(SocketNetwork(a_socket), l_new, {});
	if(l_tell)
	{
		const std::string l_reason = l_isNick ? "contacts with a key changed nick too often on this connection" : "the server sent a name that is not a nick";
		EchoToMirc(IsWebSocket(a_socket) // mIRC already has the line there, so fish_inject sends nothing more.
			? "*** ReefCrypt: this WebSocket connection ends, because " + l_reason + "."
			: "*** ReefCrypt: a nick change of " + SafeName(l_old) + " is not shown, because " + l_reason
				+ ". Your messages still go to the old nick. Other changes like this are hidden without a message.");
	}
	return l_store;
}


// Text for this target must not leave unencrypted.
static bool NeedsEncryption(const CBlowIni& a_ini, HANDLE a_socket, const std::string& a_target)
{
	return !PlainTextAllowed(a_ini, a_socket, a_target)
		&& (FindTargetKey(a_ini, SocketNetwork(a_socket), a_target).Exists() || HasKeyElsewhere(a_ini, a_target) || RenamedKeys(a_target));
}


// Why stored keys cannot be used, with what the user can do. Only if IsKeyLocked is true.
static const char* LockedReason(const CBlowIni& a_ini)
{
	switch(a_ini.GetMasterState())
	{
	case CBlowIni::MasterState::Damaged:
		return "blow.ini cannot be read, or its master line is damaged. Restore that line from a backup.";
	case CBlowIni::MasterState::Orphaned:
		return "the key is protected, but blow.ini has no master line. Restore that line from a backup, or remove this key and set a new one.";
	case CBlowIni::MasterState::Unavailable:
		return "the keys are locked, and the OpenSSL library loaded by mIRC has no Argon2id (3.2 or later) to unlock them.";
	default:
		return "the keys are locked. Type /FiSH.unlock.";
	}
}


// Encrypted text as sent by ReefCrypt and FiSH: a marker, then one word.
static bool IsCiphertext(std::string_view a_text)
{
	size_t l_start = 0;
	if(a_text.starts_with("+OK "))
		l_start = 4;
	else if(a_text.starts_with("mcps "))
		l_start = 5;
	else if(a_text.starts_with("+FISH-AEAD1"))
	{
		l_start = a_text.find(' ') + 1; // Every kind of frame. Nothing follows it.
		if(a_text.find(' ', l_start) != std::string_view::npos)
			return false;
	}
	if(l_start == 0)
		return false;
	// A bouncer may add a time after legacy ciphertext.
	const auto l_word = a_text.substr(l_start, a_text.find(' ', l_start) - l_start);
	return !l_word.empty() && l_word.find_first_not_of(
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=*.-_") == std::string_view::npos;
}


// The same in an AEAD conversation, where other text must not pass for ciphertext: only what ReefCrypt and
// FiSH really send, and behind legacy ciphertext nothing but a time.
static bool IsExactCiphertext(std::string_view a_text)
{
	constexpr std::string_view Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_.";
	const size_t l_start = a_text.find(' ') + 1;
	auto l_word = a_text.substr(l_start, a_text.find(' ', l_start) - l_start);
	const auto l_trailing = a_text.substr(l_start + l_word.size());
	const auto l_only = [&](std::string_view a_except) {
		return l_word.find_first_not_of(Alphabet) == std::string_view::npos && l_word.find_first_of(a_except) == std::string_view::npos;
	};
	constexpr std::string_view Marker = "+FISH-AEAD1";
	if(a_text.starts_with(Marker))
	{
		// The kind is one letter or nothing. The shortest frame, a topic of one byte, has 55 characters.
		const auto l_kind = a_text.substr(Marker.size(), l_start - 1 - Marker.size());
		return l_kind.size() <= 1 && (l_kind.empty() || (l_kind[0] >= 'A' && l_kind[0] <= 'Z'))
			&& l_trailing.empty() && l_word.size() >= 40 && l_only("+/.");
	}
	if(l_trailing.size() > 40 || l_trailing.find_first_not_of(" 0123456789:.-/[]()") != std::string_view::npos)
		return false;
	if(!l_word.starts_with('*'))
		return !l_word.empty() && l_word.size() % 12 == 0 && l_only("+-_"); // ECB: 12 characters for each block.
	// CBC: Base64 of the initialization vector and at least one block.
	l_word.remove_prefix(1);
	const size_t l_length = l_word.size();
	while(l_word.ends_with('=') && l_length - l_word.size() < 2)
		l_word.remove_suffix(1);
	const size_t l_bytes = l_word.size() * 3 / 4;
	return l_length % 4 == 0 && l_bytes >= 16 && l_bytes % 8 == 0 && l_only("-_.");
}


// While the keys are locked, ciphertext from a contact that has one is shown as it is, with a mark.
// Everything else follows the usual rules, which treat stored keys as unreadable then. a_aead: this counts
// as an AEAD conversation, whatever keys the contacts have.
static char* OnIncomingLocked(const CBlowIni& a_ini, const std::string& a_network, const std::vector<std::string>& a_contacts,
	const std::string& a_head, std::string_view a_message, bool a_aead = false)
{
	constexpr std::string_view ActionStart = "\x01""ACTION ";
	// mIRC also shows "action".
	const auto l_action = !_strnicmp(std::string(a_message.substr(0, ActionStart.size())).c_str(), ActionStart.data(), ActionStart.size()) ? ActionStart : std::string_view();
	a_message.remove_prefix(l_action.size());
	const auto l_text = a_message.substr(0, a_message.find('\x01'));
	if(!IsCiphertext(l_text)
		|| std::none_of(a_contacts.begin(), a_contacts.end(), [&](const auto& l_contact) {
			return !l_contact.empty() && a_ini.IsKeyLocked(a_network, l_contact); }))
		return nullptr;
	// 0x01 can only be the end of an action. mIRC also shows what follows it.
	const auto l_behind = a_message.substr(l_text.size());
	const bool l_exact = IsExactCiphertext(l_text) && (l_behind.empty() || (!l_action.empty() && l_behind == "\x01"));
	if(!l_exact && (a_aead || std::any_of(a_contacts.begin(), a_contacts.end(), [&](const auto& l_contact) {
			return !l_contact.empty() && a_ini.HasAeadKeyForTarget(l_contact); })))
		return nullptr;
	return CopyIrcLine(a_head + std::string(l_action) + "[LOCKED] " + std::string(a_message) + "\n");
}


// A channel topic line: TOPIC from somebody who changes it, or 332 from the server.
struct TopicLine
{
	size_t command = 0; // Where the command starts, after tags and source.
	std::string head; // "TOPIC #chan :" or "332 nick #chan :", with the command as received
	std::string channel;
	std::string_view text;
	bool live = false;
};


// Accepts every form that mIRC also displays: extra spaces, a missing colon or source, lowercase,
// and any word that starts with the number 332, such as 0332. a_line has no terminator.
static bool ParseTopicLine(std::string_view a_line, TopicLine& ar_topic)
{
	size_t l_pos = FindIncomingCommand(a_line);
	if(l_pos == std::string_view::npos)
		return false;
	ar_topic.command = l_pos;
	const auto l_nextWord = [&]() -> std::string_view {
		const size_t l_end = std::min(a_line.find(' ', l_pos), a_line.size());
		const auto l_word = a_line.substr(l_pos, l_end - l_pos);
		l_pos = std::min(a_line.find_first_not_of(' ', l_end), a_line.size());
		return l_word;
	};
	const auto l_cmd = l_nextWord();
	ar_topic.live = l_cmd.size() == 5 && !_strnicmp(l_cmd.data(), "TOPIC", 5);
	if(!ar_topic.live && std::strtol(std::string(l_cmd).c_str(), nullptr, 10) != 332)
		return false;
	ar_topic.head = std::string(l_cmd) + " ";
	if(!ar_topic.live)
		ar_topic.head.append(l_nextWord()).append(" ");
	ar_topic.channel = l_nextWord();
	ar_topic.head.append(ar_topic.channel).append(" :");
	ar_topic.text = a_line.substr(l_pos);
	if(ar_topic.text.starts_with(':'))
		ar_topic.text.remove_prefix(1);
	return !ar_topic.channel.empty() && !ar_topic.text.empty();
}


// The name whose AEAD key applies to a message or notice from a_sender, for every target that mIRC
// displays. "+me", "@me" and lists such as "me,#chan" can be a private message as well. Every name of a
// list costs time, and no server sends long ones. ar_tooMany: not all of them were looked up, so the line
// has to count as one of an AEAD conversation.
static std::string AeadContact(const CBlowIni& a_ini, const std::string& a_network, std::string_view a_target, std::string a_sender, bool& ar_tooMany)
{
	ar_tooMany = std::count(a_target.begin(), a_target.end(), ',') >= 20;
	if(ar_tooMany)
		return a_sender;
	const bool l_list = a_target.find(',') != std::string_view::npos;
	const auto l_channel = AeadTarget(a_target);
	if(!l_list && (l_channel.starts_with('#') || l_channel.starts_with('&')))
		return std::string(l_channel);
	std::vector<std::string> l_names;
	if(l_list || a_target.find_first_of("@+%~!") == 0) // Channels can also begin with "+" or "!".
	{
		for(size_t l_start = 0, l_comma; l_start <= a_target.size(); l_start = l_comma + 1)
		{
			l_comma = std::min(a_target.find(',', l_start), a_target.size());
			l_names.emplace_back(a_target.substr(l_start, l_comma - l_start));
			l_names.emplace_back(AeadTarget(l_names.back()));
		}
	}
	l_names.push_back(std::move(a_sender));
	if(l_names.size() == 1)
		return l_names[0];
	for(const auto& l_name : l_names)
	{
		std::string l_key = a_ini.GetAeadKey(a_network, l_name);
		const bool l_found = !l_key.empty();
		OPENSSL_cleanse(l_key.data(), l_key.size());
		if(l_found)
			return l_name;
	}
	for(const auto& l_name : l_names)
	{
		if(a_ini.HasAeadKeyForTarget(l_name))
			return l_name;
	}
	return l_names.back();
}


// mIRC reads a line as UTF-8. Each byte that is not part of a valid character is the Latin-1 character
// with this number, whatever the rest of the line is. Returns the line in UTF-8, like the names in the
// script and in outgoing lines.
static std::string ReadLikeMirc(std::string_view a_line)
{
	std::string l_result;
	l_result.reserve(a_line.size());
	for(size_t i = 0; i < a_line.size();)
	{
		const auto l_byte = [&](size_t a_offset) { return i + a_offset < a_line.size() ? static_cast<unsigned char>(a_line[i + a_offset]) : 0; };
		const unsigned char l_first = l_byte(0), l_second = l_byte(1);
		size_t l_size = l_first < 0x80 ? 1 : l_first >= 0xC2 && l_first < 0xE0 ? 2 : l_first >= 0xE0 && l_first < 0xF0 ? 3 : l_first >= 0xF0 && l_first < 0xF5 ? 4 : 0;
		// Too long forms, halves of a pair and numbers above U+10FFFF.
		if((l_first == 0xE0 && l_second < 0xA0) || (l_first == 0xED && l_second > 0x9F) || (l_first == 0xF0 && l_second < 0x90) || (l_first == 0xF4 && l_second > 0x8F))
			l_size = 0;
		for(size_t k = 1; k < l_size; ++k)
		{
			if((l_byte(k) & 0xC0) != 0x80)
				l_size = 0;
		}
		if(l_size)
		{
			l_result += a_line.substr(i, l_size);
			i += l_size;
			continue;
		}
		l_result += static_cast<char>(0xC0 | (l_first >> 6));
		l_result += static_cast<char>(0x80 | (l_first & 0x3F));
		++i;
	}
	return l_result;
}


// What happened to an incoming line, the most important last.
enum class Incoming { Unchanged, Decrypted, Marked, Final };


// a_event: also store what the line says about the connection.
static char* OnIncomingLine(HANDLE a_socket, const char* a_line, size_t a_len, bool a_event, Incoming& ar_result);
static char* OnIncomingSourceLine(HANDLE a_socket, const char* a_line, size_t a_len, bool a_event, Incoming& ar_result);


// The topic of a channel with an AEAD key. Returns nullptr for every other line, which keeps its
// old handling. 322 (/list) is left alone: a mark there could not be trusted.
static char* OnIncomingAeadTopic(HANDLE a_socket, std::string_view a_line, Incoming& ar_result)
{
	a_line = WithoutIrcTerminator(a_line);
	TopicLine l_topic;
	if(!ParseTopicLine(a_line, l_topic))
		return nullptr;
	const auto l_ini = GetBlowIni();
	if(!l_ini->GetBool(L"process_incoming", true))
		return nullptr;

	// The names that messages to this channel use, see FindAeadTarget.
	const std::string l_network = AeadNetworkName(SocketNetwork(a_socket)), l_contact(AeadTarget(l_topic.channel));
	std::string l_keyHex = l_ini->GetAeadKey(l_network, l_topic.channel);
	if(l_keyHex.empty() && l_contact != l_topic.channel)
		l_keyHex = l_ini->GetAeadKey(l_network, l_contact);
	const bool l_frame = l_topic.text.starts_with(fish_aead::TopicMarker);
	// Keys of other networks count too: the server chooses the network name.
	if(l_keyHex.empty() && !l_ini->HasAeadKeyForTarget(l_topic.channel) && !l_ini->HasAeadKeyForTarget(l_contact))
		return nullptr;
	ar_result = Incoming::Marked;

	const std::string l_head = std::string(a_line.substr(0, l_topic.command)) + l_topic.head;
	if(char* l_locked = OnIncomingLocked(*l_ini, SocketNetwork(a_socket), {l_topic.channel, l_contact}, l_head, l_topic.text))
		return l_locked;
	fish_aead::Key l_key{};
	fish_aead::Topic l_opened;
	const bool l_authentic = l_frame && fish_aead::ParseKey(l_keyHex, l_key)
		&& fish_aead::OpenTopic(l_key, l_topic.text, l_topic.live, l_opened);
	OPENSSL_cleanse(l_key.data(), l_key.size());
	OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
	if(l_authentic)
	{
		ar_result = Incoming::Final;
		const auto l_note = l_opened.date == fish_aead::TopicDate::Old ? OldTopicNote
			: l_opened.date == fish_aead::TopicDate::Wrong ? WrongDateNote : std::string_view();
		return CopyIrcLine(l_head + DatedMark(AeadMark(*l_ini), l_note, LocalDate(l_opened.timestamp)) + " " + l_opened.text + "\n");
	}

	// Legacy settings still apply to topics: decrypt ciphertext as usual, then mark the text.
	std::string l_text(l_topic.text);
	if(!l_frame)
	{
		const std::string l_legacyHead = (l_topic.live ? ":x TOPIC " : ":x 332 me ") + l_topic.channel + " :", l_legacyLine = l_legacyHead + l_text + "\r\n";
		Incoming l_ignored = Incoming::Unchanged;
		if(char* l_legacy = OnIncomingLine(a_socket, l_legacyLine.c_str(), l_legacyLine.size(), false, l_ignored))
		{
			const auto l_result = WithoutIrcTerminator(l_legacy);
			if(l_result.starts_with(l_legacyHead))
				l_text = l_result.substr(l_legacyHead.size());
			delete[] l_legacy;
		}
	}
	return CopyIrcLine(l_head + UnauthenticatedMark(*l_ini) + " " + l_text + "\n");
}


// One reading of a line. a_line has a terminator.
static char* OnIncomingReading(HANDLE a_socket, const std::string& a_line, bool a_event, Incoming& ar_result)
{
	if(char* l_topic = OnIncomingAeadTopic(a_socket, a_line, ar_result))
		return l_topic;
	return OnIncomingLine(a_socket, a_line.c_str(), a_line.size(), a_event, ar_result);
}


/* called from fish_inject.dll */
char* _OnIncomingIRCLine(HANDLE a_socket, const char* a_line, size_t a_len)
{
	if(!a_socket || !a_line || a_len < 1)
		return nullptr;
	const std::string_view l_line(a_line, a_len);

	// mIRC removes every CR and ignores the rest of the line after a NUL. Read the line in the same
	// way, or "PRIV\rMSG" would be a message for mIRC only.
	const size_t l_nul = l_line.find('\0');
	const auto l_body = WithoutIrcTerminator(l_line.substr(0, l_nul));
	std::string l_bytes(l_line);
	if(l_nul != std::string_view::npos || l_body.find('\r') != std::string_view::npos)
	{
		l_bytes = l_body;
		std::erase(l_bytes, '\r');
		l_bytes += "\r\n";
	}
	const std::string l_read = ReadLikeMirc(l_bytes);
	Incoming l_result = Incoming::Unchanged;
	char* const l_shown = OnIncomingReading(a_socket, l_read, true, l_result);
	if(l_read == l_bytes || l_result == Incoming::Final)
		return l_shown;

	// blow.ini can also have the name as the bytes in the line. Such a key still decrypts, and has
	// priority as before, but it must not take away a mark.
	Incoming l_bytesResult = Incoming::Unchanged;
	char* const l_bytesShown = OnIncomingReading(a_socket, l_bytes, false, l_bytesResult);
	const bool l_useBytes = l_bytesShown && (l_bytesResult > l_result || (l_bytesResult == l_result && l_result == Incoming::Decrypted));
	delete[] (l_useBytes ? l_shown : l_bytesShown);
	return l_useBytes ? l_bytesShown : l_shown;
}


// mIRC also accepts spaces in front of a line or a source, and lines without a source. Brings these to the
// form "[@tags ]:source command ..." that OnIncomingSourceLine reads. Needs a terminated string.
static char* OnIncomingLine(HANDLE a_socket, const char* a_line, size_t a_len, bool a_event, Incoming& ar_result)
{
	constexpr std::string_view NoSource = ":! "; // An empty nick, which has no key.
	const std::string_view l_line(a_line, a_len);
	const size_t l_start = l_line.find_first_not_of(' ');
	if(l_start == std::string_view::npos)
		return nullptr;
	const size_t l_tagEnd = l_line[l_start] == '@' ? l_line.find(' ', l_start) : l_start;
	const size_t l_next = l_line.find_first_not_of(' ', l_tagEnd);
	if(l_next == std::string_view::npos)
		return nullptr;
	const bool l_hasSource = l_line[l_next] == ':';
	const size_t l_name = l_hasSource ? l_line.find_first_not_of(' ', l_next + 1) : l_next;
	if(l_name == std::string_view::npos)
		return nullptr;
	if(l_start == 0 && l_hasSource && l_name == l_next + 1)
		return OnIncomingSourceLine(a_socket, a_line, a_len, a_event, ar_result);

	std::string l_usual(l_line.substr(l_start, l_tagEnd - l_start));
	if(!l_usual.empty())
		l_usual += ' ';
	const size_t l_sourcePos = l_usual.size();
	l_usual += l_hasSource ? ":" : NoSource;
	l_usual += l_line.substr(l_name);
	char* const l_result = OnIncomingSourceLine(a_socket, l_usual.c_str(), l_usual.size(), a_event, ar_result);
	if(!l_result || l_hasSource)
		return l_result;
	std::string l_shown(l_result);
	delete[] l_result;
	if(l_shown.size() > l_sourcePos && l_shown.compare(l_sourcePos, NoSource.size(), NoSource) == 0)
		l_shown.erase(l_sourcePos, NoSource.size());
	return CopyIrcLine(l_shown);
}


static char* OnIncomingSourceLine(HANDLE a_socket, const char* a_line, size_t a_len, bool a_event, Incoming& ar_result)
{
	if (!a_socket || !a_line || a_len < 1 || (*a_line != ':' && *a_line != '@'))
		return nullptr;

	// handle message tags:
	// ( http://ircv3.atheme.org/specification/message-tags-3.2 )
	bool l_hasTag = (*a_line == '@');
	const char *l_afterTag = a_line;

	if (l_hasTag)
	{
		const char *p = strstr(a_line, " :");

		if (!p)
			return nullptr;

		l_afterTag = p + 1;
	}

	if (a_event)
	{
		StoreWelcome(a_socket, l_afterTag);
		if (!StoreNickChange(a_socket, l_afterTag))
		{
			ar_result = Incoming::Final;
			return CopyIrcLine({});
		}
	}

	if (a_event && strstr(l_afterTag, " ") == strstr(l_afterTag, " 005 "))
	{
		const std::string l_line(a_line, a_len);
		std::string::size_type l_pos = l_line.find(" NETWORK=");
		StoreTopicLength(a_socket, l_line);

		/*
		  TODO: Use this as a trigger to initiate SendMsg to mirc.exe after sufficient delay
		  to request value of $network. Alternative is an export function to feed the
		  $network string to the DLL.
		  mIRC sets $network string by removing characters outside this list: a-z A-Z 0-9 _ . -
		  When $network does not match the NETWORK=string, the input to FiSH_WriteKey10 and
		  FiSH_GetKey10 is different than the string used by encryption and decryption looking
		  for the channel key. In rare cases MIRC gets $network from the servers list GROUP string
		  or from the server's welcome message
*/

		if(l_pos != std::string::npos)
		{
			l_pos += 9; // strlen(" NETWORK=")
			std::string::size_type l_endPos = l_line.find(" ", l_pos);
			if(l_endPos == std::string::npos) l_endPos = l_line.size();

			::EnterCriticalSection(&s_socketMapLock);
			// allow overwriting network names for dis/re-connecting BNCs and such:
			s_socketMap[a_socket] = l_line.substr(l_pos, l_endPos - l_pos);
			::LeaveCriticalSection(&s_socketMapLock);

			return nullptr;
		}
	}

	// quick exit to save some CPU cycles. Plaintext PRIVMSG and NOTICE lines continue
	// so that plaintext in an AEAD conversation can be marked as unauthenticated.
	std::string l_line(l_afterTag, a_len - static_cast<size_t>(l_afterTag - a_line));
	if(!NormalizeTextLine(l_line) && !strstr(a_line, "+OK ") && !strstr(a_line, "mcps "))
		return nullptr;

	const auto l_ini = GetBlowIni();

	if(!l_ini->GetBool(L"process_incoming", true))
		return nullptr;

	/** list of stuff we possibly need to decrypt: **
		:nick!ident@host PRIVMSG #chan :+OK 2T5zD0mPgMn
		:nick!ident@host PRIVMSG #chan :\x01ACTION +OK 2T5zD0mPgMn\x01
		:nick!ident@host PRIVMSG ownNick :+OK 2T5zD0mPgMn
		:nick!ident@host PRIVMSG ownNick :\x01ACTION +OK 2T5zD0mPgMn\x01
		:nick!ident@host NOTICE ownNick :+OK 2T5zD0mPgMn
		:nick!ident@host NOTICE #chan :+OK 2T5zD0mPgMn
		:nick!ident@host NOTICE @#chan :+OK 2T5zD0mPgMn
		:nick!ident@host NOTICE ~#chan :+OK 2T5zD0mPgMn
		:nick!ident@host NOTICE %#chan :+OK 2T5zD0mPgMn
		:nick!ident@host NOTICE +#chan :+OK 2T5zD0mPgMn
		  if '&' is within STATUSMSG=~&@%+ then &#chan is a group target not the name of a server-local channel
		:nick!ident@host NOTICE &#chan :+OK 2T5zD0mPgMn
		(topic) :irc.tld 332 nick #chan :+OK hqnSD1kaIaE00uei/.3LjAO1Den3t/iMNsc1
		:nick!ident@host TOPIC #chan :+OK JRFEAKWS
		(topic /list) :irc.tld 322 nick #chan 2 :[+snt] +OK BLAH
		@aaa=bbb;ccc;example.com/ddd=eee :nick!ident@host.com PRIVMSG me :Hello
	*/

	// back up message tag, then process without it:
	const std::string l_tag(a_line, static_cast<size_t>(l_afterTag - a_line));
	const std::string l_untrimmed = l_line;

	std::string l_cmd, l_contact, l_message, l_ircTarget;
	std::string::size_type l_cmdPos, l_tmpPos, l_msgPos;

	StrTrimRight(l_line);

	l_cmdPos = l_line.find(' ');
	if(l_cmdPos != std::string::npos)
	{
		while(l_line[l_cmdPos] == ' ') l_cmdPos++;
		l_tmpPos = l_line.find(' ', l_cmdPos);

		if(l_tmpPos != std::string::npos)
		{
			while(l_line[l_tmpPos + 1] == ' ') l_tmpPos++;
			l_cmd = l_line.substr(l_cmdPos, l_tmpPos - l_cmdPos);

			l_msgPos = l_line.find(" :", l_tmpPos + 1);

			if(l_msgPos != std::string::npos)
			{
				l_msgPos += 2;
				l_message = l_line.substr(l_msgPos);
			}
		}
	}

	if(l_cmd.empty() || l_message.empty())
		return nullptr;

	// check if +OK is in the message part of the line:
	const bool l_legacyCipher = l_message.find("+OK ") != std::string::npos || l_message.find("mcps ") != std::string::npos;
	if(!l_legacyCipher && _stricmp(l_cmd.c_str(), "PRIVMSG") && _stricmp(l_cmd.c_str(), "NOTICE"))
		return nullptr;

	enum {
		CMD_PRIVMSG = 1,
		CMD_ACTION,
		CMD_NOTICE,
		CMD_N332, // 332 channel :topic
		CMD_TOPIC,
		CMD_N322 // 322 channel users :topic
	} l_cmd_type;

	if(!_stricmp(l_cmd.c_str(), "PRIVMSG"))
		l_cmd_type = CMD_PRIVMSG;
	else if(!_stricmp(l_cmd.c_str(), "NOTICE"))
		l_cmd_type = CMD_NOTICE;
	else if(!strcmp(l_cmd.c_str(), "332"))
		l_cmd_type = CMD_N332;
	else if(!_stricmp(l_cmd.c_str(), "TOPIC"))
		l_cmd_type = CMD_TOPIC;
	else if(!strcmp(l_cmd.c_str(), "322"))
		l_cmd_type = CMD_N322;
	else
		return nullptr;

	std::string l_leading, l_trailing, l_aeadContact;
	bool l_tooManyTargets = false;

	if(l_cmd_type == CMD_N322 || l_cmd_type == CMD_N332 || l_cmd_type == CMD_TOPIC)
	{
		// TOPIC names the channel first; the numeric replies name the recipient first.
		size_t l_targetPos = l_tmpPos + 1;
		if (l_cmd_type != CMD_TOPIC)
		{
			const size_t l_recipientEnd = l_line.find(' ', l_targetPos);
			l_targetPos = l_line.find_first_not_of(' ', l_recipientEnd);
		}
		if (l_targetPos >= l_msgPos - 2)
			return nullptr;
		const size_t l_targetEnd = l_line.find(' ', l_targetPos);
		l_contact = l_line.substr(l_targetPos, l_targetEnd - l_targetPos);

		if(l_cmd_type == CMD_N322 && !l_message.empty())
		{
			// account for channel modes in /list, like "[+nts] +OK BLAH"
			if(l_message[0] == '[')
			{
				l_tmpPos = l_message.find("] +OK ");

				if(l_tmpPos != std::string::npos)
				{
					l_leading = l_message.substr(0, l_tmpPos + 2);
					l_message.erase(0, l_tmpPos + 2);
				}
			}
		}
	}
	else
	{
		bool l_psyLogHack = false;

		l_ircTarget = l_line.substr(l_tmpPos + 1, l_msgPos - 2 - l_tmpPos - 1);
		l_contact = l_ircTarget;

		const std::string l_aeadNetwork = AeadNetworkName(SocketNetwork(a_socket));
		// The nick ends at "!" or "@". Several status prefixes (@+#chan) must not avoid the AEAD rules.
		l_aeadContact = AeadContact(*l_ini, l_aeadNetwork, l_ircTarget, l_line.substr(1, l_line.find_first_of("!@ ", 1) - 1), l_tooManyTargets);
		// Anybody can use the nick -psyBNC, so its log lines get no exception in a conversation with an AEAD key.
		if(l_cmd_type == CMD_PRIVMSG && l_line.compare(0, 16, ":-psyBNC!psyBNC@") == 0 && !l_tooManyTargets && !l_ini->HasAeadKeyForTarget(l_aeadContact))
		{
			// psyBNC private message log playback hack
			// example <-psyBNC> Thu Dec 27 20:52:38 :(nick!ident@host) +OK blowcryptedtext
			// example 2: <-psyBNC> lk~Thu Nov 29 00:01:43 :(nick!ident@host) +OK blowcryptedtext
			// example 3: <-psyBNC> ef'Thu Nov 29 00:01:43 :(nick!ident@host) +OK blowcryptedtext

			l_tmpPos = l_message.find(" :(");

			if(l_tmpPos == std::string::npos || l_tmpPos == 0)
				return nullptr;

			std::string::size_type l_endPos = l_message.find(") ", l_tmpPos + 3);

			if(l_endPos == std::string::npos)
				return nullptr;

			l_contact = l_message.substr(l_tmpPos + 3, l_endPos - l_tmpPos - 3);
			std::string l_timestamp = l_message.substr(0, l_tmpPos);

			l_tmpPos = l_timestamp.find_first_of("~'");

			if(l_tmpPos != std::string::npos)
			{
				// move network prefix to nick.... :oh god why:
				l_contact = l_timestamp.substr(0, l_tmpPos + 1) + l_contact;
				l_timestamp.erase(0, l_tmpPos + 1);
			}

			l_leading = "[" + l_timestamp + "] <" + l_contact + "> ";
			l_message.erase(0, l_endPos + 2);

			// this *must* be a query message, so split off nick (in order to find the key later):
			l_tmpPos = l_contact.find('!');
			l_contact = (l_tmpPos != std::string::npos ? l_contact.substr(0, l_tmpPos) : "");

			l_aeadContact = l_contact;
			l_psyLogHack = true;
		}

		const auto l_statusNames = l_psyLogHack ? std::vector<std::string>() : StatusTargetNames(l_contact);
		if(!l_statusNames.empty())
		{
			// onotice or something like that. "&#chan" is more likely a notice to the protected
			// ops of #chan than a local channel, unless there is a key for the literal name.
			l_contact = l_statusNames.back();
		}
		else if(!l_contact.empty() && !l_psyLogHack)
		{
			switch(l_contact[0])
			{
			case '&':
			case '#':
				// channel, l_contact = channel name, all is fine.
				break;
			case '@':
			case '+':
			case '%':
			case '~': 	// receive notice to group target ~#chan
				// networks like Rizon permit giving ~ status even to un-identified nick(s)
				// onotice or something like that.
				l_contact.erase(0, 1);
				// left in l_contact is the channel name.
				break;
			default:
				// probably a query message. Need to make l_contact the nick name:
				{
					l_tmpPos = l_line.find('!');

					if(l_tmpPos != std::string::npos)
					{
						l_contact = l_line.substr(1, l_tmpPos - 1);
					}
					else
					{
						l_contact.clear();
					}
				}
				// :TODO: for future versions: keep track of local nickname and use that to determine channel/query.
			}
		}

	}

	if(l_contact.empty() && l_aeadContact.empty() && !l_tooManyTargets)
		return nullptr;

	const std::string l_networkName = SocketNetwork(a_socket);
	// The script explains why it cannot take an offered key now.
	const bool l_keyNotice = l_cmd_type == CMD_NOTICE && IsKeyNotice(l_message);
	if(char* l_locked = l_keyNotice ? nullptr : OnIncomingLocked(*l_ini, l_networkName, {l_ircTarget, l_contact, l_aeadContact},
		l_tag + l_line.substr(0, l_msgPos) + l_leading, l_message, l_tooManyTargets))
	{
		ar_result = Incoming::Marked;
		return l_locked;
	}
	const std::string l_received = l_message;
	bool l_markNotice = false;
	// Leaves the text as it is, with the mark if this is a notice in an AEAD conversation.
	const auto l_unchanged = [&]() -> char* {
		ar_result = l_markNotice ? Incoming::Marked : Incoming::Unchanged;
		return l_markNotice ? CopyIrcLine(l_tag + l_line.substr(0, l_msgPos) + UnauthenticatedMark(*l_ini) + " " + l_received + "\n") : nullptr;
	};
	if(l_cmd_type == CMD_PRIVMSG || l_cmd_type == CMD_NOTICE)
	{
		// Messages and notices have their own frames, so neither can be passed off as the other.
		const auto l_kind = l_cmd_type == CMD_NOTICE ? fish_aead::Kind::Notice : fish_aead::Kind::Message;
		const std::string l_network = AeadNetworkName(l_networkName);
		const bool l_explicitChannel = l_ircTarget.starts_with('#') || l_ircTarget.starts_with('&');
		std::string l_aeadKey = l_explicitChannel ? l_ini->GetAeadKey(l_network, l_ircTarget) : std::string();
		if(l_aeadKey.empty())
			l_aeadKey = l_ini->GetAeadKey(l_network, l_aeadContact);
		const bool l_aeadFrame = l_message.starts_with(fish_aead::KindMarker(l_kind));
		if(l_aeadFrame)
		{
			const auto l_frame = WithoutIrcTerminator(std::string_view(l_untrimmed).substr(l_msgPos));
			fish_aead::Key l_key{};
			std::string l_plaintext, l_mark = AeadMark(*l_ini);
			std::int64_t l_sealed = 0;
			bool l_opened = l_leading.empty() && l_line.size() + 2 <= 512 && fish_aead::ParseKey(l_aeadKey, l_key);
			if(l_opened && !fish_aead::Open(l_kind, l_key, l_frame, l_plaintext))
			{
				// Played back by a bouncer. Anybody could send it again, so it always shows its date.
				l_opened = l_ini->GetBool(L"aead_show_old", false) && fish_aead::OpenOld(l_kind, l_key, l_frame, l_plaintext, l_sealed);
				if(l_opened)
					l_mark = DatedMark(l_mark, "OLD ", LocalDate(l_sealed));
			}
			l_opened = l_opened && l_plaintext.front() != 0x01;
			OPENSSL_cleanse(l_key.data(), l_key.size());
			OPENSSL_cleanse(l_aeadKey.data(), l_aeadKey.size());
			if(l_opened)
			{
				// Authenticated lines always carry a mark that ordinary text cannot obtain
				// from FiSH, so that they can be told apart from injected plaintext.
				ar_result = Incoming::Final;
				const std::string l_head = l_tag + l_line.substr(0, l_msgPos);
				l_mark += " ";
				const auto l_action = l_kind == fish_aead::Kind::Message ? fish_aead::ActionText(l_plaintext) : std::string_view();
				if(!l_action.empty())
					return CopyIrcLine(l_head + "\x01""ACTION " + l_mark + std::string(l_action) + "\x01\n");
				return CopyIrcLine(l_head + l_mark + l_plaintext + "\n");
			}
		}
		// Keys of other networks and similar spellings count too: the server chooses the network name.
		const bool l_ownKey = !l_aeadKey.empty();
		const bool l_aeadConversation = l_ownKey || l_tooManyTargets || l_ini->HasAeadKeyForTarget(l_aeadContact)
			|| (l_explicitChannel && l_ircTarget != l_aeadContact && l_ini->HasAeadKeyForTarget(l_ircTarget));
		OPENSSL_cleanse(l_aeadKey.data(), l_aeadKey.size());
		if(l_cmd_type == CMD_NOTICE)
		{
			// Legacy settings still apply to notices, so ciphertext is decrypted below and then marked.
			// Key exchanges and CTCP replies must reach the script and mIRC as they are.
			l_markNotice = l_aeadConversation && !IsKeyNotice(l_message) && !l_message.starts_with('\x01');
		}
		else if(l_aeadConversation)
		{
			// Anything else in an AEAD conversation, including legacy ciphertext and
			// frames that fail authentication, stays opaque and is marked or dropped. A key of another
			// network can belong to somebody else with the same name, so those lines are only marked.
			ar_result = Incoming::Marked;
			if(l_ownKey && l_ini->GetBool(L"aead_drop_plaintext", false))
				return CopyIrcLine({});
			std::string l_text = l_message;
			std::string l_action;
			if(!_strnicmp(l_text.c_str(), "\x01""ACTION ", 8)) // mIRC also shows "action".
			{
				l_action = "\x01""ACTION ";
				l_text.erase(0, l_action.size());
			}
			else if(!_strnicmp(l_text.c_str(), "\x01""SOUND ", 7))
			{
				// mIRC shows "SOUND file text" as an action with this text. Show the file name too, behind the mark.
				l_action = "\x01""ACTION ";
				l_text.erase(0, 7);
			}
			else if(l_text.starts_with('\x01'))
				return nullptr; // Leave other CTCP requests to mIRC.
			return CopyIrcLine(l_tag + l_line.substr(0, l_msgPos) + l_leading + l_action
				+ UnauthenticatedMark(*l_ini) + " " + l_text + "\n");
		}
		if(l_contact.empty() || l_aeadFrame || !l_legacyCipher)
			return l_unchanged();
	}

	if(l_cmd_type == CMD_PRIVMSG && !_strnicmp(l_message.c_str(), "\x01""ACTION ", 8))
	{
		l_message.erase(0, 8);
		if(l_message.size() > 0 && l_message[l_message.size() - 1] == 0x01) l_message.erase(l_message.size() - 1);
		l_cmd_type = CMD_ACTION;
	}

	if(l_message.find("+OK ") == 0)
		l_message.erase(0, 4);
	else if(l_message.find("mcps ") == 0)
		l_message.erase(0, 5);
	else
		return l_unchanged(); // something must have gone awry.

	// account for stuff like trailing time stamps from BNCs:
	if((l_tmpPos = l_message.find(' ')) != std::string::npos)
	{
		l_trailing = l_message.substr(l_tmpPos);
		l_message.erase(l_tmpPos);
	}

	// get blowfish key...
	bool l_cbc;

	std::string l_blowKey;
	auto l_literalNames = StatusTargetNames(l_ircTarget);
	if(!l_literalNames.empty())
	{
		// Same order as for outgoing lines.
		l_literalNames.pop_back();
		l_literalNames.insert(l_literalNames.begin(), l_ircTarget);
		for(const auto& l_name : l_literalNames)
		{
			l_blowKey = l_ini->GetBlowKey(l_networkName, l_name, l_cbc);
			if(!l_blowKey.empty())
			{
				l_contact = l_name;
				break;
			}
		}
	}
	if(l_blowKey.empty())
		l_blowKey = l_ini->GetBlowKey(l_networkName, l_contact, l_cbc);

	if(l_blowKey.empty())
		return l_unchanged();

	// put together new message:
	std::string l_newMsg;

	const bool l_messageCbc = !l_message.empty() && l_message[0] == '*';
	const bool l_weakerMode = l_cbc && !l_messageCbc;
	if(l_messageCbc != l_cbc && l_ini->GetBool(L"strict_cipher_mode", false))
		return l_unchanged();
	l_cbc = l_messageCbc;
	if(l_cbc)
		l_message.erase(0, 1);

	int l_decryptionResult = blowfish_decrypt_auto(l_cbc, l_message, l_newMsg, l_blowKey);
	OPENSSL_cleanse(l_blowKey.data(), l_blowKey.size());

	if(l_weakerMode && l_decryptionResult >= 0 && (l_cmd_type == CMD_PRIVMSG || l_cmd_type == CMD_ACTION || l_cmd_type == CMD_NOTICE))
		WarnEcbFromCbcContact(a_socket, l_contact, std::string_view(l_line).substr(1, l_line.find_first_of("! ") - 1));

	if(l_decryptionResult == 0)
	{
		// compatibility fix
		// (we only encode the actual MSG part of CTCP ACTIONs, but the old FiSH.dll and some scripts etc.
		// encode the whole thing including \x01 and so on)
		if(l_cmd_type == CMD_PRIVMSG && !_strnicmp(l_newMsg.c_str(), "\x01""ACTION ", 8))
		{
			l_newMsg.erase(0, 8);
			if(l_newMsg.size() > 0 && l_newMsg[l_newMsg.size() - 1] == 0x01) l_newMsg.erase(l_newMsg.size() - 1);
			l_cmd_type = CMD_ACTION;
		}
		// this obviously needs to be done before appending the crypt mark... fixed 2011-11.
	}

	switch(l_decryptionResult)
	{
	case -1:
		l_newMsg = l_message + "=[FiSH: DECRYPTION FAILED!]=";
		break;
	case 1:
		l_newMsg += "\x02&\x02";
		 /* fall through */
	case 0:
		l_newMsg += l_trailing;
		if(l_ini->GetSectionBool(l_networkName, l_contact, L"mark_encrypted", !l_ini->GetStringW(L"mark_encrypted", L"").empty()))
		{ // try local setting and use global setting as default ^^
			int l_markPos = l_ini->GetInt(L"mark_position"); // 1 = append, 2 = prepend, 0 = disabled
			if(l_markPos > 0 && l_markPos <= 2)
			{
				const std::string l_mark = IniMark(*l_ini, L"mark_encrypted");

				if(l_markPos == 1)
					l_newMsg.append(l_mark);
				else
					l_newMsg.insert(0, l_mark);
			}
		}
		break;
	}

	// form new line:
	l_newMsg = l_tag + l_line.substr(0, l_msgPos) +
		(l_cmd_type == CMD_ACTION ? "\x01""ACTION " : "") +
		(l_markNotice ? UnauthenticatedMark(*l_ini) + " " : "") +
		l_leading + l_newMsg +
		(l_cmd_type == CMD_ACTION ? "\x01\n" : "\n");

	// return and let fish_inject handle the rest:
	ar_result = l_markNotice ? Incoming::Marked : Incoming::Decrypted;
	char* szResult = new char[l_newMsg.size() + 1];
	strcpy_s(szResult, l_newMsg.size() + 1, l_newMsg.c_str());

	return szResult;
}


static std::string_view AeadTarget(std::string_view a_target)
{
	if(const auto l_names = StatusTargetNames(a_target); !l_names.empty())
		return a_target.substr(a_target.size() - l_names.back().size());
	const auto l_prefixEnd = a_target.find_first_not_of("~@%+");
	if(l_prefixEnd == std::string_view::npos)
		return a_target;
	a_target.remove_prefix(l_prefixEnd);
	if(a_target.starts_with("&#") || a_target.starts_with("&&"))
		a_target.remove_prefix(1);
	if(!a_target.starts_with('#') && !a_target.starts_with('&'))
		a_target = a_target.substr(0, a_target.find_first_of("!@%"));
	return a_target;
}


// Reserve space for the server's :nick!user@host prefix on a relayed line.
// Message tags have their own IRCv3 budget outside this length.
static constexpr size_t RelayPrefixAllowance = 128;


// Finds the first target of a list that has an AEAD key. ar_keyHex stays empty when that key
// belongs to another network or another spelling of the target.
static bool FindAeadTarget(const CBlowIni& a_ini, const std::string& a_network, std::string_view a_targets, std::string& ar_keyHex)
{
	for(const std::string& l_target : SplitTargets(a_targets))
	{
		const std::string l_contact(AeadTarget(l_target));
		ar_keyHex = a_ini.GetAeadKey(a_network, l_target);
		if(ar_keyHex.empty() && l_contact != l_target)
			ar_keyHex = a_ini.GetAeadKey(a_network, l_contact);
		if(!ar_keyHex.empty() || a_ini.HasAeadKeyForTarget(l_target) || (l_contact != l_target && a_ini.HasAeadKeyForTarget(l_contact)))
			return true;
	}
	return false;
}


static char* SuppressFailedEncryption(const std::string& a_target, const std::string& a_reason);
static const std::string s_renamedReason = "a contact with a key changed nick to this one, and the key was not copied. ";


// How to allow plain text. A command with a name that cannot be shown would be for another contact.
static std::string AllowPlainHint(const std::string& a_target)
{
	const std::string l_name = KeyNames(a_target).back();
	return SafeName(l_name) == l_name ? "To allow plain text here, type /FiSH.allowplain " + l_name
		: "To allow plain text here, open its window and use ReefCrypt > Allow plain text here in the menu";
}


// Text for a nick that a contact with an AEAD key changed to, if no key protects it there.
static char* BlockRenamedAead(HANDLE a_socket, const CBlowIni& a_ini, std::string_view a_targets)
{
	for(const std::string& l_name : SplitTargets(a_targets))
	{
		if((RenamedKeys(l_name) & KEY_AEAD) && !PlainTextAllowed(a_ini, a_socket, l_name)
			&& !FindTargetKey(a_ini, SocketNetwork(a_socket), l_name).Exists())
			return SuppressFailedEncryption(l_name, s_renamedReason + AllowPlainHint(l_name));
	}
	return nullptr;
}


// People edit the topic they see, with its mark. Removes one mark that ReefCrypt put in front.
static std::string_view WithoutTopicMark(std::string_view a_text, const CBlowIni& a_ini)
{
	constexpr std::string_view Date = "0000-00-00 00:00";
	const std::string l_aead = AeadMark(a_ini);
	for(const auto l_note : {std::string_view(), OldTopicNote, WrongDateNote})
	{
		const std::string l_mark = DatedMark(l_aead, l_note, Date);
		const size_t l_date = l_mark.size() - Date.size() - l_aead.ends_with(']');
		if(a_text.size() < l_mark.size() || (a_text.size() > l_mark.size() && a_text[l_mark.size()] != ' '))
			continue;
		bool l_same = true;
		for(size_t i = 0; i < l_mark.size() && l_same; ++i)
		{
			const bool l_digit = i >= l_date && i < l_date + Date.size() && Date[i - l_date] == '0';
			l_same = l_digit ? a_text[i] >= '0' && a_text[i] <= '9' : a_text[i] == l_mark[i];
		}
		if(l_same)
			return a_text.substr(std::min(l_mark.size() + 1, a_text.size()));
	}
	const std::string l_unauthenticated = UnauthenticatedMark(a_ini) + " ";
	return a_text.starts_with(l_unauthenticated) ? a_text.substr(l_unauthenticated.size()) : a_text;
}


static char* OnOutgoingLegacy(HANDLE a_socket, const char* a_line, size_t a_len);


// A new topic for a channel with an AEAD key. a_line has no terminator.
// Returns nullptr to leave the line as it is.
static char* OnOutgoingAeadTopic(HANDLE a_socket, std::string_view a_line, size_t a_cmdStart, size_t a_cmdEnd, const CBlowIni& a_ini)
{
	const size_t l_chanStart = a_line.find_first_not_of(' ', a_cmdEnd);
	if(l_chanStart == std::string_view::npos)
		return nullptr;
	const size_t l_chanEnd = a_line.find(' ', l_chanStart);
	if(l_chanEnd == std::string_view::npos)
		return nullptr; // "TOPIC #chan" only asks for the current topic.
	const size_t l_bodyStart = a_line.find_first_not_of(' ', l_chanEnd);
	if(l_bodyStart == std::string_view::npos)
		return nullptr;
	const bool l_hasColon = a_line[l_bodyStart] == ':';
	auto l_text = a_line.substr(l_bodyStart + l_hasColon);
	if(l_text.find_first_not_of(' ') == std::string_view::npos)
		return nullptr; // Clearing the topic reveals nothing.

	const auto l_channel = a_line.substr(l_chanStart, l_chanEnd - l_chanStart);
	std::string l_keyHex;
	if(!FindAeadTarget(a_ini, AeadNetworkName(SocketNetwork(a_socket)), l_channel, l_keyHex))
		return nullptr;
	const auto l_reject = [&l_keyHex](const std::string& a_reason) {
		OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
		return DropAeadMessage(a_reason.c_str());
	};
	// Some servers take a list of channels, each with its own key.
	if(l_channel.starts_with(':') || l_channel.find(',') != std::string_view::npos || (!l_hasColon && l_text.find(' ') != std::string_view::npos))
		return l_reject("topic not sent: unsupported IRC message format.");
	l_text = WithoutTopicMark(l_text, a_ini);
	if(l_text.find_first_not_of(' ') == std::string_view::npos)
		return l_reject("topic not sent: there is no text after the mark. To clear the topic, remove the mark too.");

	const std::string l_tag(a_line.substr(0, a_cmdStart));
	const std::string l_head = std::string(a_line.substr(a_cmdStart, a_cmdEnd - a_cmdStart)) + " " + std::string(l_channel) + " :";
	if(a_cmdEnd - a_cmdStart != 5)
		return l_reject("topic not sent: " + SafeName(a_line.substr(a_cmdStart, a_cmdEnd - a_cmdStart)) + " cannot be encrypted.");

	// A channel that also has a legacy key and encrypt_topic=1 keeps its legacy topics.
	// Anything the legacy path would let through in plaintext is sealed instead.
	// Without a legacy key here, the AEAD key decides alone, whatever other networks have.
	const std::string l_legacyLine = l_tag + l_head + std::string(l_text) + "\r\n";
	char* const l_legacy = FindTargetKey(a_ini, SocketNetwork(a_socket), std::string(l_channel)).Exists()
		? OnOutgoingLegacy(a_socket, l_legacyLine.data(), l_legacyLine.size()) : nullptr;
	if(l_legacy)
	{
		const std::string_view l_result(l_legacy);
		if(l_result.empty() || l_result.starts_with(l_tag + l_head + "+OK "))
		{
			OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
			if(!l_result.empty())
				EchoToMirc("*** ReefCrypt AEAD: warning, TOPIC is not protected by AEAD. Legacy settings apply to it.");
			return l_legacy;
		}
		delete[] l_legacy;
	}

	if(l_keyHex.empty())
		return DropAeadMessage("topic blocked because the network or target spelling does not match the key.");
	if(!a_ini.GetBool(L"process_outgoing", true))
		return l_reject("topic blocked because outgoing encryption is disabled.");
	const size_t l_overhead = l_head.size() + 2 + RelayPrefixAllowance;
	const size_t l_space = l_overhead < 512 ? 512 - l_overhead : 0;
	// A topic is a single value and cannot be split.
	const size_t l_capacity = fish_aead::TopicCapacity(std::min(l_space, TopicLength(a_socket)));
	if(l_text.size() > l_capacity)
		return l_reject("topic not sent: " + std::to_string(l_text.size()) + " bytes, but only " + std::to_string(l_capacity) + " fit on this server.");

	fish_aead::Key l_key{};
	std::string l_frame;
	const bool l_sealed = fish_aead::ParseKey(l_keyHex, l_key) && fish_aead::SealTopic(l_key, l_text, l_frame);
	OPENSSL_cleanse(l_key.data(), l_key.size());
	OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
	return l_sealed ? CopyIrcLine(l_tag + l_head + l_frame + "\r\n") : DropAeadMessage("topic could not be encrypted.");
}


enum class SealResult { Ok, TooLong, Failed };

// Seals a_text as one or more complete lines that start with a_head. a_prefix is sealed in front
// of every part. Wipes the key.
static SealResult SealLines(fish_aead::Kind a_kind, std::string& ar_keyHex, std::string_view a_tag, const std::string& a_head,
	std::string_view a_prefix, std::string_view a_text, std::string& ar_lines)
{
	// mIRC cuts very long input into separate lines before they get here. Blocking one of
	// them would still deliver the others, so send a long line as several messages.
	constexpr size_t MaxMessagesPerLine = 4;
	const size_t l_overhead = a_head.size() + 2 + RelayPrefixAllowance;
	const size_t l_space = l_overhead < 512 ? fish_aead::PlaintextCapacity(512 - l_overhead, a_kind) : 0;
	const size_t l_capacity = l_space > a_prefix.size() ? l_space - a_prefix.size() : 0;
	std::vector<std::string_view> l_parts;
	const bool l_fits = fish_aead::SplitPlaintext(a_text, l_capacity, MaxMessagesPerLine, l_parts);

	// Seal every part before sending any, so that a failure never leaves half a message.
	fish_aead::Key l_key{};
	std::string l_lines;
	bool l_sealed = l_fits && fish_aead::ParseKey(ar_keyHex, l_key);
	for(const auto l_part : l_parts)
	{
		std::string l_plaintext(a_prefix), l_frame;
		l_plaintext += l_part;
		l_sealed = l_sealed && fish_aead::Seal(a_kind, l_key, l_plaintext, l_frame);
		l_lines.append(a_tag).append(a_head).append(l_frame).append("\r\n");
	}
	OPENSSL_cleanse(l_key.data(), l_key.size());
	OPENSSL_cleanse(ar_keyHex.data(), ar_keyHex.size());
	if(!l_sealed)
		return l_fits ? SealResult::Failed : SealResult::TooLong;
	ar_lines = std::move(l_lines);
	return SealResult::Ok;
}


// CPRIVMSG and CNOTICE name a channel in front of the text. Anything else there may be text.
static bool IsChannelWord(std::string_view a_word)
{
	return a_word.size() > 1 && (a_word.front() == '#' || a_word.front() == '&');
}


// A NOTICE, or a server command that delivers one, to a target with an AEAD key.
// a_line has no terminator. Returns nullptr to leave the line to the legacy settings.
static char* OnOutgoingAeadNotice(HANDLE a_socket, std::string_view a_line, size_t a_cmdStart, size_t a_cmdEnd, const CBlowIni& a_ini)
{
	const auto l_cmd = a_line.substr(a_cmdStart, a_cmdEnd - a_cmdStart);
	const bool l_plainNotice = l_cmd.size() == 6, l_cnotice = l_cmd.size() == 7;
	const size_t l_targetStart = a_line.find_first_not_of(' ', a_cmdEnd);
	if(l_targetStart == std::string_view::npos)
		return nullptr;
	size_t l_targetEnd = a_line.find(' ', l_targetStart);
	const auto l_targets = a_line.substr(l_targetStart, l_targetEnd - l_targetStart);
	std::string l_keyHex;
	const bool l_hasKey = FindAeadTarget(a_ini, AeadNetworkName(SocketNetwork(a_socket)), l_targets, l_keyHex);
	const auto l_names = SplitTargets(l_targets);
	if(!l_hasKey && std::none_of(l_names.begin(), l_names.end(), [](const auto& a_name) { return (RenamedKeys(a_name) & KEY_AEAD) != 0; }))
		return nullptr;
	const auto l_reject = [&l_keyHex](const std::string& a_reason) {
		OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
		return DropAeadMessage(a_reason.c_str());
	};

	std::string l_head(a_line.substr(a_cmdStart, a_cmdEnd - a_cmdStart));
	l_head.append(" ").append(l_targets);
	size_t l_bodyStart = a_line.find_first_not_of(' ', l_targetEnd);
	// Without the exact form that mIRC sends, a part of the text could be taken for the channel.
	bool l_badForm = l_cnotice;
	if(l_cnotice && l_bodyStart != std::string_view::npos)
	{
		// CNOTICE nick #channel :text
		const size_t l_channelEnd = a_line.find(' ', l_bodyStart);
		const auto l_channel = a_line.substr(l_bodyStart, l_channelEnd - l_bodyStart);
		if(IsChannelWord(l_channel))
		{
			l_head.append(" ").append(l_channel);
			l_bodyStart = a_line.find_first_not_of(' ', l_channelEnd);
			l_badForm = l_bodyStart == std::string_view::npos || a_line[l_bodyStart] != ':';
		}
	}
	l_head += " :";
	const bool l_hasColon = l_bodyStart != std::string_view::npos && a_line[l_bodyStart] == ':';
	const auto l_text = l_bodyStart == std::string_view::npos ? std::string_view() : a_line.substr(l_bodyStart + l_hasColon);
	if(l_text.empty())
	{
		OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
		return nullptr; // There is nothing to protect.
	}

	const auto l_tag = a_line.substr(0, a_cmdStart);
	const bool l_ctcp = l_text.front() == 0x01 && !l_badForm;
	if(!l_hasKey)
	{
		// A contact with an AEAD key had another nick before. The same notices as below need no key.
		const bool l_open = (l_plainNotice || l_cnotice) && (!a_ini.GetBool(L"aead_notice", true) || IsKeyNotice(l_text) || l_ctcp);
		return l_open ? nullptr : BlockRenamedAead(a_socket, a_ini, l_targets);
	}
	if((l_plainNotice || l_cnotice) && IsKeyNotice(l_text))
	{
		OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
		return CopyIrcLine(std::string(a_line) + "\r\n");
	}
	// WALLCHOPS and the like can never be encrypted, also not with the legacy settings.
	if(!l_plainNotice && !l_cnotice)
		return l_reject("notice not sent: " + SafeName(l_cmd) + " cannot be encrypted.");
	constexpr auto LegacyWarning = "*** ReefCrypt AEAD: warning, NOTICE is not protected by AEAD. Legacy settings apply to it.";
	// mIRC answers CTCP requests by itself, and the other client has to parse the answer.
	if(!a_ini.GetBool(L"aead_notice", true) || l_ctcp)
	{
		OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
		if(l_text.find('\r') != std::string_view::npos)
		{
			// The injector asks once more for the part in front of the CR, unless this line is changed.
			const std::string l_line = std::string(a_line) + "\r\n";
			char* const l_legacy = OnOutgoingLegacy(a_socket, l_line.data(), l_line.size());
			if(l_legacy)
				EchoToMirc(LegacyWarning);
			return l_legacy;
		}
		EchoToMirc(LegacyWarning);
		return nullptr;
	}
	if(l_badForm || l_targets.starts_with(':') || l_targets.find(',') != std::string_view::npos || (!l_hasColon && l_text.find(' ') != std::string_view::npos))
		return l_reject("notice not sent: unsupported IRC message format.");

	// Without a legacy key here, the AEAD key decides alone, whatever other networks have.
	if(FindTargetKey(a_ini, SocketNetwork(a_socket), std::string(l_targets)).Exists())
	{
		// A contact that also has a legacy key and encrypt_notice=1 keeps receiving legacy notices.
		// Anything the legacy path would let through in plaintext is sealed instead.
		const std::string l_legacyHead = std::string(l_tag) + l_head;
		const std::string l_legacyLine = l_legacyHead + std::string(l_text) + "\r\n";
		if(char* l_legacy = OnOutgoingLegacy(a_socket, l_legacyLine.data(), l_legacyLine.size()))
		{
			const std::string_view l_result(l_legacy);
			if(l_result.empty() || l_result.starts_with(l_legacyHead + "+OK "))
			{
				OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
				if(!l_result.empty())
					EchoToMirc(LegacyWarning);
				return l_legacy;
			}
			delete[] l_legacy;
		}
	}

	if(l_keyHex.empty())
		return DropAeadMessage("notice blocked because the network or target spelling does not match the key.");
	if(!a_ini.GetBool(L"process_outgoing", true))
		return l_reject("notice blocked because outgoing encryption is disabled.");

	std::string l_lines;
	switch(SealLines(fish_aead::Kind::Notice, l_keyHex, l_tag, l_head, {}, l_text, l_lines))
	{
	case SealResult::TooLong:
		return DropAeadMessage("notice is too long, nothing was sent.");
	case SealResult::Failed:
		return DropAeadMessage("notice could not be encrypted.");
	case SealResult::Ok:
		break;
	}
	if(FirstReport(s_aeadNoticeHints, a_socket, std::string(l_targets)))
	{
		const std::string l_name = SafeName(l_targets);
		EchoToMirc("*** ReefCrypt AEAD: NOTICE to " + l_name + " is now encrypted. " + l_name + " needs ReefCrypt 1.3 to read it.");
	}
	return CopyIrcLine(l_lines);
}


static char* OnOutgoingAead(HANDLE a_socket, std::string_view a_line, const CBlowIni& a_ini)
{
	const auto l_line = WithoutIrcTerminator(a_line);
	const size_t l_cmdStart = FindCommand(l_line);
	if(l_cmdStart == std::string_view::npos)
		return nullptr;
	const size_t l_cmdEnd = l_line.find(' ', l_cmdStart);
	if(l_cmdEnd == std::string_view::npos)
		return nullptr;
	const auto l_cmd = l_line.substr(l_cmdStart, l_cmdEnd - l_cmdStart);
	// SATOPIC is the TOPIC of a server operator.
	for(const std::string_view l_topic : {"TOPIC", "SATOPIC"})
	{
		if(l_cmd.size() == l_topic.size() && !_strnicmp(l_cmd.data(), l_topic.data(), l_topic.size()))
			return OnOutgoingAeadTopic(a_socket, l_line, l_cmdStart, l_cmdEnd, a_ini);
	}
	const bool l_privmsg = l_cmd.size() == 7 && !_strnicmp(l_cmd.data(), "PRIVMSG", 7);
	// WALLCHOPS and its variants are channel notices to operators or voiced users.
	for(const std::string_view l_notice : {"NOTICE", "CNOTICE", "WALLCHOPS", "WALLHOPS", "WALLVOICES"})
	{
		if(l_cmd.size() == l_notice.size() && !_strnicmp(l_cmd.data(), l_notice.data(), l_notice.size()))
			return OnOutgoingAeadNotice(a_socket, l_line, l_cmdStart, l_cmdEnd, a_ini);
	}
	if(!l_privmsg && !(l_cmd.size() == 8 && !_strnicmp(l_cmd.data(), "CPRIVMSG", 8)))
		return nullptr;
	const size_t l_targetStart = l_line.find_first_not_of(' ', l_cmdEnd);
	if(l_targetStart == std::string_view::npos)
		return nullptr;
	const size_t l_targetEnd = l_line.find(' ', l_targetStart);
	const auto l_targets = l_line.substr(l_targetStart, l_targetEnd - l_targetStart);

	std::string l_keyHex;
	// Normally the socket layer has already split multi-target PRIVMSG lines.
	// If it could not split this variant, suppress the entire list if any target uses AEAD.
	if(!FindAeadTarget(a_ini, AeadNetworkName(SocketNetwork(a_socket)), l_targets, l_keyHex))
		return BlockRenamedAead(a_socket, a_ini, l_targets);
	// NETWORK is supplied by the server. A mismatched or missing token must
	// not make a known protected target silently switch to a weaker mode.
	if(l_keyHex.empty())
		return DropAeadMessage("message blocked because the network or target spelling does not match the key.");

	const auto l_reject = [&l_keyHex](const char* a_reason) {
		OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
		return DropAeadMessage(a_reason);
	};
	if(!a_ini.GetBool(L"process_outgoing", true))
		return l_reject("message blocked because outgoing encryption is disabled.");
	size_t l_bodyStart = l_line.find_first_not_of(' ', l_targetEnd);
	if(!l_privmsg && l_bodyStart != std::string_view::npos)
	{
		// CPRIVMSG nick #channel :text, which mIRC uses for an operator of the channel. It arrives as a PRIVMSG.
		const size_t l_channelEnd = l_line.find(' ', l_bodyStart);
		if(!IsChannelWord(l_line.substr(l_bodyStart, l_channelEnd - l_bodyStart)))
			return l_reject("unsupported IRC message format.");
		l_bodyStart = l_line.find_first_not_of(' ', l_channelEnd);
		// Without the colon, the word could be the start of the text.
		if(l_bodyStart != std::string_view::npos && l_line[l_bodyStart] != ':')
			return l_reject("unsupported IRC message format.");
	}
	if(l_targets.starts_with(':') || l_targets.find(',') != std::string_view::npos || l_bodyStart == std::string_view::npos)
		return l_reject("unsupported IRC message format.");
	const bool l_hasColon = l_line[l_bodyStart] == ':';
	auto l_plaintext = l_line.substr(l_bodyStart + l_hasColon);
	// An action is an ordinary message with a prefix. Every other CTCP stays blocked.
	constexpr std::string_view ActionStart = "\x01""ACTION ";
	const bool l_action = l_plaintext.size() > ActionStart.size() + 1 && l_plaintext.starts_with(ActionStart) && l_plaintext.ends_with('\x01');
	if(l_action)
		l_plaintext = l_plaintext.substr(ActionStart.size(), l_plaintext.size() - ActionStart.size() - 1);
	if(l_plaintext.empty() || l_plaintext.front() == 0x01 || (l_action && l_plaintext.find('\x01') != std::string_view::npos)
		|| (!l_hasColon && l_plaintext.find(' ') != std::string_view::npos))
		return l_reject("unsupported IRC message format.");

	std::string l_lines;
	const std::string l_head = std::string(l_line.substr(l_cmdStart, l_bodyStart - l_cmdStart)) + ":";
	switch(SealLines(fish_aead::Kind::Message, l_keyHex, l_line.substr(0, l_cmdStart), l_head,
		l_action ? fish_aead::ActionPrefix : std::string_view(), l_plaintext, l_lines))
	{
	case SealResult::TooLong:
		return DropAeadMessage("message is too long, nothing was sent.");
	case SealResult::Failed:
		return DropAeadMessage("message could not be encrypted.");
	case SealResult::Ok:
		break;
	}
	return CopyIrcLine(l_lines);
}


// Longest plaintext whose ECB or CBC ciphertext, with the CBC marker, fits in a_length characters.
static size_t LegacyPlaintextCapacity(bool a_cbc, size_t a_length)
{
	if(!a_cbc)
		return a_length / 12 * 8; // Each 8-byte block becomes 12 characters.
	// "*", then Base64 of an 8-byte IV block and the 8-byte blocks of the text.
	const size_t l_blocks = a_length > 0 ? (a_length - 1) / 4 * 3 / 8 : 0;
	return l_blocks > 1 ? (l_blocks - 1) * 8 : 0;
}


static char* SuppressFailedEncryption(const std::string& a_target, const std::string& a_reason)
{
	const std::string l_msg = "*** ReefCrypt: message to " + SafeName(a_target) + " NOT sent: " + a_reason;
	::OutputDebugStringA(("ReefCrypt: " + l_msg + "\n").c_str());
	EchoToMirc(l_msg);
	// An empty replacement tells the injector to drop the line.
	return new char[1]{};
}


// Whether fish_inject cannot send anything in place of a line of this connection.
static bool IsWebSocket(HANDLE a_socket)
{
	const HMODULE l_inject = ::GetModuleHandleA(FISH_INJECT_ENGINE_DLLNAME);
	const auto l_function = l_inject ? reinterpret_cast<Is_WebSocket_Connection_Function>(::GetProcAddress(l_inject, FISH_INJECT_WEBSOCKET_FUNCTION)) : nullptr;
	return l_function && l_function(a_socket);
}


// Nothing is encrypted on a WebSocket connection, so text for a target with a key is not sent at
// all. This includes what the settings leave unencrypted elsewhere, such as notices and topics.
static char* OnOutgoingWebSocket(HANDLE a_socket, std::string_view a_line, const CBlowIni& a_ini)
{
	if(!IsWebSocket(a_socket))
		return nullptr;
	const auto l_line = WithoutIrcTerminator(a_line);
	size_t l_pos = FindCommand(l_line);
	const auto l_nextWord = [&] {
		l_pos = std::min(l_pos, l_line.size());
		const auto l_word = l_line.substr(l_pos, l_line.find(' ', l_pos) - l_pos);
		l_pos = l_line.find_first_not_of(' ', l_pos + l_word.size());
		return std::string(l_word);
	};
	const std::string l_cmd = l_nextWord();
	const auto l_is = [&l_cmd](const char* a_name) { return !_stricmp(l_cmd.c_str(), a_name); };
	const bool l_notice = l_is("NOTICE") || l_is("CNOTICE");
	if(!l_notice && !l_is("PRIVMSG") && !l_is("CPRIVMSG") && !l_is("TOPIC") && !l_is("SATOPIC")
		&& !l_is("WALLCHOPS") && !l_is("WALLHOPS") && !l_is("WALLVOICES"))
		return nullptr;
	const std::string l_targets = l_nextWord();
	auto l_text = l_line.substr(std::min(l_pos, l_line.size()));
	if(l_text.starts_with(':'))
		l_text.remove_prefix(1);
	// Asking for a topic, removing it, and key exchanges need no key. A shared key never leaves here.
	if(l_text.empty() || (l_notice && IsKeyNotice(l_text) && !l_text.starts_with(fish_aead::KindMarker(fish_aead::Kind::KeyShare))))
		return nullptr;
	const std::string l_network = SocketNetwork(a_socket);
	const bool l_legacy = a_ini.GetBool(L"process_outgoing", true);
	for(const std::string& l_name : SplitTargets(l_targets))
	{
		std::string l_keyHex;
		const bool l_aead = FindAeadTarget(a_ini, AeadNetworkName(l_network), l_name, l_keyHex);
		OPENSSL_cleanse(l_keyHex.data(), l_keyHex.size());
		// process_outgoing=0 does not apply to AEAD keys.
		if(!l_aead && !((l_legacy || (RenamedKeys(l_name) & KEY_AEAD)) && NeedsEncryption(a_ini, a_socket, l_name)))
			continue;
		if(l_notice && l_text.starts_with('\x01'))
		{
			// mIRC answers CTCP requests by itself, and anybody can send many of them.
			using Clock = std::chrono::steady_clock;
			static std::atomic<Clock::rep> ls_next{0};
			const auto l_now = Clock::now().time_since_epoch();
			if(l_now.count() < ls_next)
				return CopyIrcLine({});
			ls_next = (l_now + std::chrono::minutes(1)).count();
		}
		const bool l_ownKey = l_aead || FindTargetKey(a_ini, l_network, l_name).Exists();
		return SuppressFailedEncryption(l_targets, "ReefCrypt cannot encrypt on a WebSocket connection. "
			+ (l_ownKey ? "Connect without ws: or wss:" : "There is a key for this name, or a similar one, elsewhere. " + AllowPlainHint(l_name)));
	}
	return nullptr;
}


// WALLCHOPS and its variants are notices to some members of a channel. Servers may add text in
// front, so recipients could not decrypt them: refuse them where a notice would be encrypted.
static char* OnOutgoingWallchops(HANDLE a_socket, std::string_view a_line, const CBlowIni& a_ini)
{
	const size_t l_cmdStart = FindCommand(a_line);
	if(l_cmdStart == std::string_view::npos)
		return nullptr;
	const size_t l_cmdEnd = a_line.find(' ', l_cmdStart);
	const std::string l_cmd(a_line.substr(l_cmdStart, l_cmdEnd - l_cmdStart));
	if(_stricmp(l_cmd.c_str(), "WALLCHOPS") && _stricmp(l_cmd.c_str(), "WALLHOPS") && _stricmp(l_cmd.c_str(), "WALLVOICES"))
		return nullptr;
	const size_t l_targetStart = a_line.find_first_not_of(' ', l_cmdEnd);
	if(l_targetStart == std::string_view::npos)
		return nullptr;
	const std::string l_target(a_line.substr(l_targetStart, a_line.find_first_of(" \r\n", l_targetStart) - l_targetStart));
	for(const std::string& l_name : SplitTargets(l_target))
	{
		if(a_ini.GetBool(L"process_outgoing", true) && a_ini.GetBool(L"encrypt_notice", false)
			&& NeedsEncryption(a_ini, a_socket, l_name))
			return SuppressFailedEncryption(l_target, l_cmd + " cannot be encrypted. Use /notice @#channel instead");
	}
	return nullptr;
}


// ECB and CBC. Returns nullptr to send the line unchanged.
static char* OnOutgoingLegacy(HANDLE a_socket, const char* a_line, size_t a_len)
{
	const auto l_ini = GetBlowIni();

	if(char* l_blocked = OnOutgoingWallchops(a_socket, std::string_view(a_line, a_len), *l_ini))
		return l_blocked;

	if(!l_ini->GetBool(L"process_outgoing", true))
		return nullptr;

	/** list of messages we possibly need to encrypt: **
		PRIVMSG #chan :lulz
		PRIVMSG #chan :\x01ACTION says hi\x01
		NOTICE test :y hello there
		TOPIC #chan :new topic
		CPRIVMSG xxx #chan :lulz
		CNOTICE xxx #chan :lulz
		@label=dc11f13f11 PRIVMSG #chan :Hello
		These use the key of #chan, unless there is a key for the literal target:
		NOTICE @#chan :hello channel @ops
		NOTICE +#chan :hello channel +voices
		NOTICE %#chan :hello channel %halfops
		NOTICE &#chan :hello channel &protected ops mode +a
		NOTICE ~#chan :hello channel ~founders
		(local channel name of &#chan can be tested at EFnet)
	*/

	// handle message tags:
	// ( http://ircv3.atheme.org/specification/message-tags-3.2 )
	const std::string l_fullLine(a_line, a_len);
	const size_t l_cmdPos = FindCommand(l_fullLine);
	if(l_cmdPos == std::string::npos)
		return nullptr;
	const char* l_afterTag = l_fullLine.c_str() + l_cmdPos;

	enum {
		CMD_PRIVMSG = 1,
		CMD_CPRIVMSG,
		CMD_ACTION,
		CMD_NOTICE,
		CMD_CNOTICE,
		CMD_TOPIC,
	} l_cmd_type;

	// figure out type of message...
	if(!_strnicmp(l_afterTag, "PRIVMSG ", 8))
		l_cmd_type = CMD_PRIVMSG;
	else if(!_strnicmp(l_afterTag, "CPRIVMSG ", 9))
		l_cmd_type = CMD_CPRIVMSG;
	else if(!_strnicmp(l_afterTag, "NOTICE ", 7))
		l_cmd_type = CMD_NOTICE;
	else if(!_strnicmp(l_afterTag, "CNOTICE ", 8))
		l_cmd_type = CMD_CNOTICE;
	else if(!_strnicmp(l_afterTag, "TOPIC ", 6) || !_strnicmp(l_afterTag, "SATOPIC ", 8))
		l_cmd_type = CMD_TOPIC;
	else
		return nullptr;

	// check notice encryption setting:
	if((l_cmd_type == CMD_NOTICE || l_cmd_type == CMD_CNOTICE) && !l_ini->GetBool(L"encrypt_notice", false))
		return nullptr;

	// back up message tag, then process without it:
	const std::string l_tag = l_fullLine.substr(0, l_cmdPos);
	const std::string l_line = l_fullLine.substr(l_cmdPos);

	// Parameters may be separated by several spaces.
	const size_t l_targetPos = l_line.find_first_not_of(' ', l_line.find(' '));
	const size_t l_targetEnd = l_line.find(' ', l_targetPos);
	size_t l_msgPos = l_line.find_first_not_of(' ', l_targetEnd);
	// The C commands name a channel between the nick and the text.
	if((l_cmd_type == CMD_CPRIVMSG || l_cmd_type == CMD_CNOTICE) && l_msgPos != std::string::npos && l_line[l_msgPos] != ':')
		l_msgPos = l_line.find_first_not_of(' ', l_line.find(' ', l_msgPos));
	if(l_msgPos == std::string::npos)
		return nullptr; // No text.

	const std::string l_target = l_line.substr(l_targetPos, l_targetEnd - l_targetPos);
	// Without a colon the text is one word, and the server ignores or misreads the rest.
	const bool l_hasColon = l_line[l_msgPos] == ':';
	const std::string l_head = l_line.substr(0, l_msgPos) + ":";
	std::string l_message = l_line.substr(l_msgPos + l_hasColon);

	const std::string l_networkName = SocketNetwork(a_socket);

	// kill trailing whitespace, we'll add back the new line later:
	StrTrimRight(l_message);

	if(l_message.empty())
		return nullptr;

	// check topic encryption setting. Without a key on this network, the one of another network counts as
	// well: the server chooses the network name, so it must not choose the setting.
	const auto l_encrypts = [&](const std::string& a_name) {
		return l_cmd_type != CMD_TOPIC || l_ini->GetSectionBool(l_networkName, a_name, L"encrypt_topic", false)
			|| (!l_ini->HasNetworkKey(l_networkName, a_name) && HasKeyElsewhere(*l_ini, a_name, true));
	};
	// "#chan," and ":#chan" are not names with a key, but the server would still read the text.
	const bool l_isList = l_target.find(',') != std::string::npos || l_target.front() == ':';
	if(!l_isList && !l_encrypts(l_target))
		return nullptr;

	// don't encrypt key exchanges:
	if((l_cmd_type == CMD_NOTICE || l_cmd_type == CMD_CNOTICE) && IsKeyExchangeNotice(l_message))
		return nullptr;

	// check for CTCPs:
	if(l_message[0] == 0x01)
	{
		// Clients also show "action".
		if(_strnicmp(l_message.c_str(), "\x01""ACTION ", 8) || !l_ini->GetBool(L"encrypt_action", false))
		{
			return nullptr;
		}
		else
		{
			l_message.erase(0, 8);
			if(l_message.ends_with('\x01'))
				l_message.pop_back();
			l_cmd_type = CMD_ACTION;
		}
	}

	// get blowfish key...
	if(l_isList)
	{
		// The injector splits lists for PRIVMSG and NOTICE only.
		const auto l_names = SplitTargets(l_target);
		if(std::any_of(l_names.begin(), l_names.end(), [&](const auto& a_name) { return l_encrypts(a_name) && NeedsEncryption(*l_ini, a_socket, a_name); }))
			return SuppressFailedEncryption(l_target, l_target.find(',') != std::string::npos
				? "this command cannot be encrypted for several targets" : "unsupported IRC message format");
		return nullptr;
	}
	if(PlainTextAllowed(*l_ini, a_socket, l_target))
		return nullptr;
	const auto [l_blowKey, l_cbc, l_keyUnreadable, l_aliasBroken] = FindTargetKey(*l_ini, l_networkName, l_target);
	const std::string l_plainPrefix = PlainPrefix(*l_ini);
	const bool l_plain = !l_plainPrefix.empty() && l_message.starts_with(l_plainPrefix);
	// The injector splits a line that is not changed at the CR. Another command can follow it.
	if(l_plain && l_message.find('\r') != std::string::npos)
		return nullptr;

	// Fail closed: a contact that should be encrypted is never sent plaintext.
	if(l_aliasBroken)
		return SuppressFailedEncryption(l_target, "its Alias= entry resolves to no key");
	if(l_keyUnreadable)
		return SuppressFailedEncryption(l_target, "stored key could not be read");
	if(l_blowKey.empty())
	{
		const bool l_elsewhere = HasKeyElsewhere(*l_ini, l_target);
		if(!l_elsewhere && !RenamedKeys(l_target))
			return nullptr;
		if(!l_plain)
			return SuppressFailedEncryption(l_target, (!l_elsewhere ? s_renamedReason
				: std::string(l_networkName.empty() ? "this server sent no network name" : "it has no key on this network")
				+ ", but there is a key for this name, or a similar one, elsewhere. ") + AllowPlainHint(l_target));
	}

	if(!l_hasColon && l_message.find(' ') != std::string::npos)
		return SuppressFailedEncryption(l_target, "text of several words needs a colon in front");

	// put together new message:
	std::string l_newMsg;

	if(l_plain)
	{
		l_newMsg = l_tag + l_head + l_message.substr(l_plainPrefix.size()) + "\n";
	}
	else
	{
		const std::string l_before = l_head + (l_cmd_type == CMD_ACTION ? "\x01""ACTION +OK " : "+OK ");
		const std::string l_after = l_cmd_type == CMD_ACTION ? "\x01\n" : "\n";

		// The server cuts lines at 512 bytes, which loses the end of a long message. Send it as
		// several complete messages instead. A topic is a single value and cannot be split.
		constexpr size_t MaxMessagesPerLine = 8;
		const size_t l_overhead = l_before.size() + l_after.size() + 1 + RelayPrefixAllowance;
		const size_t l_capacity = l_overhead < 512 ? LegacyPlaintextCapacity(l_cbc, 512 - l_overhead) : 0;
		std::vector<std::string_view> l_parts;
		if(l_message.size() <= l_capacity || l_cmd_type == CMD_TOPIC || !l_ini->GetBool(L"split_long_messages", true)
			|| !fish_aead::SplitPlaintext(l_message, l_capacity, MaxMessagesPerLine, l_parts))
			l_parts.assign(1, l_message); // It fits, or a cut message is better than none.

		// Encrypt every part before sending any, so that a failure never leaves half a message.
		for(const auto l_part : l_parts)
		{
			std::string l_encrypted;
			blowfish_encrypt_auto(l_cbc, std::string(l_part), l_encrypted, l_blowKey);
			if(l_encrypted.empty())
				return SuppressFailedEncryption(l_target, "encryption failed");
			l_newMsg += l_tag + l_before + (l_cbc ? "*" : "") + l_encrypted + l_after;
		}
	}

	char* szResult = new char[l_newMsg.size() + 1];
	strcpy_s(szResult, l_newMsg.size() + 1, l_newMsg.c_str());

	return szResult;
}


// While the keys are locked, no text leaves for a target that has one, whatever the command, the
// settings or the plaintext prefix. Returns nullptr when the usual rules decide.
static char* OnOutgoingLocked(HANDLE a_socket, std::string_view a_line, const CBlowIni& a_ini)
{
	if(a_ini.CanStoreKeys()) // Off or unlocked.
		return nullptr;
	const auto l_line = WithoutIrcTerminator(a_line);
	const size_t l_cmdStart = FindCommand(l_line);
	if(l_cmdStart == std::string_view::npos)
		return nullptr;
	const size_t l_cmdEnd = l_line.find(' ', l_cmdStart);
	const std::string l_cmd(l_line.substr(l_cmdStart, l_cmdEnd - l_cmdStart));
	constexpr const char* Commands[] = {"PRIVMSG", "NOTICE", "TOPIC", "SATOPIC", "CPRIVMSG", "CNOTICE", "WALLCHOPS", "WALLHOPS", "WALLVOICES"};
	if(std::none_of(std::begin(Commands), std::end(Commands), [&](const char* l_known) { return !_stricmp(l_cmd.c_str(), l_known); }))
		return nullptr;
	const size_t l_targetStart = l_line.find_first_not_of(' ', l_cmdEnd);
	if(l_targetStart == std::string_view::npos)
		return nullptr;
	const size_t l_targetEnd = l_line.find(' ', l_targetStart);
	const size_t l_textStart = l_line.find_first_not_of(' ', l_targetEnd);
	if(l_textStart == std::string_view::npos || ((!_stricmp(l_cmd.c_str(), "TOPIC") || !_stricmp(l_cmd.c_str(), "SATOPIC")) && l_line.find_first_not_of(" :", l_textStart) == std::string_view::npos))
		return nullptr; // Asking for the topic and clearing it reveal nothing.

	const std::string l_targets(l_line.substr(l_targetStart, l_targetEnd - l_targetStart));
	const std::string l_network = SocketNetwork(a_socket);
	for(const std::string& l_target : SplitTargets(l_targets))
	{
		auto l_names = KeyNames(l_target);
		l_names.emplace_back(AeadTarget(l_target));
		if(std::none_of(l_names.begin(), l_names.end(), [&](const auto& l_name) { return !l_name.empty() && a_ini.IsKeyLocked(l_network, l_name); }))
			continue;
		// The user allowed plain text here. The key is one of another network, so it would not be used here either.
		if(PlainTextAllowed(a_ini, a_socket, l_target)
			&& std::none_of(l_names.begin(), l_names.end(), [&](const auto& l_name) { return a_ini.HasAeadKeyForTarget(l_name); }))
			continue;
		if(!_stricmp(l_cmd.c_str(), "NOTICE") && l_line.substr(l_textStart).starts_with(":\x01"))
		{
			// mIRC answers CTCP requests by itself, and anybody can send many of them.
			using Clock = std::chrono::steady_clock;
			static std::atomic<Clock::rep> ls_next{0};
			const auto l_now = Clock::now().time_since_epoch();
			if(l_now.count() < ls_next)
				return CopyIrcLine({});
			ls_next = (l_now + std::chrono::minutes(1)).count();
		}
		return SuppressFailedEncryption(l_targets, LockedReason(a_ini));
	}
	return nullptr;
}


static char* OnOutgoingLine(HANDLE a_socket, const char* a_line, size_t a_len)
{
	const std::string_view l_line(a_line, a_len);
	const auto l_ini = GetBlowIni();
	if(char* l_blocked = OnOutgoingWebSocket(a_socket, l_line, *l_ini))
		return l_blocked;

	if(char* l_locked = OnOutgoingLocked(a_socket, l_line, *l_ini))
		return l_locked;

	if(char* l_aead = OnOutgoingAead(a_socket, l_line, *l_ini))
		return l_aead;

	return OnOutgoingLegacy(a_socket, a_line, a_len);
}


/* called from fish_inject.dll */
char* _OnOutgoingIRCLine(HANDLE a_socket, const char* a_line, size_t a_len)
{
	if(!a_socket || !a_line || a_len < 1)
		return nullptr;
	char* const l_result = OnOutgoingLine(a_socket, a_line, a_len);
	if(l_result)
		return l_result;

	// mIRC sends UTF-8, but a script can send other bytes with its own socket. Do not send text in
	// plain text if the name has a key in the reading of mIRC.
	const std::string_view l_line(a_line, a_len);
	const size_t l_command = std::min(FindCommand(l_line), l_line.size());
	const size_t l_nameEnd = std::min(l_line.find(' ', l_line.find_first_not_of(' ', l_line.find(' ', l_command))), l_line.size());
	const std::string l_read = ReadLikeMirc(l_line.substr(0, l_nameEnd));
	if(l_read == l_line.substr(0, l_nameEnd))
		return nullptr;
	const std::string l_usual = l_read + std::string(l_line.substr(l_nameEnd));
	char* const l_other = OnOutgoingLine(a_socket, l_usual.c_str(), l_usual.size());
	if(!l_other || !*l_other)
		return l_other;
	delete[] l_other;
	EchoToMirc("*** ReefCrypt: message NOT sent: there is a key for the target, but its name is not sent as UTF-8.");
	return CopyIrcLine({});
}


/* called from fish_inject.dll */
void _FreeString(const char* a_str)
{
	if(a_str) delete[] a_str;
}


/* called from fish_inject.dll */
void _OnSocketClosed(HANDLE a_socket)
{
	::EnterCriticalSection(&s_socketMapLock);
	s_socketMap.erase(a_socket);
	s_topicLengths.erase(a_socket);
	for(auto* l_reported : {&s_ecbWarnings, &s_aeadNoticeHints})
		std::erase_if(*l_reported, [a_socket](const auto& a_entry) { return a_entry.first == a_socket; });
	s_serverMap.erase(a_socket);
	s_welcomeMap.erase(a_socket);
	s_hiddenNickMap.erase(a_socket);
	for(auto& l_entry : s_renamed)
	{
		if(l_entry.second.socket == a_socket)
			l_entry.second.socket = nullptr;
	}
	::LeaveCriticalSection(&s_socketMapLock);
}


/* for use from MSL */
MIRC_DLL_EXPORT(FiSH_SetIniPath)
{
	if(data && *data)
	{
		auto l_ini = GetBlowIni();

		l_ini->SetIniPath(UnicodeFromCp(CP_UTF8, data));

		if(!l_ini->IsWritable())
		{
			strcpy_s(data, s_maxMircReturnBytes, "/echo -a *** ReefCrypt *** WARNING: blow.ini is not writable! ReefCrypt will not function correctly. ***");

			return MIRC_RET_DATA_COMMAND;
		}
	}

	return MIRC_RET_CONTINUE;
}

// in: nothing
// out: "%priv_key %pub_key"
MIRC_DLL_EXPORT(DH1080_gen)
{
	std::string l_privKey, l_pubKey;

	if(DH1080_Generate(l_privKey, l_pubKey))
	{
		const std::string l_tmp = l_privKey + " " + l_pubKey;

		strcpy_s(data, s_maxMircReturnBytes, l_tmp.c_str());

		return MIRC_RET_DATA_RETURN;
	}

	return MIRC_RET_HALT;
}


// in: "%priv_key %pub_key"
// out: shared secret
MIRC_DLL_EXPORT(DH1080_comp)
{
	if(data && *data)
	{
		const string_vector l_data = SplitString(data, " ");

		if(l_data.size() >= 2)
		{
			const std::string l_shared = DH1080_Compute(l_data[0], l_data[1]);

			strcpy_s(data, s_maxMircReturnBytes, l_shared.c_str());

			return MIRC_RET_DATA_RETURN;
		}
	}

	return MIRC_RET_HALT;
}


// Preserve the legacy ANSI representation only when it round-trips exactly.
static bool DecodeKeyToAnsi(std::string& a_key)
{
	const std::wstring l_wide = UnicodeFromCp(CP_UTF8, a_key);
	const std::string l_ansi = UnicodeToCp(CP_ACP, l_wide);
	if(UnicodeToCp(CP_UTF8, UnicodeFromCp(CP_ACP, l_ansi)) != a_key)
		return false;
	a_key = l_ansi;
	return true;
}


static void WipeArgs(string_vector& a_args)
{
	for(auto& l_arg : a_args)
	{
		if(!l_arg.empty())
			OPENSSL_cleanse(l_arg.data(), l_arg.size());
	}
}


MIRC_DLL_EXPORT(FiSH_WriteAeadKey10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	auto l_args = SplitString(data, " ");
	// mIRC passes the key in its data buffer. Overwrite it before returning.
	OPENSSL_cleanse(data, strnlen(data, s_maxMircReturnBytes));
	const bool l_success = s_engineRegistered.load() && l_args.size() == 3
		&& GetBlowIni()->SetAeadKey(AeadNetworkName(l_args[0]), l_args[1], l_args[2]);
	if(l_success)
		ForgetRenamed(l_args[1]);
	WipeArgs(l_args);
	strcpy_s(data, s_maxMircReturnBytes, l_success ? "ok" : "error");
	return MIRC_RET_DATA_RETURN;
}


// in: "<network> <target>", out: the new 64-character hexadecimal key or "error"
MIRC_DLL_EXPORT(FiSH_GenAeadKey10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	std::string l_hex;
	const bool l_success = s_engineRegistered.load() && l_args.size() == 2 && fish_aead::GenerateKeyHex(l_hex)
		&& GetBlowIni()->SetAeadKey(AeadNetworkName(l_args[0]), l_args[1], l_hex);
	if(l_success)
		ForgetRenamed(l_args[1]);
	strcpy_s(data, s_maxMircReturnBytes, l_success ? l_hex.c_str() : "error");
	if(!l_hex.empty())
		OPENSSL_cleanse(l_hex.data(), l_hex.size());
	return MIRC_RET_DATA_RETURN;
}


MIRC_DLL_EXPORT(FiSH_DelAeadKey10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	std::string l_old = l_args.size() == 2 ? GetBlowIni()->GetAeadKey(AeadNetworkName(l_args[0]), l_args[1]) : std::string();
	const bool l_success = l_args.size() == 2 && GetBlowIni()->SetAeadKey(AeadNetworkName(l_args[0]), l_args[1], {});
	if(l_success && !l_old.empty())
		ForgetRenamed(l_args[1], KEY_AEAD);
	OPENSSL_cleanse(l_old.data(), l_old.size());
	strcpy_s(data, s_maxMircReturnBytes, l_success ? "ok" : "error");
	return MIRC_RET_DATA_RETURN;
}


// in: "<target>", out: "1" when any network has an AEAD key for this target, otherwise "0".
// Sends to such a target never fall back to legacy modes, so scripts can check this before CTCP.
MIRC_DLL_EXPORT(FiSH_HasAeadKey10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	const bool l_protected = l_args.size() == 1 && GetBlowIni()->HasAeadKeyForTarget(std::string(AeadTarget(l_args[0])));
	strcpy_s(data, s_maxMircReturnBytes, l_protected ? "1" : "0");
	return MIRC_RET_DATA_RETURN;
}


// in: "<network> <target> <source>", copies the AEAD key of source to target (nick tracking).
// out: "ok", "no_key" when source has none, or "error". An existing target key is never replaced.
MIRC_DLL_EXPORT(FiSH_CopyAeadKey10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	const char* l_status = "error";
	if(s_engineRegistered.load() && l_args.size() == 3)
	{
		const auto l_ini = GetBlowIni();
		const std::string l_network = AeadNetworkName(l_args[0]);
		// Another mIRC must not store a key for the target between the check and the copy.
		CBlowIni::WriteLock l_write;
		l_ini->LockForWriting(l_write);
		std::string l_target = l_ini->GetAeadKey(l_network, l_args[1]);
		std::string l_key = l_ini->GetAeadKey(l_network, l_args[2]);
		if(!l_write)
			l_status = "error";
		else if(!l_ini->CanStoreKeys())
		{
			const auto l_result = l_ini->CopyStoredAeadKey(l_network, l_args[1], l_args[2]);
			l_status = l_result == CBlowIni::AliasWriteResult::Ok ? "ok" : l_result == CBlowIni::AliasWriteResult::NoKey ? "no_key" : "error";
			if(l_result == CBlowIni::AliasWriteResult::Ok)
				ForgetRenamed(l_args[1], KEY_AEAD);
		}
		else if(!l_target.empty())
			l_status = "error";
		else if(l_key.empty())
			l_status = "no_key";
		else if(l_ini->SetAeadKey(l_network, l_args[1], l_key))
		{
			l_status = "ok"; // Without the verified mark: a server can invent a nick change.
			ForgetRenamed(l_args[1], KEY_AEAD);
		}
		OPENSSL_cleanse(l_key.data(), l_key.size());
		OPENSSL_cleanse(l_target.data(), l_target.size());
	}
	strcpy_s(data, s_maxMircReturnBytes, l_status);
	return MIRC_RET_DATA_RETURN;
}


/* FiSH-AEAD-KX1 and KX2 key exchange (docs/fish-aead-keyx-v1.md and v2). The engine keeps every secret.
   The exports answer "<event> <detail> [<notice text>]"; the script sends the notice text
   to the peer unchanged. */

namespace
{
class CIniKeyStore : public fish_aead_kx::KeyStore
{
public:
	bool ReadAeadKeyState(const std::string& a_network, const std::string& a_nick, fish_aead_kx::KeyState& ar_state) override
	{
		std::string l_value = GetBlowIni()->GetAeadKey(a_network, a_nick);
		const bool l_success = fish_aead_kx::StateOfStoredValue(l_value, ar_state);
		if(!l_value.empty())
			OPENSSL_cleanse(l_value.data(), l_value.size());
		return l_success;
	}

	bool HasLegacyKey(const std::string& a_legacyNetwork, const std::string& a_nick) override
	{
		bool l_cbc = false, l_unreadable = false, l_aliasBroken = false;
		std::string l_key = GetBlowIni()->GetBlowKey(a_legacyNetwork, a_nick, l_cbc, &l_unreadable, &l_aliasBroken);
		const bool l_present = !l_key.empty() || l_unreadable || l_aliasBroken;
		if(!l_key.empty())
			OPENSSL_cleanse(l_key.data(), l_key.size());
		return l_present;
	}

	bool HasKeyElsewhere(const std::string& a_nick) override
	{
		return GetBlowIni()->HasAeadKeyForTarget(a_nick) || GetBlowIni()->HasBlowKeyForTarget(a_nick) || RenamedKeys(a_nick);
	}

	bool InstallAeadKey(const std::string& a_network, const std::string& a_nick, const std::string& a_hex) override
	{
		const bool l_success = s_engineRegistered.load() && GetBlowIni()->SetAeadKey(a_network, a_nick, a_hex);
		if(l_success)
			ForgetRenamed(a_nick);
		return l_success;
	}
};
}


static fish_aead_kx::Engine& KeyExchange()
{
	static CIniKeyStore ls_store;
	static fish_aead_kx::Engine ls_engine(ls_store);
	return ls_engine;
}


static fish_aead_kx::Config KeyExchangeConfig()
{
	const auto l_ini = GetBlowIni();
	fish_aead_kx::Config l_config;
	const std::string l_policy = l_ini->GetString(L"aead_keyx_accept", L"auto");
	if(!_stricmp(l_policy.c_str(), "ask"))
		l_config.policy = fish_aead_kx::Policy::Ask;
	else if(!_stricmp(l_policy.c_str(), "off"))
		l_config.policy = fish_aead_kx::Policy::Off;
	const std::string l_hybrid = l_ini->GetString(L"aead_keyx_hybrid", L"auto");
	if(l_hybrid.empty() || !_stricmp(l_hybrid.c_str(), "auto"))
		l_config.hybrid = fish_aead_kx::Hybrid::Auto;
	else if(!_stricmp(l_hybrid.c_str(), "off"))
		l_config.hybrid = fish_aead_kx::Hybrid::Off;
	else // A mistyped "require" must not allow X25519 alone.
		l_config.hybrid = fish_aead_kx::Hybrid::Require;
	const int l_timeout = l_ini->GetInt(L"aead_keyx_timeout", static_cast<int>(fish_aead_kx::DefaultTimeoutSeconds));
	l_config.timeoutSeconds = static_cast<unsigned>(std::clamp(l_timeout,
		static_cast<int>(fish_aead_kx::MinTimeoutSeconds), static_cast<int>(fish_aead_kx::MaxTimeoutSeconds)));
	return l_config;
}


static int ReturnKeyExchange(char* a_data, const std::string& a_result)
{
	strcpy_s(a_data, s_maxMircReturnBytes, a_result.c_str());
	return MIRC_RET_DATA_RETURN;
}


// in: "<cid> <network> <nick> <0|1>" (1: the user agreed to replace an existing AEAD key)
MIRC_DLL_EXPORT(FiSH_AeadKx_Start)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(!s_engineRegistered.load())
		return ReturnKeyExchange(data, "error engine");
	if(l_args.size() != 4 || (l_args[3] != "0" && l_args[3] != "1"))
		return ReturnKeyExchange(data, "error invalid");
	if(!GetBlowIni()->CanStoreKeys())
		return ReturnKeyExchange(data, "error locked");
	return ReturnKeyExchange(data, KeyExchange().Start(l_args[0], AeadNetworkName(l_args[1]), l_args[2],
		l_args[3] == "1", KeyExchangeConfig()).Format());
}


// in: "<cid> <network> <legacy network> <nick> <notice text>"
MIRC_DLL_EXPORT(FiSH_AeadKx_Receive)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ", 5);
	if(!s_engineRegistered.load() || l_args.size() != 5)
		return ReturnKeyExchange(data, "ignore -");
	// The key could not be stored, and whether one exists could not be compared.
	if(!GetBlowIni()->CanStoreKeys())
		return ReturnKeyExchange(data, "locked -");
	return ReturnKeyExchange(data, KeyExchange().Receive(l_args[0], AeadNetworkName(l_args[1]), l_args[2], l_args[3],
		l_args[4], KeyExchangeConfig()).Format());
}


// in: "<cid> <nick>"
MIRC_DLL_EXPORT(FiSH_AeadKx_Accept)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(!s_engineRegistered.load())
		return ReturnKeyExchange(data, "error engine");
	if(l_args.size() != 2)
		return ReturnKeyExchange(data, "error none");
	if(!GetBlowIni()->CanStoreKeys())
		return ReturnKeyExchange(data, "error locked");
	return ReturnKeyExchange(data, KeyExchange().Accept(l_args[0], l_args[1]).Format());
}


// in: "<cid> <nick>"
MIRC_DLL_EXPORT(FiSH_AeadKx_Decline)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(l_args.size() != 2)
		return ReturnKeyExchange(data, "none -");
	return ReturnKeyExchange(data, KeyExchange().Decline(l_args[0], l_args[1]).Format());
}


// in: "<cid> <nick> <cancelled|timeout>"
MIRC_DLL_EXPORT(FiSH_AeadKx_Cancel)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(l_args.size() != 3)
		return ReturnKeyExchange(data, "none -");
	return ReturnKeyExchange(data, KeyExchange().Cancel(l_args[0], l_args[1], l_args[2]).Format());
}


// in: "<cid> <nick>", called by the script timer.
MIRC_DLL_EXPORT(FiSH_AeadKx_Expired)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(l_args.size() != 2)
		return ReturnKeyExchange(data, "none -");
	return ReturnKeyExchange(data, KeyExchange().Expired(l_args[0], l_args[1]).Format());
}


// in: "<cid> <nick>", called by the script timer that paces the hybrid parts.
// out: "part <left> <notice text>", "failed ..." like FiSH_AeadKx_Receive, or "none -"
MIRC_DLL_EXPORT(FiSH_AeadKx_Next)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(!s_engineRegistered.load() || l_args.size() != 2)
		return ReturnKeyExchange(data, "none -");
	return ReturnKeyExchange(data, KeyExchange().Next(l_args[0], l_args[1]).Format());
}


// in: "<cid> <nick>", what the last completed exchange with the nick used.
// out: "hybrid -", "x25519 peer", "x25519 off", "x25519 openssl <version>" or "none -"
MIRC_DLL_EXPORT(FiSH_AeadKx_Method)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(l_args.size() != 2)
		return ReturnKeyExchange(data, "none -");
	return ReturnKeyExchange(data, KeyExchange().Method(l_args[0], l_args[1]).Format());
}


// out: "<available|unavailable> <auto|require|off> <OpenSSL version>"
MIRC_DLL_EXPORT(FiSH_AeadKx_Hybrid)
{
	const auto l_mode = KeyExchangeConfig().hybrid;
	return ReturnKeyExchange(data, std::string(fish_aead_kx::HybridAvailable() ? "available " : "unavailable ")
		+ (l_mode == fish_aead_kx::Hybrid::Require ? "require " : l_mode == fish_aead_kx::Hybrid::Off ? "off " : "auto ")
		+ fish_aead_kx::OpenSslVersion());
}


// in: "<cid> <nick>", out: none, wait_reply, wait_ct, wait_confirm, wait_accept, wait_ek or wait_reveal
MIRC_DLL_EXPORT(FiSH_AeadKx_Status)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	return ReturnKeyExchange(data, l_args.size() == 2 ? KeyExchange().Status(l_args[0], l_args[1]) : std::string("none"));
}


// in: "<cid>" or "all": forgets the exchanges of a closed connection.
MIRC_DLL_EXPORT(FiSH_AeadKx_Reset)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(l_args.size() == 1 && l_args[0] == "all")
		KeyExchange().ResetAll();
	else if(l_args.size() == 1)
		KeyExchange().Reset(l_args[0]);
	return ReturnKeyExchange(data, "ok");
}


// out: the exchange timeout in seconds.
MIRC_DLL_EXPORT(FiSH_AeadKx_Timeout)
{
	return ReturnKeyExchange(data, std::to_string(KeyExchangeConfig().timeoutSeconds));
}


// in: "<network> <target>", out: "<12 digits> verified|unverified", "none" or "error"
MIRC_DLL_EXPORT(FiSH_AeadVerify)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	std::string l_result = "error";
	if(l_args.size() == 2)
	{
		const auto l_ini = GetBlowIni();
		const std::string l_network = AeadNetworkName(l_args[0]);
		std::string l_key = l_ini->GetAeadKey(l_network, l_args[1]);
		std::string l_code, l_tag;
		if(l_key.empty())
			l_result = "none";
		else if(fish_aead_kx::VerificationCode(l_key, l_code) && fish_aead_kx::VerifiedTag(l_key, l_tag))
			l_result = l_code + (l_ini->GetAeadVerified(l_network, l_args[1]) == l_tag ? " verified" : " unverified");
		if(!l_key.empty())
			OPENSSL_cleanse(l_key.data(), l_key.size());
	}
	return ReturnKeyExchange(data, l_result);
}


// in: "<network> <target> <12 digits>", marks the key verified when the code is its current code.
// out: "ok", "mismatch" (the key changed), "none" or "error"
MIRC_DLL_EXPORT(FiSH_AeadVerifyMark)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	std::string l_result = "error";
	if(s_engineRegistered.load() && l_args.size() == 3)
	{
		const auto l_ini = GetBlowIni();
		const std::string l_network = AeadNetworkName(l_args[0]);
		// No other thread or mIRC may store a key between the comparison and the two marks.
		CBlowIni::WriteLock l_write;
		l_ini->LockForWriting(l_write);
		if(!l_write || !l_ini->CanStoreKeys())
			return ReturnKeyExchange(data, l_result);
		std::string l_key = l_ini->GetAeadKey(l_network, l_args[1]);
		std::string l_code, l_tag, l_nickTag;
		if(l_key.empty())
			l_result = "none";
		else if(fish_aead_kx::VerificationCode(l_key, l_code) && fish_aead_kx::VerifiedTag(l_key, l_tag)
			&& fish_aead_kx::VerifiedNickTag(l_key, l_args[1], l_nickTag))
		{
			if(l_code != l_args[2])
				l_result = "mismatch";
			else if(l_ini->SetAeadVerified(l_network, l_args[1], l_tag) && l_ini->SetAeadVerified(l_network, l_args[1], l_nickTag, true))
				l_result = "ok";
		}
		if(!l_key.empty())
			OPENSSL_cleanse(l_key.data(), l_key.size());
	}
	return ReturnKeyExchange(data, l_result);
}


/* Sharing the AEAD key of a channel (docs/fish-aead-v1.md). The engine keeps every key. The script
   sends the notice texts, asks the user and shows what happened. */

namespace
{
class CIniShareStore : public fish_aead_share::Store
{
public:
	bool CanStore() override
	{
		return GetBlowIni()->CanStoreKeys();
	}

	bool CanSend(const std::string& a_network) override
	{
		std::vector<HANDLE> l_sockets;
		::EnterCriticalSection(&s_socketMapLock);
		for(const auto& [l_socket, l_name] : s_socketMap)
		{
			if(!_stricmp(AeadNetworkName(l_name).c_str(), a_network.c_str()))
				l_sockets.push_back(l_socket);
		}
		::LeaveCriticalSection(&s_socketMapLock);
		// With two connections to one network, both have to encrypt: a script does not know the socket.
		return s_engineRegistered.load() && !l_sockets.empty() && std::none_of(l_sockets.begin(), l_sockets.end(), IsWebSocket);
	}

	std::string ReadKey(const std::string& a_network, const std::string& a_contact) override
	{
		return GetBlowIni()->GetAeadKey(a_network, a_contact);
	}

	bool IsVerified(const std::string& a_network, const std::string& a_contact, const std::string& a_hex) override
	{
		std::string l_tag;
		return fish_aead_kx::VerifiedTag(a_hex, l_tag) && GetBlowIni()->GetAeadVerified(a_network, a_contact) == l_tag;
	}

	bool IsConfirmed(const std::string& a_network, const std::string& a_nick, const std::string& a_hex) override
	{
		std::string l_tag;
		return fish_aead_kx::VerifiedNickTag(a_hex, a_nick, l_tag) && GetBlowIni()->GetAeadVerified(a_network, a_nick, true) == l_tag;
	}

	bool KeepsName(const std::string& a_network, const std::string& a_contact) override
	{
		return GetBlowIni()->KeepsName(a_network, a_contact);
	}

	bool IsReused(const std::string& a_network, const std::string& a_nick, const std::string& a_hex, std::string& ar_otherNick) override
	{
		bool l_ok = false, l_reused = false;
		const auto l_ini = GetBlowIni();
		for(const auto& l_entry : l_ini->ListKeys(fish_aead_kx::VerifiedTag, l_ok))
		{
			const auto l_words = SplitString(l_entry, " ");
			if(l_words.size() != 5 || l_words[3] == "-")
				continue;
			const bool l_here = !_stricmp(l_words[0].c_str(), a_network.c_str());
			if(l_here && !_stricmp(l_words[1].c_str(), a_nick.c_str()))
				continue;
			// Another nick on this network may be an earlier or later nick of the same person. Everything
			// else is a channel, also +chan, !chan and @#chan.
			const bool l_nick = l_here && fish_aead_share::ValidNick(l_words[1]);
			const bool l_noNetwork = l_words[0] == "*" || l_words[0] == "?";
			std::string l_key = l_ini->GetAeadKey(l_noNetwork ? std::string() : l_words[0], l_words[1]);
			const bool l_same = !_stricmp(l_key.c_str(), a_hex.c_str());
			OPENSSL_cleanse(l_key.data(), l_key.size());
			if(l_same && l_nick)
				ar_otherNick = l_words[1];
			else if(l_same)
				l_reused = true;
		}
		return l_reused || !l_ok;
	}

	bool HasLegacyKey(const std::string& a_network, const std::string& a_channel) override
	{
		const std::string l_state = GetBlowIni()->KeyState(a_network, a_channel);
		return l_state == "legacy" || l_state == "both";
	}

	Written Replace(const std::string& a_network, const std::string& a_channel,
		const fish_aead_kx::KeyState& a_expected, const std::string& a_hex) override
	{
		const auto l_ini = GetBlowIni();
		// Another mIRC must not store a key between the comparison and the write.
		CBlowIni::WriteLock l_write;
		l_ini->LockForWriting(l_write);
		if(!l_write || !CanStore())
			return Written::Failed;
		std::string l_stored = l_ini->GetAeadKey(a_network, a_channel);
		fish_aead_kx::KeyState l_state;
		const bool l_known = fish_aead_kx::StateOfStoredValue(l_stored, l_state);
		OPENSSL_cleanse(l_stored.data(), l_stored.size());
		if(!l_known || !(l_state == a_expected))
			return Written::Conflict;
		if(!l_ini->SetAeadKey(a_network, a_channel, a_hex))
			return Written::Failed;
		// An ANSI file cannot hold every channel name.
		l_stored = l_ini->GetAeadKey(a_network, a_channel);
		const bool l_kept = l_stored == a_hex;
		OPENSSL_cleanse(l_stored.data(), l_stored.size());
		return l_kept ? Written::Ok : Written::Failed;
	}
};
}


static fish_aead_share::Engine& KeyShare()
{
	static CIniShareStore ls_store;
	static fish_aead_share::Engine ls_engine(ls_store);
	return ls_engine;
}


// The words that mIRC passed. The last one keeps its spaces. a_network: the word that is a network name.
template<typename Function>
static int ReturnKeyShare(char* a_data, size_t a_count, size_t a_network, Function a_function)
{
	if(!a_data || !*a_data)
		return MIRC_RET_HALT;
	auto l_args = SplitString(a_data, " ", a_count);
	if(l_args.size() != a_count)
		return ReturnKeyExchange(a_data, "error invalid");
	if(a_network < a_count)
		l_args[a_network] = AeadNetworkName(l_args[a_network]);
	return ReturnKeyExchange(a_data, a_function(l_args));
}


// The results are described in aead_share.h.
// in: "<network> <nick>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Check)
{
	return ReturnKeyShare(data, 2, 0, [](const auto& a) { return KeyShare().Check(a[0], a[1]); });
}

// in: "<cid> <network> <nick> <channel> <code of the channel key>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Offer)
{
	return ReturnKeyShare(data, 5, 1, [](const auto& a) { return KeyShare().Offer(a[0], a[1], a[2], a[3], a[4]); });
}

// in: "<cid> <network> <nick> <notice text>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Receive)
{
	return ReturnKeyShare(data, 4, 1, [](const auto& a) { return KeyShare().Receive(a[0], a[1], a[2], a[3]); });
}

// in: "<cid> <network> <nick> <number or channel>", 0 gives the number of offers
MIRC_DLL_EXPORT(FiSH_AeadShare_Pending)
{
	return ReturnKeyShare(data, 4, 1, [](const auto& a) { return KeyShare().Pending(a[0], a[1], a[2], a[3]); });
}

// in: "<cid> <network> <nick> <channel> <code from the question> <0|1>" (1: the user agreed to replace a key)
MIRC_DLL_EXPORT(FiSH_AeadShare_Accept)
{
	return ReturnKeyShare(data, 6, 1, [](const auto& a) { return KeyShare().Accept(a[0], a[1], a[2], a[3], a[4], a[5] == "1"); });
}

// in: "<cid> <network> <nick> <channel>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Decline)
{
	return ReturnKeyShare(data, 4, 1, [](const auto& a) { return KeyShare().Decline(a[0], a[1], a[2], a[3]); });
}

// in: "<cid> <network> <channel> <number of offers>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Room)
{
	return ReturnKeyShare(data, 4, 1, [](const auto& a) { return KeyShare().Room(a[0], a[1], a[2], strtoul(a[3].c_str(), nullptr, 10)); });
}

// in: "<cid> <network> <channel> <code of the current key or none> <number of offers>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Rekey)
{
	return ReturnKeyShare(data, 5, 1, [](const auto& a) { return KeyShare().Rekey(a[0], a[1], a[2], a[3], strtoul(a[4].c_str(), nullptr, 10)); });
}

// in: "<cid>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Unanswered)
{
	return ReturnKeyShare(data, 1, 1, [](const auto& a) { return KeyShare().Unanswered(a[0]); });
}

// in: "<cid> <network> <old nick> <new nick>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Nick)
{
	return ReturnKeyShare(data, 4, 1, [](const auto& a) { return KeyShare().Nick(a[0], a[1], a[2], a[3]); });
}

// in: "<network> <nick> <channel>"
MIRC_DLL_EXPORT(FiSH_AeadShare_Left)
{
	return ReturnKeyShare(data, 3, 0, [](const auto& a) { return KeyShare().Left(a[0], a[1], a[2]); });
}

// in: "<cid>" or "all"
MIRC_DLL_EXPORT(FiSH_AeadShare_Reset)
{
	return ReturnKeyShare(data, 1, 1, [](const auto& a) {
		if(a[0] == "all")
			KeyShare().ResetAll();
		else
			KeyShare().Reset(a[0]);
		return std::string("ok");
	});
}


// Read-only key list for scripts. "count" reads blow.ini and returns the number of contacts that
// have a key; "<n>" returns entry n (from 1) of that reading, so that the entries stay consistent
// while the script walks them. See CBlowIni::ListKeys for the format: it never holds key material.
MIRC_DLL_EXPORT(FiSH_ListKeys10)
{
	static std::vector<std::string> ls_entries;

	if(!data || !*data)
		return MIRC_RET_HALT;
	const std::string l_arg(data);
	std::string l_result = "error";
	if(l_arg == "count")
	{
		bool l_ok = false;
		ls_entries = GetBlowIni()->ListKeys(fish_aead_kx::VerifiedTag, l_ok);
		if(l_ok)
			l_result = std::to_string(ls_entries.size());
	}
	else if(l_arg.find_first_not_of("0123456789") == std::string::npos)
	{
		const size_t l_index = std::strtoul(l_arg.c_str(), nullptr, 10);
		l_result = l_index >= 1 && l_index <= ls_entries.size() ? ls_entries[l_index - 1] : std::string();
	}
	strncpy_s(data, s_maxMircReturnBytes, l_result.c_str(), _TRUNCATE);
	return MIRC_RET_DATA_RETURN;
}


/* Master password (docs/design/reefcrypt-1.3.md). The password is typed in a dialog of this DLL. It is
   never a parameter or a result of these functions. */

// in: nothing, out: "off", "locked", "unlocked", "damaged", "unavailable" (locked, and OpenSSL has no Argon2id)
// or "orphaned" (protected keys, but no master line)
// in: "blocked <network> <contact>", "-" for an unknown network, out: "1" if the state of the file blocks
// every message to the contact, otherwise "0"
// in: "argon2id", out: "available" or "unavailable"
MIRC_DLL_EXPORT(FiSH_Master_Status)
{
	if(data && !strcmp(data, "argon2id"))
		return ReturnKeyExchange(data, fish_master::Argon2Available() ? "available" : "unavailable");
	if(data && !strncmp(data, "blocked ", 8))
	{
		const auto l_args = SplitString(data, " ");
		return ReturnKeyExchange(data, l_args.size() == 3
			&& GetBlowIni()->IsKeyLocked(l_args[1] == "-" ? std::string() : l_args[1], l_args[2]) ? "1" : "0");
	}
	switch(GetBlowIni()->GetMasterState())
	{
	case CBlowIni::MasterState::Off: return ReturnKeyExchange(data, "off");
	case CBlowIni::MasterState::Locked: return ReturnKeyExchange(data, "locked");
	case CBlowIni::MasterState::Unlocked: return ReturnKeyExchange(data, "unlocked");
	case CBlowIni::MasterState::Unavailable: return ReturnKeyExchange(data, "unavailable");
	case CBlowIni::MasterState::Orphaned: return ReturnKeyExchange(data, "orphaned");
	default: return ReturnKeyExchange(data, "damaged");
	}
}


// in: "<unlock|set|change|remove>", shows the dialog and returns when it is closed. Call it from a timer:
// mIRC does not allow modal dialogs in events.
// out: "ok <newly protected keys> <keys that could not be protected>", "cancelled" or "error <reason>"
MIRC_DLL_EXPORT(FiSH_Master_Dialog)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const std::string l_mode(data);
	using fish_master::DialogMode;
	std::string l_result = "error invalid";
	if(l_mode == "unlock")
		l_result = fish_master::RunDialog(mWnd, DialogMode::Unlock, *GetBlowIni());
	else if(l_mode == "set")
		l_result = fish_master::RunDialog(mWnd, DialogMode::Set, *GetBlowIni());
	else if(l_mode == "change")
		l_result = fish_master::RunDialog(mWnd, DialogMode::Change, *GetBlowIni());
	else if(l_mode == "remove")
		l_result = fish_master::RunDialog(mWnd, DialogMode::Remove, *GetBlowIni());
	return ReturnKeyExchange(data, l_result);
}


// Forgets the data key and every running key exchange, out: "ok"
MIRC_DLL_EXPORT(FiSH_Master_Lock)
{
	GetBlowIni()->LockMaster();
	if(GetBlowIni()->IsLocked())
	{
		KeyExchange().ResetAll();
		KeyShare().ResetAll();
	}
	WipeStack();
	return ReturnKeyExchange(data, "ok");
}


// in: "<network> <contact>", "-" for an unknown network, out: "none", "legacy", "aead", "both" or "unknown".
// Unlike FiSH_GetKey10, this also answers while the keys are locked.
MIRC_DLL_EXPORT(FiSH_KeyKinds10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	return ReturnKeyExchange(data, l_args.size() == 2
		? GetBlowIni()->KeyState(l_args[0] == "-" ? std::string() : l_args[0], l_args[1]) : std::string("unknown"));
}


MIRC_DLL_EXPORT(FiSH_WriteKey10)
{
	if(data && *data)
	{
		string_vector l_data = SplitString(data, " ", 4);
		/* <decode_utf8|raw_bytes> <network> <contact> <key> */

		if(l_data.size() == 4)
		{
			if(_stricmp(l_data[0].c_str(), "decode_utf8") == 0 && !DecodeKeyToAnsi(l_data[3]))
			{
				strcpy_s(data, s_maxMircReturnBytes, "/echo -ac highlight ERROR: key cannot be represented in the system ANSI code page. Use a UTF-8 key.");
				return MIRC_RET_DATA_COMMAND;
			}

			auto l_ini = GetBlowIni();
			const bool l_cbc = HasCBCPrefix(l_data[3]);
			const size_t l_keyLength = l_data[3].size() - (l_cbc ? 4 : 0);
			const size_t l_maxLength = l_ini->MaxKeyLength(l_cbc);
			if(l_keyLength > l_maxLength)
			{
				sprintf_s(data, s_maxMircReturnBytes, "/echo -ac highlight ERROR: key length exceeds limit of %zu bytes.", l_maxLength);

				return MIRC_RET_DATA_COMMAND;
			}

			// mIRC passes the key in its data buffer. Overwrite it before returning.
			OPENSSL_cleanse(data, strnlen(data, s_maxMircReturnBytes));
			const bool l_stored = l_ini->WriteBlowKey(l_data[1], l_data[2], l_data[3]);
			WipeArgs(l_data);
			if(l_stored)
			{
				ForgetRenamed(l_data[2]);
				strcpy_s(data, s_maxMircReturnBytes, "ok");

				return MIRC_RET_DATA_RETURN;
			}
		}
	}

	return MIRC_RET_HALT;
}


static const std::string s_hexDigits = "0123456789abcdef";

MIRC_DLL_EXPORT(FiSH_GetKey10)
{
	if(data && *data)
	{
		string_vector l_data = SplitString(data, " ");
		/* <network> <contact> [hex|exists], exists gives "1" instead of the key */

		if(l_data.size() >= 2)
		{
			bool l_cbc;
			auto l_ini = GetBlowIni();
			std::string l_key = l_ini->GetBlowKey(l_data[0], l_data[1], l_cbc);

			if(l_data.size() >= 3 && _stricmp(l_data[2].c_str(), "exists") == 0)
			{
				strcpy_s(data, s_maxMircReturnBytes, l_key.empty() ? "" : "1");
				if(!l_key.empty())
					OPENSSL_cleanse(l_key.data(), l_key.size());
				return MIRC_RET_DATA_RETURN;
			}
			if(l_data.size() >= 3 && _stricmp(l_data[2].c_str(), "hex") == 0)
			{
				std::string l_hex;
				l_hex.reserve(l_key.size() * 2);
				for(unsigned char l_byte : l_key)
				{
					l_hex += s_hexDigits[l_byte >> 4];
					l_hex += s_hexDigits[l_byte & 15];
				}
				l_key.swap(l_hex);
			}
			if(l_cbc && !l_key.empty())
				l_key.insert(0, "cbc:");

			strcpy_s(data, s_maxMircReturnBytes, l_key.c_str());
			if(!l_key.empty())
				OPENSSL_cleanse(l_key.data(), l_key.size());

			return MIRC_RET_DATA_RETURN;
		}
	}

	return MIRC_RET_CONTINUE;
}


// in: "<network> <contact>". out: see CBlowIni::GetKeyState, or "renamed" instead of "none" if a contact
// with a key changed nick to this one. Never returns the key.
MIRC_DLL_EXPORT(FiSH_KeyState10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	if(l_args.size() != 2)
		return MIRC_RET_HALT;
	std::string l_state = GetBlowIni()->GetKeyState(l_args[0], l_args[1]);
	if(l_state == "none" && RenamedKeys(l_args[1]))
		l_state = "renamed";
	strcpy_s(data, s_maxMircReturnBytes, l_state.c_str());
	return MIRC_RET_DATA_RETURN;
}


// The address that the user connected to, when mIRC gets the 001 line of that connection.
// in: "<nick> <source of the line> <server>". out: "ok" or "error".
MIRC_DLL_EXPORT(FiSH_ReportServer10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	strcpy_s(data, s_maxMircReturnBytes, l_args.size() == 3 && ReportServer(l_args[0], l_args[1], l_args[2]) ? "ok" : "error");
	return MIRC_RET_DATA_RETURN;
}


// Plain text for a contact that has a key on another network.
// in: "<status|on|off> <contact> <server> [<network>]". The network is left out if the server did not send one.
// out: "none" (no key elsewhere), "blocked" or "allowed". For on also "has_key", "aead" or "error".
MIRC_DLL_EXPORT(FiSH_AllowPlain10)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const auto l_args = SplitString(data, " ");
	std::string l_result = "error";
	if(l_args.size() == 3 || l_args.size() == 4)
	{
		const auto l_ini = GetBlowIni();
		const std::string l_network = l_args.size() == 4 ? l_args[3] : std::string();
		const bool l_on = l_args[0] == "on";
		// The permission for @#chan or nick@server is the one for the channel or nick.
		const auto l_names = KeyNames(l_args[1]);
		const std::string l_name = l_names.back();
		bool l_success = true;
		const bool l_aead = l_ini->HasAeadKeyForTarget(std::string(AeadTarget(l_args[1])));
		if(std::any_of(l_names.begin(), l_names.end(), [&](const auto& a_name) { return l_ini->HasNetworkKey(l_network, a_name); }))
			l_result = l_on ? "has_key" : "none";
		else if(l_on && l_aead)
			l_result = "aead";
		else
		{
			if(l_on || l_args[0] == "off")
				l_success = l_ini->SetPlainTextServer(l_network, l_name, l_on ? l_args[2] : std::string());
			if(!l_success)
				l_result = "error";
			else if(!l_aead && !_stricmp(l_ini->GetPlainTextServer(l_network, l_name).c_str(), l_args[2].c_str()))
				l_result = "allowed";
			else
				l_result = HasKeyElsewhere(*l_ini, l_args[1]) || RenamedKeys(l_name) ? "blocked" : "none";
		}
	}
	strcpy_s(data, s_maxMircReturnBytes, l_result.c_str());
	return MIRC_RET_DATA_RETURN;
}


// out: "ok" when the contact has no key any more, or "error"
MIRC_DLL_EXPORT(FiSH_DelKey10)
{
	if(!data || !*data)
		return MIRC_RET_CONTINUE;
	const string_vector l_data = SplitString(data, " ");
	/* <network> <contact> */

	bool l_removed = false;
	if(l_data.size() >= 2)
	{
		const auto l_ini = GetBlowIni();
		// Without a key there is nothing to remove, and a changed nick stays blocked.
		const bool l_hadKey = FindTargetKey(*l_ini, l_data[0], l_data[1]).Exists();
		l_removed = l_ini->DeleteBlowKey(l_data[0], l_data[1]);
		// A second section of the same name counts once the first one is gone.
		const std::string l_state = l_removed ? l_ini->KeyState(l_data[0], l_data[1]) : "";
		l_removed = l_state == "none" || l_state == "aead";
		if(l_removed && l_hadKey)
			ForgetRenamed(l_data[1], KEY_BLOWFISH);
	}
	strcpy_s(data, s_maxMircReturnBytes, l_removed ? "ok" : "error");
	return MIRC_RET_DATA_RETURN;
}


static bool ParseMessageArgs(const std::string& a_data, std::string& ar_key, std::string& ar_message, bool& ar_cbc)
{
	/* <decode_utf8|raw_bytes|hex_key> <key> <message> */
	const auto l_formatEnd = a_data.find(' ');
	if(l_formatEnd == std::string::npos)
		return false;
	const auto l_keyStart = a_data.find_first_not_of(' ', l_formatEnd);
	if(l_keyStart == std::string::npos)
		return false;
	const auto l_keyEnd = a_data.find(' ', l_keyStart);
	if(l_keyEnd == std::string::npos || l_keyEnd + 1 == a_data.size())
		return false;

	const std::string l_format = a_data.substr(0, l_formatEnd);
	ar_key = a_data.substr(l_keyStart, l_keyEnd - l_keyStart);
	// Consume one separator. Any remaining spaces belong to the message.
	ar_message = a_data.substr(l_keyEnd + 1);
	if(_stricmp(l_format.c_str(), "decode_utf8") == 0 && !DecodeKeyToAnsi(ar_key))
		return false;
	ar_cbc = HasCBCPrefix(ar_key, true);
	if(_stricmp(l_format.c_str(), "hex_key") == 0)
	{
		if(ar_key.size() % 2 != 0)
			return false;
		std::string l_decoded;
		l_decoded.reserve(ar_key.size() / 2);
		for(size_t i = 0; i < ar_key.size(); i += 2)
		{
			const auto l_high = s_hexDigits.find(static_cast<char>(tolower(static_cast<unsigned char>(ar_key[i]))));
			const auto l_low = s_hexDigits.find(static_cast<char>(tolower(static_cast<unsigned char>(ar_key[i + 1]))));
			if(l_high == std::string::npos || l_low == std::string::npos)
				return false;
			l_decoded += static_cast<char>((l_high << 4) | l_low);
		}
		ar_key.swap(l_decoded);
	}
	return !ar_key.empty() && ar_key.find('\0') == std::string::npos;
}


static int _FiSH_DecryptMsg_Internal(std::string& a_data)
{
	std::string l_key, l_message;
	bool l_cbc;
	if(!ParseMessageArgs(a_data, l_key, l_message, l_cbc))
		return MIRC_RET_HALT;

	const bool l_framed = l_message.compare(0, 4, "+OK ") == 0 || l_message.compare(0, 5, "mcps ") == 0;
	if(l_framed)
		l_message.erase(0, l_message[0] == '+' ? 4 : 5);
	const bool l_markedCbc = !l_message.empty() && l_message[0] == '*';
	// Unframed historical calls can omit the CBC marker and use the key mode.
	const bool l_messageCbc = l_markedCbc || (!l_framed && l_cbc);
	const auto l_ini = GetBlowIni();
	if(l_messageCbc != l_cbc && l_ini->GetBool(L"strict_cipher_mode", false))
		return MIRC_RET_HALT;
	if(l_markedCbc)
		l_message.erase(0, 1);

	std::string l_decrypted;
	const int l_result = blowfish_decrypt_auto(l_messageCbc, l_message, l_decrypted, l_key);
	if(l_result == 1)
		l_decrypted += "&";
	else if(l_result < 0)
		l_decrypted += "=[FiSH: DECRYPTION FAILED!]=";
	a_data.swap(l_decrypted);
	return MIRC_RET_DATA_RETURN;
}


MIRC_DLL_EXPORT(FiSH_DecryptMsg10)
{
	if(data && *data)
	{
		std::string l_tmp(data);
		int l_res = _FiSH_DecryptMsg_Internal(l_tmp);

		if(l_res > 0)
		{
			strncpy_s(data, s_maxMircReturnBytes, l_tmp.c_str(), s_maxMircReturnBytes - 1);

			return l_res;
		}
	}

	return MIRC_RET_HALT;
}


MIRC_DLL_EXPORT(FiSH_decrypt_msg)
{
	// de-UTF8 for b/c:
	if(data && *data)
	{
		std::string l_tmp("decode_utf8 ");
		l_tmp.append(data);
		int l_res = _FiSH_DecryptMsg_Internal(l_tmp);

		if(l_res > 0)
		{
			strncpy_s(data, s_maxMircReturnBytes, l_tmp.c_str(), s_maxMircReturnBytes - 1);

			return l_res;
		}
	}

	return 0;
}


static int _FiSH_EncryptMsg_Internal(std::string& a_data)
{
	std::string l_key, l_message, l_encrypted;
	bool l_cbc;
	if(!ParseMessageArgs(a_data, l_key, l_message, l_cbc))
		return MIRC_RET_HALT;
	blowfish_encrypt_auto(l_cbc, l_message, l_encrypted, l_key);
	if(l_encrypted.empty())
		return MIRC_RET_HALT;
	if(l_cbc)
		l_encrypted.insert(0, "*");
	a_data.swap(l_encrypted);
	return MIRC_RET_DATA_RETURN;
}


MIRC_DLL_EXPORT(FiSH_EncryptMsg10)
{
	if(data && *data)
	{
		std::string l_tmp(data);
		int l_res = _FiSH_EncryptMsg_Internal(l_tmp);

		if(l_res > 0)
		{
			strncpy_s(data, s_maxMircReturnBytes, l_tmp.c_str(), s_maxMircReturnBytes - 1);

			return l_res;
		}
	}

	return MIRC_RET_HALT;
}


MIRC_DLL_EXPORT(FiSH_encrypt_msg)
{
	// de-UTF8 for b/c:
	if(data && *data)
	{
		std::string l_tmp("decode_utf8 ");
		l_tmp.append(data);
		int l_res = _FiSH_EncryptMsg_Internal(l_tmp);

		if(l_res > 0)
		{
			strncpy_s(data, s_maxMircReturnBytes, l_tmp.c_str(), s_maxMircReturnBytes - 1);

			return l_res;
		}
	}

	return MIRC_RET_HALT;
}


MIRC_DLL_EXPORT(FiSH_GetMyIP)
{
	auto l_ini = GetBlowIni();
	std::wstring l_lookupUrl = l_ini->GetStringW(L"MyIP_service");

	if(l_lookupUrl.empty())
		return 0;

	if(l_lookupUrl.compare(0, 8, L"http://") != 0 && l_lookupUrl.compare(0, 9, L"https://") != 0)
		l_lookupUrl.insert(0, L"http://");

	const std::string l_response = HttpDownloadTextFile(l_lookupUrl);

	if(!l_response.empty())
	{
		std::string::size_type l_pos = l_response.find_first_of("0123456789");

		while(l_pos != std::string::npos)
		{
			std::string l_buf;

			while(l_pos < l_response.size() && (isdigit(l_response[l_pos]) || l_response[l_pos] == '.'))
			{
				l_buf += l_response[l_pos];
				l_pos++;
			}

			unsigned short ip[4];

			if(l_buf.size() >= 7 && sscanf_s(l_buf.c_str(), "%hu.%hu.%hu.%hu", &ip[0], &ip[1], &ip[2], &ip[3]) == 4)
			{
				if((ip[0] > 0) && (ip[0] < 255) && (ip[1] < 255) && (ip[2] < 255) && (ip[3] < 255))
				{
					strcpy_s(data, s_maxMircReturnBytes, l_buf.c_str());
					return 3;
				}
			}

			l_pos = l_response.find_first_of("0123456789", l_pos + 1);
		}
	}

	return MIRC_RET_CONTINUE;
}


MIRC_DLL_EXPORT(INI_GetBool)
{
	if(!data || !*data)
		return 0;

	const string_vector l_data = SplitString(data, " ", 2);
	const std::wstring l_key = UnicodeFromCp(CP_UTF8, l_data[0]);
	bool l_default = (l_data.size() > 1 && atoi(l_data[1].c_str()) != 0);

	auto l_ini = GetBlowIni();
	bool b = l_ini->GetBool(l_key.c_str(), l_default);

	sprintf_s(data, s_maxMircReturnBytes, "%d", (b ? 1 : 0));

	return MIRC_RET_DATA_RETURN;
}


static bool STR_TO_BOOL(const char* s)
{
	return (!s || !*s || *s == '0' || !_stricmp(s, "false") ? 0 : 1);
}

static bool STR_TO_BOOL(const std::string& ss)
{
	return STR_TO_BOOL(ss.c_str());
}


MIRC_DLL_EXPORT(INI_SetBool)
{
	if(data && *data)
	{
		const string_vector l_data = SplitString(data, " ", 2);

		if(l_data.size() >= 2)
		{
			auto l_ini = GetBlowIni();

			const std::wstring l_key = UnicodeFromCp(CP_UTF8, l_data[0]);

			l_ini->SetInt(l_key.c_str(), STR_TO_BOOL(l_data[1]));

			return MIRC_RET_CONTINUE;
		}
	}

	return MIRC_RET_HALT;
}


// in: "<key> <value>" for [FiSH], out: "ok" or "error"
MIRC_DLL_EXPORT(INI_SetString)
{
	if(!data || !*data)
		return MIRC_RET_HALT;
	const string_vector l_data = SplitString(data, " ", 2);
	const bool l_success = l_data.size() == 2 && GetBlowIni()->SetString(l_data[0], l_data[1]);
	strcpy_s(data, s_maxMircReturnBytes, l_success ? "ok" : "error");
	return MIRC_RET_DATA_RETURN;
}


// out: the plaintext prefix in quotes, which keep its trailing space
MIRC_DLL_EXPORT(FiSH_GetPlainPrefix)
{
	strcpy_s(data, s_maxMircReturnBytes, ("\"" + PlainPrefix(*GetBlowIni()) + "\"").substr(0, 900).c_str());
	return MIRC_RET_DATA_RETURN;
}


MIRC_DLL_EXPORT(INI_GetSectionBool)
{
	if(data && *data)
	{
		const string_vector l_data = SplitString(data, " ", 4);
		/* <network> <contact> <keyname> <default> */

		if(l_data.size() >= 4)
		{
			auto l_ini = GetBlowIni();

			const std::wstring l_key = UnicodeFromCp(CP_UTF8, l_data[2]);
			bool l_default = STR_TO_BOOL(l_data[3]);

			bool b = l_ini->GetSectionBool(l_data[0], l_data[1], l_key.c_str(), l_default);

			sprintf_s(data, s_maxMircReturnBytes, "%d", (b ? 1 : 0));

			return MIRC_RET_DATA_RETURN;
		}
	}

	return MIRC_RET_HALT;
}


MIRC_DLL_EXPORT(INI_SetSectionBool)
{
	if(data && *data)
	{
		const string_vector l_data = SplitString(data, " ", 4);
		/* <network> <contact> <keyname> <value> */

		if(l_data.size() >= 4)
		{
			auto l_ini = GetBlowIni();

			const std::wstring l_key = UnicodeFromCp(CP_UTF8, l_data[2]);
			bool l_value = STR_TO_BOOL(l_data[3]);

			l_ini->SetSectionBool(l_data[0], l_data[1], l_key.c_str(), l_value);

			return MIRC_RET_CONTINUE;
		}
	}

	return MIRC_RET_HALT;
}


MIRC_DLL_EXPORT(NetworkDebugInfo)
{
	std::string l_networks;

	::EnterCriticalSection(&s_socketMapLock);
	for (const auto& it : s_socketMap)
	{
		// The name comes from the server's NETWORK= token and ends up in a command
		// that mIRC runs. Keep the characters mIRC allows in $network, nothing else.
		std::string l_name = it.second;
		for (char& c : l_name)
		{
			if (!isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '.' && c != '-')
				c = '?';
		}
		l_networks += "[" + l_name + "]";
	}
	::LeaveCriticalSection(&s_socketMapLock);

	sprintf_s(data, s_maxMircReturnBytes, "/echo -a *** Active networks: %s",
		l_networks.substr(0, s_maxMircReturnBytes - 32).c_str());

	return MIRC_RET_DATA_COMMAND;
}


/* engine struct for fish_inject.dll */

DECLARE_FISH_INJECT_ENGINE(g_engine_export, _OnIncomingIRCLine, _OnOutgoingIRCLine, _OnSocketClosed, _FreeString, false, "FiSH")

static PFishEngineRegistration reg;

/* mIRC interface to keep DLL loaded */

MIRC_EXPORT_SIG(void) LoadDll(LOADINFO* info)
{
	info->mKeep = TRUE;
	s_mircWindow = info->mHwnd;
	CBlowIni::OnWriteBlocked = &ReportBlockedWrite;
	info->mUnicode = FALSE; // no point in converting back&forth with sockets
	s_maxMircReturnBytes = info->mBytes;

	KeyShare(); // Remembers when this process started.
	reg = std::make_shared<CFishEngineRegistration>(&g_engine_export);
	
	const bool l_registered = reg->RegisterUsingDll();
	s_engineRegistered.store(l_registered);
	if (!l_registered)
	{
		::MessageBoxW(info->mHwnd, L"ReefCrypt could not register fish_10.dll with fish_inject.dll.", L"This is likely a bug", MB_ICONERROR | MB_OK);

		// info->mKeep = FALSE;
		// still keep to avoid error messages showing up again and again.
	}

}

MIRC_EXPORT_SIG(int) UnloadDll(int mTimeout)
{
	if (mTimeout == 1)
	{
		// unload not ok:
		return 0;
	}
	else
	{
		// forced unload.
		s_engineRegistered.store(false);
		reg.reset();
		KeyExchange().ResetAll();
		KeyShare().ResetAll();
		// A password dialog runs its own message loop in this DLL, which mIRC removes from memory next.
		fish_master::CloseDialogForUnload();
		GetBlowIni()->LockMaster();
		WipeStack();

		return 0;
	}
}


/* call for mIRC to show compililation date */

#define FISH_MAIN_VERSION "*** ReefCrypt *** based on FiSH 10.23.1 by [c&f]\xA0\xA0*** fish_10.dll\xA0\xA0\xA0\xA0\xA0""compiled " __DATE__ " " __TIME__ " ***"

MIRC_DLL_EXPORT(_callMe)
{
	strcpy_s(data, s_maxMircReturnBytes, "/echo -a " FISH_MAIN_VERSION);

	// enforce costly DH_check call during startup.
	// see https://github.com/flakes/mirc_fish_10/issues/61
	std::thread([] {
		std::string dummyPriv, dummyPub;

		DH1080_Generate(dummyPriv, dummyPub);
	}).detach();

	return MIRC_RET_DATA_COMMAND;
}

MIRC_DLL_EXPORT(FiSH_GetVersion)
{
	strcpy_s(data, s_maxMircReturnBytes, FISH_MAIN_VERSION);

	return MIRC_RET_DATA_RETURN;
}

/* release version such as 1.2.0 or 1.2.0-rc1, set by Directory.Build.targets */
#ifndef REEFCRYPT_VERSION
#define REEFCRYPT_VERSION "0.0.0-dev"
#endif

MIRC_DLL_EXPORT(FiSH_GetReleaseVersion)
{
	strcpy_s(data, s_maxMircReturnBytes, REEFCRYPT_VERSION);

	return MIRC_RET_DATA_RETURN;
}

MIRC_DLL_EXPORT(FiSH_WriteAlias10)
{
	if(!data || !*data)
		return MIRC_RET_CONTINUE;

	/* <network> <target> <source> [nick] */
	const string_vector l_args = SplitString(data, " ");
	const bool l_trackNick = l_args.size() == 4 && l_args[3] == "nick";
	const auto l_result = (l_args.size() == 3 || l_trackNick)
		? GetBlowIni()->WriteBlowAlias(l_args[0], l_args[1], l_args[2], l_trackNick)
		: CBlowIni::AliasWriteResult::Error;
	if(l_result == CBlowIni::AliasWriteResult::Ok)
		ForgetRenamed(l_args[1], l_trackNick ? KEY_BLOWFISH : KEY_BLOWFISH | KEY_AEAD);
	if(l_trackNick)
		return MIRC_RET_CONTINUE;

	const char* l_status = "error";
	if(l_result == CBlowIni::AliasWriteResult::Ok)
		l_status = "ok";
	else if(l_result == CBlowIni::AliasWriteResult::NoKey)
		l_status = "no_key";
	strcpy_s(data, s_maxMircReturnBytes, l_status);
	return MIRC_RET_DATA_RETURN;
}

/* DllMain for initialization purposes */

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
	switch(fdwReason)
	{
	case DLL_PROCESS_ATTACH:
		::InitializeCriticalSection(&s_iniLock);
		::InitializeCriticalSection(&s_socketMapLock);
		break;
	case DLL_PROCESS_DETACH:
		::DeleteCriticalSection(&s_iniLock);
		::DeleteCriticalSection(&s_socketMapLock);
		break;
	}

	return TRUE;
}
