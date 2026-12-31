// Outgoing and incoming legacy (ECB/CBC) lines, driven through the real socket class and
// engine list of fish_inject, with the engine of fish_10 compiled in.
#include "targetver.h"
#include "fish-inject-engine.h"
#undef FISH_INJECT_ENGINE_DLLNAME
#define FISH_INJECT_ENGINE_DLLNAME nullptr // This program stands in for fish_inject.dll.
#include "../fish_10/src/fish-main.cpp"
#include "inject-socket.h"
#include <functional>
#include <random>
#include <set>
#include <cstdio>
#include <openssl/provider.h>

namespace fish_aead::test
{
// The lines of one process are not accepted by itself.
void UsePeer(std::size_t peer);
}

static int s_failures = 0;
static wchar_t s_iniPath[MAX_PATH];
static std::vector<std::string> s_echoes;

static void Check(bool a_ok, const std::string& a_what)
{
	if(!a_ok)
	{
		std::fprintf(stderr, "FAIL: %s\n", a_what.c_str());
		++s_failures;
	}
}


// Stands in for the mIRC main window and records the commands the DLL sends to it.
static LRESULT CALLBACK MircWindow(HWND a_window, UINT a_message, WPARAM a_wParam, LPARAM a_lParam)
{
	if(a_message == WM_USER + 200)
	{
		wchar_t l_name[16];
		swprintf_s(l_name, L"mIRC%d", static_cast<int>(a_lParam));
		const HANDLE l_mapping = ::OpenFileMappingW(FILE_MAP_READ, FALSE, l_name);
		if(const void* l_view = l_mapping ? ::MapViewOfFile(l_mapping, FILE_MAP_READ, 0, 0, 0) : nullptr)
		{
			s_echoes.push_back(static_cast<const char*>(l_view));
			::UnmapViewOfFile(l_view);
		}
		if(l_mapping)
			::CloseHandle(l_mapping);
		return 0;
	}
	return ::DefWindowProcW(a_window, a_message, a_wParam, a_lParam);
}


static HANDLE s_webSocket;
extern "C" __declspec(dllexport) int IsWebSocketConnection(HANDLE a_socket) { return a_socket == s_webSocket; }


class Connection
{
public:
	explicit Connection(SOCKET a_socket, const std::string& a_names = ":srv 005 me NETWORK=Net :are supported by this server") : m_engines(std::make_shared<CInjectEngines>()), m_id(a_socket), m_socket(a_socket, m_engines)
	{
		m_engines->Register(nullptr, &g_engine_export);
		m_socket.OnSending(false, "CAP LS\r\n", 8);
		m_socket.GetSendBuffer();
		if(!a_names.empty())
			Receive(a_names);
	}
	~Connection() { m_engines->OnSocketClosed(m_id); }

	// The bytes that would reach the server.
	std::string Send(const std::string& a_line)
	{
		const std::string l_raw = a_line + "\r\n";
		m_socket.OnSending(false, l_raw.data(), l_raw.size());
		return m_socket.GetSendBuffer();
	}

	std::string Receive(const std::string& a_line) { return ReceiveRaw(a_line + "\r\n"); }

	std::string ReceiveRaw(const std::string& a_data)
	{
		m_socket.OnReceiving(false, a_data.data(), a_data.size());
		return m_socket.ReadFromRecvBuffer(65536);
	}

private:
	PInjectEngines m_engines;
	SOCKET m_id;
	CSocketInfo m_socket;
};


static std::vector<std::string> Lines(const std::string& a_wire)
{
	std::vector<std::string> l_lines;
	size_t l_start = 0;
	for(size_t l_end; (l_end = a_wire.find('\n', l_start)) != std::string::npos; l_start = l_end + 1)
		l_lines.push_back(a_wire.substr(l_start, l_end - l_start));
	Check(l_start == a_wire.size(), "every line is terminated");
	return l_lines;
}


static bool Contains(const std::string& a_text, const std::string& a_part)
{
	return a_text.find(a_part) != std::string::npos;
}


static void SetKey(const char* a_contact, const char* a_key)
{
	Check(GetBlowIni()->WriteBlowKey("Net", a_contact, std::string(a_key)), std::string("store a key for ") + a_contact);
}


static void TestNoticeTargets()
{
	Connection l_irc(1);
	GetBlowIni()->SetInt(L"encrypt_notice", 1);

	for(const std::string l_cmd : {"NOTICE", "PRIVMSG", "notice"})
	{
		auto l_wire = l_irc.Send(l_cmd + " #ecb,#cbc :secret text");
		auto l_lines = Lines(l_wire);
		Check(!Contains(l_wire, "secret"), l_cmd + " to two channels is not sent in plaintext");
		Check(l_lines.size() == 2 && l_lines[0].starts_with(l_cmd + " #ecb :+OK ") && l_lines[1].starts_with(l_cmd + " #cbc :+OK *"),
			l_cmd + " uses the key and mode of each target");

		l_wire = l_irc.Send("@label=1 " + l_cmd + " #ecb,#cbc :secret text");
		l_lines = Lines(l_wire);
		Check(l_lines.size() == 2 && !Contains(l_wire, "secret") && l_lines[1].starts_with("@label=1 " + l_cmd + " #cbc :+OK *"),
			"tagged " + l_cmd + " to two channels");

		// Empty names must not switch encryption off.
		l_wire = l_irc.Send(l_cmd + " #ecb,,#cbc, :secret text");
		Check(Lines(l_wire).size() == 2 && !Contains(l_wire, "secret"), l_cmd + " with empty names in the list");

		// A target without a key keeps getting plaintext, the other one does not.
		l_lines = Lines(l_irc.Send(l_cmd + " #ecb,#open :text"));
		Check(l_lines.size() == 2 && l_lines[0].starts_with(l_cmd + " #ecb :+OK ") && l_lines[1] == l_cmd + " #open :text\r",
			l_cmd + " to a channel with and one without a key");

		const std::string l_plain = l_cmd + " #open,#other :text";
		Check(l_irc.Send(l_plain) == l_plain + "\r\n", l_cmd + " without any key is unchanged");
	}

	// Key exchange notices stay readable, whatever the target list looks like.
	for(const std::string l_text : {"DH1080_INIT abc CBC", "DH1080_FINISH abc", "DH1080_FINISH_cbc abc", "DHAEAD1_INIT abc"})
	{
		for(const std::string l_target : {"#ecb", "#ecb,#cbc"})
		{
			const std::string l_line = "NOTICE " + l_target + " :" + l_text;
			Check(l_irc.Send(l_line) == l_line + "\r\n", l_line + " is not encrypted");
		}
	}

	GetBlowIni()->SetInt(L"encrypt_notice", 0);
	const std::string l_off = "NOTICE #ecb,#cbc :text";
	Check(l_irc.Send(l_off) == l_off + "\r\n", "encrypt_notice=0 leaves notices alone");
}


// Sends a_text and returns what a FiSH client that knows only complete "+OK" lines decrypts.
// It has no splitting support of its own: every line is decrypted separately.
static std::vector<std::string> RoundTrip(Connection& a_irc, const std::string& a_head, const std::string& a_text,
	const std::string& a_tail, const std::string& a_key, bool a_cbc)
{
	const auto l_wire = a_irc.Send(a_head + a_text + a_tail);
	std::vector<std::string> l_result;
	for(const auto& l_line : Lines(l_wire))
	{
		const std::string l_before = a_head + "+OK " + (a_cbc ? "*" : "");
		Check(l_line.starts_with(l_before) && l_line.ends_with(a_tail), "each part is a complete message of the same kind");
		std::string l_plain;
		const std::string l_cipher = l_line.substr(l_before.size(), l_line.size() - l_before.size() - a_tail.size());
		Check(blowfish_decrypt_auto(a_cbc, l_cipher, l_plain, a_key) == 0, "each part decrypts alone");
		l_result.push_back(l_plain);
	}
	return l_result;
}


static std::string Join(const std::vector<std::string>& a_parts)
{
	std::string l_text;
	for(const auto& l_part : a_parts)
		l_text += l_part;
	return l_text;
}


static void TestLongMessages()
{
	Connection l_irc(2);
	GetBlowIni()->SetInt(L"encrypt_notice", 1);
	GetBlowIni()->SetInt(L"encrypt_action", 1);
	Check(GetBlowIni()->SetSectionBool("Net", "#ecb", L"encrypt_topic", true), "enable topic encryption");

	std::string l_words;
	for(int i = 0; l_words.size() < 900; ++i)
		l_words += "word" + std::to_string(i) + " ";
	std::string l_euros, l_latin1;
	for(int i = 0; i < 200; ++i)
	{
		l_euros += "\xE2\x82\xAC";
		l_latin1 += "\xE9\xA0\xB7";
	}

	for(const bool l_cbc : {false, true})
	{
		const std::string l_chan = l_cbc ? "#cbc" : "#ecb", l_key = l_cbc ? "cbc-key" : "ecb-key";
		const std::string l_mode = l_cbc ? "CBC " : "ECB ";
		const std::pair<std::string, std::string> l_kinds[] = {
			{"PRIVMSG " + l_chan + " :", ""}, {"NOTICE " + l_chan + " :", ""}, {"PRIVMSG " + l_chan + " :\x01""ACTION ", "\x01"}};
		for(const auto& [l_head, l_tail] : l_kinds)
		{
			size_t l_single = 0;
			for(size_t l_size = 1; l_size <= 900; ++l_size)
			{
				std::string l_text = l_words.substr(0, l_size);
				if(l_text.back() == ' ' && l_tail.empty())
					l_text.back() = 'x'; // Trailing spaces have never been sent.
				const auto l_wire = l_irc.Send(l_head + l_text + l_tail);
				const auto l_lines = Lines(l_wire);
				for(const auto& l_line : l_lines)
					Check(l_line.size() + 2 + 128 <= 512, l_mode + "every line fits with the relay prefix");
				if(l_lines.size() == 1)
					l_single = l_size;
				const auto l_parts = RoundTrip(l_irc, l_head, l_text, l_tail, l_key, l_cbc);
				Check(Join(l_parts) == l_text, l_mode + "the parts give the whole text");
				for(size_t i = 0; i + 1 < l_parts.size(); ++i)
					Check(l_parts[i].back() == ' ', l_mode + "cuts are after a space");

				// The one-message result must be the line that split_long_messages=0 produces.
				if(!l_cbc && l_size % 50 == 0)
				{
					GetBlowIni()->SetInt(L"split_long_messages", 0);
					const auto l_old = l_irc.Send(l_head + l_text + l_tail);
					GetBlowIni()->SetInt(L"split_long_messages", 1);
					std::string l_expected;
					blowfish_encrypt(l_text, l_expected, l_key);
					Check(l_old == l_head + "+OK " + l_expected + l_tail + "\n", "split_long_messages=0 sends one line as before");
					Check(l_lines.size() > 1 || l_old == l_wire, "a message that fits is byte-identical");
				}
			}
			Check(l_single >= 200 && l_single < 300, l_mode + "a message is split only when it does not fit");
		}

		const std::string l_head = "PRIVMSG " + l_chan + " :";
		for(const auto& l_part : RoundTrip(l_irc, l_head, l_euros, "", l_key, l_cbc))
			Check(l_part.size() % 3 == 0 && Utf8Validate(l_part.c_str()), l_mode + "no UTF-8 character is cut");
		Check(Join(RoundTrip(l_irc, l_head, l_euros, "", l_key, l_cbc)) == l_euros, l_mode + "UTF-8 text is complete");
		const auto l_parts = RoundTrip(l_irc, l_head, l_latin1, "", l_key, l_cbc);
		Check(l_parts.size() > 1 && Join(l_parts) == l_latin1, l_mode + "text that is not UTF-8 is split and complete");

		// Too long for the part limit: one line as before, still encrypted.
		const std::string l_huge(5000, 'x');
		const auto l_one = RoundTrip(l_irc, l_head, l_huge, "", l_key, l_cbc);
		Check(l_one.size() == 1 && l_one[0] == l_huge, l_mode + "a text that cannot be split is sent as before");
		const std::string l_longName = "#" + std::string(400, 'n');
		SetKey(l_longName.c_str(), "ecb-key");
		const auto l_noRoom = l_irc.Send("PRIVMSG " + l_longName + " :" + l_words);
		Check(Lines(l_noRoom).size() == 1 && l_noRoom.starts_with("PRIVMSG " + l_longName + " :+OK ") && !Contains(l_noRoom, "word1"),
			"a target name that leaves no room is still encrypted");

		// The tag is repeated, and each target of a list gets its own parts.
		const auto l_tagged = l_irc.Send("@label=1 PRIVMSG #ecb,#cbc :" + l_words.substr(0, 300));
		Check(Lines(l_tagged).size() == 4 && !Contains(l_tagged, "word1"), "a long message to two targets");
		for(const auto& l_line : Lines(l_tagged))
			Check(l_line.starts_with("@label=1 PRIVMSG #"), "every part keeps the message tag");
	}

	const auto l_topic = RoundTrip(l_irc, "TOPIC #ecb :", l_words.substr(0, 499), "", "ecb-key", false);
	Check(l_topic.size() == 1 && l_topic[0] == l_words.substr(0, 499), "a topic is never split");
	::WritePrivateProfileStringW(L"FiSH", L"plain_prefix", L"\"+p \"", s_iniPath);
	const std::string l_plain = l_words.substr(0, 499);
	Check(l_irc.Send("PRIVMSG #ecb :+p " + l_plain) == "PRIVMSG #ecb :" + l_plain + "\n", "the plaintext prefix is unchanged");
}


static std::string Encrypted(const std::string& a_text, const std::string& a_key, bool a_cbc)
{
	std::string l_cipher;
	blowfish_encrypt_auto(a_cbc, a_text, l_cipher, a_key);
	return (a_cbc ? "+OK *" : "+OK ") + l_cipher;
}


static void TestEcbWarning()
{
	const std::string l_from = ":Eve`!u@h PRIVMSG #cbc :";
	const std::string l_ecb = Encrypted("hello", "cbc-key", false);
	s_echoes.clear();
	{
		Connection l_irc(3);
		Check(l_irc.Receive(l_from + Encrypted("hello", "cbc-key", true)) == l_from + "hello\n" && s_echoes.empty(), "CBC from a CBC contact is silent");
		Check(l_irc.Receive(":Eve!u@h PRIVMSG #ecb :" + Encrypted("hello", "ecb-key", true)) == ":Eve!u@h PRIVMSG #ecb :hello\n"
			&& s_echoes.empty(), "CBC from an ECB contact is silent");
		Check(l_irc.Receive(":Eve!u@h TOPIC #cbc :" + l_ecb) == ":Eve!u@h TOPIC #cbc :hello\n" && s_echoes.empty(), "an ECB topic is silent");
		Check(l_irc.Receive(":Eve!u@h PRIVMSG #cbc :plain") == ":Eve!u@h PRIVMSG #cbc :plain\r\n" && s_echoes.empty(), "plaintext is silent");
		Check(l_irc.Receive(l_from + l_ecb) == l_from + "hello\n", "an ECB message is shown as before");
		Check(s_echoes.size() == 1 && Contains(s_echoes[0], "Eve? sent a message in ECB mode, but the key for #cbc is set to CBC"), "ECB from a CBC contact warns");
		Check(l_irc.Receive(":Bob!u@h NOTICE #CBC :" + l_ecb) == ":Bob!u@h NOTICE #CBC :hello\n" && s_echoes.size() == 1, "the warning comes once per contact");

		GetBlowIni()->SetInt(L"strict_cipher_mode", 1);
		SetKey("Dan", "cbc:cbc-key");
		const std::string l_dan = ":Dan!u@h PRIVMSG me :";
		Check(l_irc.Receive(l_dan + l_ecb) == l_dan + l_ecb + "\r\n" && s_echoes.size() == 1, "strict_cipher_mode leaves ECB encrypted");
		GetBlowIni()->SetInt(L"strict_cipher_mode", 0);
		Check(l_irc.Receive(l_dan + l_ecb) == l_dan + "hello\n" && s_echoes.size() == 2, "each contact has its own warning");
	}
	Connection l_irc(3);
	l_irc.Receive(l_from + l_ecb);
	Check(s_echoes.size() == 3, "a new connection warns again");
}


static std::string ReadIni()
{
	std::string l_bytes;
	FILE* l_file = nullptr;
	if(!_wfopen_s(&l_file, s_iniPath, L"rb"))
	{
		for(int c; (c = std::fgetc(l_file)) != EOF;)
			l_bytes += static_cast<char>(c);
		std::fclose(l_file);
	}
	return l_bytes;
}


static std::string SetIni(const std::string& a_setting)
{
	char l_data[MIRC_PARAM_DATA_LENGTH_LOW];
	strcpy_s(l_data, a_setting.c_str());
	return INI_SetString(nullptr, nullptr, l_data, nullptr, FALSE, FALSE) == MIRC_RET_DATA_RETURN ? l_data : "halt";
}


static void TestIniEncoding()
{
	// The same profile as an ANSI file (middot B7, e acute E9) and as a UTF-8 file.
	for(const bool l_utf8 : {false, true})
	{
		const std::string l_dot = l_utf8 ? "\xC2\xB7" : "\xB7", l_name = l_utf8 ? "[#caf\xC3\xA9]" : "[#caf\xE9]";
		const std::string l_comment = "; " + l_dot + " comment\r\n";
		const std::string l_start = l_comment + "[FiSH]\r\nno_legacy=" + (l_utf8 ? "1" : "0") + "\r\nmark_encrypted=\" " + l_dot + "\"\r\n";
		const std::string l_end = l_name + "\r\nkey=abc\r\n";
		FILE* l_file = nullptr;
		if(_wfopen_s(&l_file, s_iniPath, L"wb"))
			return Check(false, "create the test profile");
		std::fputs((l_start + "mark_position=1\r\nplain_prefix=\"+p \"\r\n" + l_end).c_str(), l_file);
		std::fclose(l_file);
		GetBlowIni()->SetIniPath(s_iniPath);
		const std::string l_kind = l_utf8 ? "UTF-8 file: " : "ANSI file: ";

		Check(IniMark(*GetBlowIni(), L"mark_encrypted") == " \xC2\xB7", l_kind + "the existing mark is read");
		Check(SetIni("mark_position 2") == "ok" && SetIni("plain_prefix \"PLAIN \"") == "ok", l_kind + "settings are written");
		Check(ReadIni() == l_start + "mark_position=2\r\nplain_prefix=\"PLAIN \"\r\n" + l_end, l_kind + "every other byte is unchanged");
		Check(GetBlowIni()->GetString(L"plain_prefix") == "PLAIN " && GetBlowIni()->GetInt(L"mark_position") == 2
			&& IniMark(*GetBlowIni(), L"mark_encrypted") == " \xC2\xB7", l_kind + "the settings read back");

		Check(SetIni("mark_encrypted \" \x03""12\xC2\xB7\xE2\x9C\x93\"") == "ok"
			&& IniMark(*GetBlowIni(), L"mark_encrypted") == " \x03""12\xC2\xB7\xE2\x9C\x93", l_kind + "a new mark with any characters reads back");
		Check(Contains(ReadIni(), "$chr(183)$chr(10003)\"") && Contains(ReadIni(), l_name) && ReadIni().starts_with(l_comment),
			l_kind + "the mark is stored as $chr codes");

		const std::string l_before = ReadIni();
		Check(SetIni("plain_prefix \"\xE2\x9C\x93 \"") == "error" && SetIni("mark_encrypted \xF0\x9F\x98\x80") == "error"
			&& SetIni("mark_encrypted \xB7") == "error" && SetIni("bad=key x") == "error" && SetIni("mark_position") == "error"
			&& ReadIni() == l_before, l_kind + "text that cannot be stored is refused");
		Check(SetIni("plain_prefix \"\"") == "ok" && GetBlowIni()->GetString(L"plain_prefix", L"+p ").empty(), l_kind + "the prefix can be turned off");
	}
}


// The test vectors of docs/dh1080.md, computed independently of this implementation.
static void TestDh1080()
{
	const std::string l_private = "AJ4L0ybmmpp0aL6DrTOrOA1yoaAggc++icA1q2uUCRhlDs3hXheRr4xxdF8RUG2MI77SzkB/BeIL2Vcu7qoB8hLUSCGTPK/DgPR5VB3tN6q5nIfuzuVuoxTuC7p5EcyAE31le6uYaLD2DG7/yLwyBIaEcM6FBHzB/sulHZk6QeGzqQ7CpvnrA";
	Check(DH1080_Compute(l_private, "Z72xw5tr+cG4AToLGho7kk2isa+FMCthbZYtgE/aJpKoNRya0gQmMXKYNVTLaS7HnFuk9DLfjaF7MdRmlu0WEnoFTCeOLbSM+WfRVaYRPMtsVoCaqALzEhIxocKfNJDYTkQ3LfC39550Ad7NafYYWMxeKD9JzY43Y1gqymRpTcjs+B5DVsZOA")
		== "X5n2EeqDWSQveh/PaSu8NeNgs6sEGzSTgRDpqugzmKE", "DH1080 test vector");
	Check(DH1080_Compute(l_private, "qveWYvzYdiaPlQsV4AyBzI5QxHn0/C9/Ra/WpdiwDjhnE1VtSn48yCZcuQXO6DDXxh+DnN/wJ+MnBrTlNGXeg3vBWErs7UDH91bT5W9nBCjn5RSjrJMsJ4IwtM8gV0SFxfqD/PpHFC3IzU9LSbz409L2PigFLp5isyup4TSDMPt5R7IGYHkCA")
		== "/aPVQ0mthFnQKX6Rp/IoZ2qIpILMcoTBHWwU4uE393M", "DH1080 test vector with a short secret");
	const std::string l_zero(180, 'A'), l_prime = "++ECLiPSE+is+proud+to+present+latest+FiSH+release+featuring+even+more+security+for+you+++shouts+go+out+to+TMG+for+helping+to+generate+this+cool+sophie+germain+prime+number++++/C32";
	for(const std::string& l_bad : {l_zero + "A", l_zero.substr(0, 179) + "BA", l_prime + "KA", l_prime + "LA"})
		Check(DH1080_Compute(l_private, l_bad).empty(), "public keys 0, 1, p-1 and p are refused");

	std::string l_priv1, l_pub1, l_priv2, l_pub2;
	Check(DH1080_Generate(l_priv1, l_pub1) && DH1080_Generate(l_priv2, l_pub2) && l_pub1.size() == 181 && l_pub1.back() == 'A',
		"DH1080 keys have 181 characters");
	Check(DH1080_Compute(l_priv1, l_pub2) == DH1080_Compute(l_priv2, l_pub1), "both sides get the same key");
}


static bool Unchanged(Connection& a_irc, const std::string& a_line)
{
	return a_irc.Send(a_line) == a_line + "\r\n";
}


// Sends a line that must leave as a_head + "+OK ..." for the given key.
static void CheckSent(Connection& a_irc, const std::string& a_line, const std::string& a_head, const std::string& a_key, bool a_cbc,
	const std::string& a_text = "secret")
{
	const auto l_wire = a_irc.Send(a_line);
	const std::string l_before = a_head + (a_cbc ? "+OK *" : "+OK ");
	std::string l_plain;
	Check(l_wire.starts_with(l_before) && l_wire.ends_with("\n")
		&& blowfish_decrypt_auto(a_cbc, l_wire.substr(l_before.size(), l_wire.size() - l_before.size() - 1), l_plain, a_key) == 0
		&& l_plain == a_text, "encrypted: " + a_line + " -> " + l_wire);
}


static bool Blocked(Connection& a_irc, const std::string& a_line)
{
	const size_t l_echoes = s_echoes.size();
	return a_irc.Send(a_line).empty() && s_echoes.size() == l_echoes + 1 && Contains(s_echoes.back(), "sent: ")
		&& !Contains(s_echoes.back(), "secret");
}


static void TestTargetNames()
{
	Connection l_irc(4);
	GetBlowIni()->SetInt(L"encrypt_notice", 1);
	SetKey("Bob", "bob-key");
	SetKey("&local", "local-key");
	SetKey("&#both", "both-key");
	SetKey("#both", "wrong");
	SetKey("%#lit", "lit-key");
	SetKey("#lit", "wrong");
	SetKey("+modeless", "modeless-key");
	SetKey("foo", "wrong");

	for(const std::string l_cmd : {"NOTICE ", "PRIVMSG "})
	{
		for(const std::string l_status : {"@", "+", "%", "~", "&", "!", "@+", "~&@%+", "&@", "@&"})
		{
			CheckSent(l_irc, l_cmd + l_status + "#ecb :secret", l_cmd + l_status + "#ecb :", "ecb-key", false);
			CheckSent(l_irc, l_cmd + l_status + "#CBC :secret", l_cmd + l_status + "#CBC :", "cbc-key", true);
			Check(Unchanged(l_irc, l_cmd + l_status + "#open :text"), "a status target without a key");

			const std::string l_from = ":Eve!u@h " + l_cmd + l_status + "#ecb :";
			Check(l_irc.Receive(l_from + Encrypted("hello", "ecb-key", false)) == l_from + "hello\n", "received: " + l_from);
		}
		// The literal name has priority, and "&", "+" and "!" also begin real channel names.
		const std::pair<std::string, std::string> l_literal[] = {{"&#both", "both-key"}, {"@&#both", "both-key"}, {"%#lit", "lit-key"},
			{"&local", "local-key"}, {"@&local", "local-key"}, {"@+modeless", "modeless-key"}};
		for(const auto& [l_target, l_key] : l_literal)
		{
			CheckSent(l_irc, l_cmd + l_target + " :secret", l_cmd + l_target + " :", l_key, false);
			const std::string l_from = ":Eve!u@h " + l_cmd + l_target + " :";
			Check(l_irc.Receive(l_from + Encrypted("hello", l_key, false)) == l_from + "hello\n", "received: " + l_from);
		}
		CheckSent(l_irc, l_cmd + "+modeless :secret", l_cmd + "+modeless :", "modeless-key", false);
		for(const std::string l_target : {"+foo", "@foo", "&ecb", "@", "&", "!foo", "$#ecb"})
			Check(Unchanged(l_irc, l_cmd + l_target + " :text"), "no key belongs to " + l_target);

		for(const std::string l_target : {"Bob@irc.example.org", "bob%host", "Bob!user@host"})
			CheckSent(l_irc, l_cmd + l_target + " :secret", l_cmd + l_target + " :", "bob-key", false);
		SetKey("Bob@literal", "literal-key");
		CheckSent(l_irc, l_cmd + "Bob@literal :secret", l_cmd + "Bob@literal :", "literal-key", false);
		Check(Unchanged(l_irc, l_cmd + "Al@irc.example.org :text"), "nick@server without a key");

		const auto l_lines = Lines(l_irc.Send(l_cmd + "@#ecb,Bob@srv,+#open :secret"));
		Check(l_lines.size() == 3 && l_lines[0].starts_with(l_cmd + "@#ecb :+OK ") && l_lines[1].starts_with(l_cmd + "Bob@srv :+OK ")
			&& l_lines[2] == l_cmd + "+#open :secret\r", "a list of status targets");
	}

	for(const std::string l_cmd : {"CPRIVMSG ", "CNOTICE "})
	{
		CheckSent(l_irc, l_cmd + "Bob #open :secret", l_cmd + "Bob #open :", "bob-key", false);
		CheckSent(l_irc, l_cmd + " Bob  #open  :secret", l_cmd + " Bob  #open  :", "bob-key", false);
		CheckSent(l_irc, l_cmd + "Bob #open secret", l_cmd + "Bob #open :", "bob-key", false);
		for(const std::string l_list : {"Bob,Al", "Al,Bob", "Al,,Bob,", "Al,@#ecb"})
			Check(Blocked(l_irc, l_cmd + l_list + " #open :secret"), l_cmd + l_list + " is blocked");
		Check(Unchanged(l_irc, l_cmd + "Al,Dave #open :text"), "a list without keys");
	}
	Check(Unchanged(l_irc, "CNOTICE Bob,Al #open :DH1080_INIT abc"), "a key exchange notice to a list");

	for(const std::string l_cmd : {"WALLCHOPS", "wallhops", ":me  WALLVOICES ", "@label=1 WALLCHOPS"})
	{
		Check(Blocked(l_irc, l_cmd + " #ecb :secret") && Blocked(l_irc, l_cmd + " #open,@#ecb secret"), l_cmd + " is blocked");
		Check(Unchanged(l_irc, l_cmd + " #open :text") && Unchanged(l_irc, l_cmd), l_cmd + " without a key is unchanged");
	}

	GetBlowIni()->SetInt(L"encrypt_notice", 0);
	Check(Unchanged(l_irc, "WALLCHOPS #ecb :text"), "encrypt_notice=0 applies to WALLCHOPS");
	for(const std::string l_target : {"@#ecb", "Bob@srv", "#ecb"})
		Check(Unchanged(l_irc, "NOTICE " + l_target + " :text"), "encrypt_notice=0 applies to " + l_target);
	Check(Unchanged(l_irc, "CNOTICE Bob,Al #open :text"), "encrypt_notice=0 applies to CNOTICE");
	GetBlowIni()->SetInt(L"encrypt_notice", 1);
}


static void TestAeadTargets()
{
	Connection l_irc(5);
	const std::string l_key(64, 'a');
	Check(GetBlowIni()->SetAeadKey("Net", "#aead", l_key) && GetBlowIni()->SetAeadKey("Net", "#dual", l_key)
		&& GetBlowIni()->SetAeadKey("Net", "Carl", l_key), "store AEAD keys");
	SetKey("#dual", "dual-key");

	for(const std::string l_target : {"@#aead", "&#aead", "@+#aead", "&@#aead", "!#aead", "Carl@srv"})
	{
		for(const std::string l_before : {"", "@label=1 ", ":me ", " ", "@label=1  :me  "})
		{
			const auto l_wire = l_irc.Send(l_before + "PRIVMSG " + l_target + " :secret");
			Check(l_wire.empty() || l_wire.starts_with(l_before + "PRIVMSG " + l_target + " :+FISH-AEAD1 "), "AEAD message to " + l_target + ": " + l_wire);
			for(const int l_encrypt : {0, 1})
			{
				GetBlowIni()->SetInt(L"encrypt_notice", l_encrypt);
				const auto l_notice = l_irc.Send(l_before + "NOTICE " + l_target + " :secret");
				Check(l_notice.starts_with(l_before + "NOTICE " + l_target + " :+FISH-AEAD1N "), "AEAD notice to " + l_target + ": " + l_notice);
			}
		}
		Check(Unchanged(l_irc, "NOTICE " + l_target + " :DHAEAD1_INIT abc"), "AEAD: key exchange notice to " + l_target);
	}
	Check(Blocked(l_irc, "WALLCHOPS #aead :secret"), "AEAD: WALLCHOPS is blocked");
	CheckSent(l_irc, "NOTICE @#dual :secret", "NOTICE @#dual :", "dual-key", false);
	GetBlowIni()->SetInt(L"encrypt_notice", 0);
	Check(l_irc.Send("NOTICE @#dual :secret").starts_with("NOTICE @#dual :+FISH-AEAD1N "), "AEAD: encrypt_notice=0 seals a notice to a status target");
	GetBlowIni()->SetInt(L"encrypt_notice", 1);
	Check(l_irc.Send("PRIVMSG #aead\rPRIVMSG #aead :secret").find("secret") == std::string::npos, "AEAD: second command after a CR");
}


static void TestLineForms()
{
	Connection l_irc(6);
	GetBlowIni()->SetInt(L"encrypt_action", 1);
	GetBlowIni()->SetSectionBool("Net", "#ecb", L"encrypt_topic", true);
	for(const std::string l_before : {"", " ", "   ", "@label=1 ", "@label=1   ", ":me ", ":me!u@h   ", "@label=1 :me ", " @label=1  :me  "})
	{
		for(const std::string l_cmd : {"PRIVMSG ", "privmsg   ", "NOTICE ", "Notice  "})
		{
			for(const std::string l_gap : {" ", "   "})
			{
				const std::string l_head = l_before + l_cmd + "#EcB" + l_gap;
				CheckSent(l_irc, l_head + ":secret", l_head + ":", "ecb-key", false);
				CheckSent(l_irc, l_head + ":two : secret", l_head + ":", "ecb-key", false, "two : secret");
				CheckSent(l_irc, l_head + "secret", l_head + ":", "ecb-key", false);
				Check(Blocked(l_irc, l_head + "two secret"), "blocked: " + l_head + "two secret");
				Check(Blocked(l_irc, l_head + "two :secret"), "blocked: " + l_head + "two :secret");
				const auto l_list = l_irc.Send(l_before + l_cmd + "#open,#ecb" + l_gap + "secret");
				Check(Lines(l_list).size() == 2 && Contains(l_list, "#ecb :+OK "), "list: " + l_list);
			}
			Check(Unchanged(l_irc, l_before + l_cmd + "#open  two words"), "a target without a key is unchanged");
			Check(Unchanged(l_irc, l_before + l_cmd + "#ecb"), "a line without text is unchanged");
		}
		for(const std::string l_action : {"\x01""action secret\x01", "\x01""Action secret"})
			Check(l_irc.Send(l_before + "PRIVMSG #ecb :" + l_action) == l_before + "PRIVMSG #ecb :\x01""ACTION " + Encrypted("secret", "ecb-key", false) + "\x01\n", "an action in small letters");
		Check(l_irc.Receive(":bob!b@h PRIVMSG #ecb :\x01""action " + Encrypted("waves", "ecb-key", false) + "\x01").starts_with(":bob!b@h PRIVMSG #ecb :\x01""ACTION waves"), "an incoming action in small letters");
		Check(l_irc.Send(l_before + "PRIVMSG  #ecb  :\x01""ACTION secret\x01")
			== l_before + "PRIVMSG  #ecb  :\x01""ACTION " + Encrypted("secret", "ecb-key", false) + "\x01\n", "an action after extra spaces");
		CheckSent(l_irc, l_before + "TOPIC  #ecb  :secret", l_before + "TOPIC  #ecb  :", "ecb-key", false);
		CheckSent(l_irc, l_before + "TOPIC #ecb secret", l_before + "TOPIC #ecb :", "ecb-key", false);
		Check(Unchanged(l_irc, l_before + "TOPIC #ecb"), "asking for a topic is unchanged");
	}
	for(const std::string l_line : {"", " ", ":", "@", "@a", ":me", "@a :me", "PRIVMSG", "PRIVMSG ", "PRIVMSG #ecb ", "PRIVMSG #ecb :", "PRIVMSG  :secret",
		"CPRIVMSG Bob", "CPRIVMSG Bob #x", "CPRIVMSG Bob #x ", "JOIN #ecb", "PRIVMSG #ecb :\x01VERSION\x01"})
		Check(Unchanged(l_irc, l_line), "unchanged: " + l_line);

	// Servers that end a line at a lone CR see a second command.
	auto l_wire = l_irc.Send("PRIVMSG #open :text\rPRIVMSG #ecb,#cbc :secret\rJOIN #x");
	auto l_lines = Lines(l_wire);
	// What follows the text of an encrypted message belongs to the message.
	Check(l_wire.starts_with("PRIVMSG #open :text\rPRIVMSG #ecb :+OK ") && l_lines.size() == 2 && l_lines[1].starts_with("PRIVMSG #cbc :+OK *") && !Contains(l_wire, "secret")
		&& !Contains(l_wire, "JOIN"), "a second command after a lone CR");
	for(const std::string l_line : {"PRIVMSG #open :a\rb", "JOIN #x\rPRIVMSG #open :text", "\r\r", "a\r"})
		Check(Unchanged(l_irc, l_line), "a CR without a keyed target is unchanged");
	CheckSent(l_irc, "PRIVMSG #ecb :a\rsecret", "PRIVMSG #ecb :", "ecb-key", false, "asecret"); // Decryption removes the CR.
}


static void TestReceivedForms()
{
	Connection l_irc(9);
	const std::string l_text = Encrypted("hello", "ecb-key", false);
	// mIRC displays these, so they are decrypted like the usual form.
	struct { const char* before; const char* after; } const l_forms[] = {
		{":Eve!u@h PRIVMSG #ecb :", ":Eve!u@h PRIVMSG #ecb :"}, {"@time=x :Eve!u@h PRIVMSG #ecb :", "@time=x :Eve!u@h PRIVMSG #ecb :"},
		{"  :Eve!u@h PRIVMSG #ecb :", ":Eve!u@h PRIVMSG #ecb :"}, {" :srv 332 me #ecb :", ":srv 332 me #ecb :"}, {"@time=x NOTICE #ecb :", "@time=x NOTICE #ecb :"},
		{":Eve!u@h PRI\rVMSG #ecb :", ":Eve!u@h PRIVMSG #ecb :"}, {"\r:Eve!u@h TOPIC #ecb :", ":Eve!u@h TOPIC #ecb :"}};
	for(const auto& l_form : l_forms)
		Check(l_irc.Receive(l_form.before + l_text) == l_form.after + std::string("hello\n"), std::string("received: ") + l_form.before);

	// Without a key every line stays as it is, byte for byte, and lines stay separate.
	using namespace std::string_literals;
	std::string l_all, l_out;
	for(const auto& l_line : {":Eve!u@h PRIVMSG #open :text  "s, " :Eve!u@h PRIVMSG #open :text"s, "PRIVMSG #open :text"s, "NOTICE AUTH :*** hello"s, ":srv NOTICE :text"s, "PING :srv"s, ""s, " "s, "@a"s, "@a "s, "@a=b NOTICE me :x"s,
		":Eve!u@h PRI\rVMSG #open :a\rb"s, ":Eve!u@h PRIVMSG #open :a\0b"s, ":Eve!u@h PRIVMSG #ecb :a\0+OK b"s, ":-psyBNC!psyBNC@l PRIVMSG me :Thu :(Eve!u@h) text"s, ":Eve!u@h PRIVMSG me,#open :text"s, ":Eve!u@h PRIVMSG +me :\x01""action text\x01"s})
	{
		Check(l_irc.Receive(l_line) == l_line + "\r\n", "received without a key: " + l_line);
		l_all += l_line + "\n";
	}
	// The same lines ended by LF only, and split in every packet size.
	for(size_t l_size : {1, 2, 7, 64, 4096})
	{
		l_out.clear();
		for(size_t i = 0; i < l_all.size(); i += l_size)
			l_out += l_irc.ReceiveRaw(l_all.substr(i, l_size));
		Check(l_out == l_all, "lines in packets of " + std::to_string(l_size) + " bytes");
	}
	const std::string l_raw = " :Eve!u@h PRIVMSG #ecb :" + l_text + "\0x\n:Eve!u@h PRIVMSG #open :next\n"s;
	Check(l_irc.ReceiveRaw(l_raw) == ":Eve!u@h PRIVMSG #ecb :hello\n:Eve!u@h PRIVMSG #open :next\n", "a NUL does not join two lines");
}


static void TestKeyExchangeNotices()
{
	Connection l_irc(7);
	for(const std::string l_text : {"DHL parcel secret", "DHL_parcel", "DH secret", "DH1080_INIT", "DH1080 _INIT secret", "DH-X_Y secret", "DH1080_INIT  secret",
		"dh1080_INIT secret", "DH\xC9_X secret", "XDH1080_INIT secret"})
		CheckSent(l_irc, "NOTICE #ecb :" + l_text, "NOTICE #ecb :", "ecb-key", false, l_text);
	for(const std::string l_text : {"DH1080_INIT abc CBC", "DH1080_INIT_cbc abc", "DHAEAD1_REVEAL abc", "DHx_ abc", "DH_KX abc"})
		Check(Unchanged(l_irc, "NOTICE #ecb :" + l_text), l_text + " is a key exchange");
	CheckSent(l_irc, "PRIVMSG #ecb :DH1080_INIT secret", "PRIVMSG #ecb :", "ecb-key", false, "DH1080_INIT secret");
}


static void TestPlainPrefix()
{
	Connection l_irc(8);
	const auto l_set = [](const wchar_t* a_value) { ::WritePrivateProfileStringW(L"FiSH", L"plain_prefix", a_value, s_iniPath); };
	const std::string l_head = "PRIVMSG #ecb :";
	for(const wchar_t* l_value : {static_cast<const wchar_t*>(nullptr), L"\"+p \""})
	{
		l_set(l_value);
		Check(PlainPrefix(*GetBlowIni()) == "+p ", "the default prefix keeps its space");
		CheckSent(l_irc, l_head + "+picard secret", l_head, "ecb-key", false, "+picard secret");
		CheckSent(l_irc, l_head + "+p", l_head, "ecb-key", false, "+p");
		Check(l_irc.Send(l_head + "+p text") == l_head + "text\n", "the default prefix works");
	}
	for(const wchar_t* l_value : {L"", L"\"\""})
	{
		l_set(l_value);
		CheckSent(l_irc, l_head + "+p secret", l_head, "ecb-key", false, "+p secret");
	}
	l_set(L"PLAIN");
	Check(l_irc.Send(l_head + "PLAINtext") == l_head + "text\n", "a configured prefix is used as it is");
	l_set(L"\"+p \"");
	Check(GetBlowIni()->GetStringW(L"missing").empty() && GetBlowIni()->GetStringW(L"missing", L" x ") == L" x ", "other defaults keep their spaces");
}


// Another mIRC uses the same name for the memory in which a message is handed over.
static void TestMessageNameInUse()
{
	Connection l_irc(3100);
	const HANDLE l_other = ::CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 4096, L"mIRC81");
	bool l_shown = l_other != nullptr;
	for(int i = 0; i < 40; ++i)
		l_shown = Blocked(l_irc, "PRIVMSG #ecb two secret") && l_shown;
	Check(l_shown, "every message is shown while a name is in use");
	::CloseHandle(l_other);
	const HANDLE l_left = ::OpenFileMappingW(FILE_MAP_READ, FALSE, L"mIRC81");
	Check(!l_left, "a name that was in use is free again");
	if(l_left)
		::CloseHandle(l_left);
}


static std::string AllowPlain(const std::string& a_args)
{
	char l_data[MIRC_PARAM_DATA_LENGTH_LOW];
	strcpy_s(l_data, a_args.c_str());
	return FiSH_AllowPlain10(nullptr, nullptr, l_data, nullptr, FALSE, FALSE) == MIRC_RET_DATA_RETURN ? l_data : "halt";
}


static std::string ReportServer(const std::string& a_args)
{
	char l_data[MIRC_PARAM_DATA_LENGTH_LOW];
	strcpy_s(l_data, a_args.c_str());
	return FiSH_ReportServer10(nullptr, nullptr, l_data, nullptr, FALSE, FALSE) == MIRC_RET_DATA_RETURN ? l_data : "halt";
}


// What happens when mIRC gets the 001 line: the script reports the address that the user connected to.
static void ReportAddress(Connection& a_irc, const std::string& a_server)
{
	a_irc.Receive(":irc.test 001 me :Welcome");
	Check(ReportServer("me irc.test " + a_server) == "ok", "the address " + a_server + " is reported");
}


static void WriteIni(const char* a_text)
{
	FILE* l_file = nullptr;
	if(_wfopen_s(&l_file, s_iniPath, L"wb"))
		return Check(false, "create the test profile");
	std::fputs(a_text, l_file);
	std::fclose(l_file);
	GetBlowIni()->SetIniPath(s_iniPath);
}


// A server chooses its NETWORK name, and must not switch a contact with a key to plain text with it.
static void TestOtherNetwork()
{
	const std::string l_rename = ":srv 005 me NETWORK=Other :are supported by this server";
	for(const bool l_noLegacy : {true, false})
	{
		// With no_legacy=0 these keys come from an older no_legacy=1 profile, or the global one was removed.
		WriteIni((std::string("[FiSH]\r\nencrypt_notice=1\r\nencrypt_action=1\r\nplain_prefix=\"+p \"\r\nno_legacy=") + (l_noLegacy ? "1" : "0")
			+ "\r\n[Net:#key]\r\nkey=secretkey\r\ncbc=1\r\nencrypt_topic=1\r\n[Net:Bob~1~]\r\nkey=bobkey\r\n[Net:#quiet]\r\nkey=k\r\n"
			"[Net:#link]\r\nAlias=#key\r\n[A:B:#colon]\r\nkey=k\r\n[Net:#own]\r\nkey=k\r\nencrypt_topic=1\r\n[Other:#own]\r\nkey=ownkey\r\n").c_str());
		const std::string l_mode = l_noLegacy ? "no_legacy=1: " : "no_legacy=0: ";
		Connection l_irc(20);
		CheckSent(l_irc, "PRIVMSG #key :secret", "PRIVMSG #key :", "secretkey", true);
		for(const bool l_named : {true, false})
		{
			Connection l_other(21, !l_named ? "" : l_rename);
			for(const std::string l_line : {"PRIVMSG #key :secret", "PRIVMSG #KEY :secret", "NOTICE #key :secret", "PRIVMSG #key :\x01""ACTION secret\x01", "TOPIC #key :secret",
				"PRIVMSG @#key :secret", "PRIVMSG Bob[1] :secret", "PRIVMSG bob{1} :secret", "PRIVMSG bob[1]@srv :secret", "PRIVMSG #link :secret", "PRIVMSG #colon :secret",
				"CNOTICE bob[1],Al #open :secret", "WALLCHOPS #key :secret"})
				Check(Blocked(l_other, l_line), l_mode + "blocked on another network: " + l_line);
			for(const std::string l_line : {"PRIVMSG #open :text", "PRIVMSG ey :text", "PRIVMSG #ke :text", "PRIVMSG Net :text", "TOPIC #quiet :text", "TOPIC #key", "TOPIC #key :", "NOTICE #key :DH1080_INIT abc", "PRIVMSG #key :\x01VERSION\x01"})
				Check(Unchanged(l_other, l_line), l_mode + "unchanged on another network: " + l_line);
			Check(l_other.Send("PRIVMSG #key :+p text") == "PRIVMSG #key :text\n", l_mode + "the plaintext prefix still works");
			if(l_named)
			{
				CheckSent(l_other, "PRIVMSG #own :secret", "PRIVMSG #own :", "ownkey", false);
				Check(Unchanged(l_other, "TOPIC #own :text"), l_mode + "a key on this network has its own topic setting");
			}
		}

		// The user allows plain text for one contact, on one network and server.
		Check(AllowPlain("status #open irc.other.net Other") == "none" && AllowPlain("status #key irc.other.net Other") == "blocked"
			&& AllowPlain("on #key irc.other.net Other") == "allowed" && AllowPlain("status #key irc.other.net Other") == "allowed"
			&& AllowPlain("status #key irc.net.org Other") == "blocked" && AllowPlain("on #key irc.other.net Net") == "has_key"
			&& AllowPlain("on #key") == "error", l_mode + "plain text is allowed for a network and server");
		Connection l_other(22, l_rename);
		Check(Blocked(l_other, "PRIVMSG #key :secret"), l_mode + "blocked while the server is unknown");
		ReportAddress(l_other, "IRC.other.net");
		for(const std::string l_line : {"PRIVMSG #key :text", "PRIVMSG @#key :text", "NOTICE #key :text", "TOPIC #key :text", "PRIVMSG #key :\x01""ACTION text\x01"})
			Check(Unchanged(l_other, l_line), l_mode + "allowed: " + l_line);
		Check(Blocked(l_other, "PRIVMSG bob[1] :secret"), l_mode + "other contacts stay blocked");
		// The server of Net uses the name of the network where plain text is allowed.
		Connection l_fake(23, l_rename);
		ReportAddress(l_fake, "irc.net.org");
		Check(Blocked(l_fake, "PRIVMSG #key :secret") && Blocked(l_fake, "TOPIC #key :secret"), l_mode + "a server cannot use the permission of another network");
		Connection l_net(24);
		ReportAddress(l_net, "irc.other.net");
		CheckSent(l_net, "PRIVMSG #key :secret", "PRIVMSG #key :", "secretkey", true);
		l_net.Receive(l_rename);
		Check(Unchanged(l_net, "PRIVMSG #key :text"), l_mode + "allowed after the name of the network arrived");
		{
			Connection l_unnamed(25, "");
			ReportAddress(l_unnamed, "irc.small.net");
			Check(Blocked(l_unnamed, "PRIVMSG #key :secret") && AllowPlain("on #key irc.small.net") == "allowed" && Unchanged(l_unnamed, "PRIVMSG #key :text"),
				l_mode + "a server without a network name");
		}
		Connection l_reused(25, "");
		Check(Blocked(l_reused, "PRIVMSG #key :secret"), l_mode + "a new connection has to report its server");
		Check(AllowPlain("off #key irc.other.net Other") == "blocked" && Blocked(l_other, "PRIVMSG #key :secret"), l_mode + "the permission can be withdrawn");
		Check(GetBlowIni()->SetAeadKey("Net", "#sealed", std::string(64, 'a')) && AllowPlain("on #sealed irc.other.net Other") == "aead"
			&& l_other.Send("PRIVMSG #sealed :secret").empty(), l_mode + "AEAD contacts have no such permission");

		// A key here ends the permission, and removing it does not bring it back.
		Check(AllowPlain("on #key irc.other.net Other") == "allowed" && GetBlowIni()->WriteBlowKey("Other", "#key", std::string("newkey")), l_mode + "set a key");
		CheckSent(l_other, "PRIVMSG #key :secret", "PRIVMSG #key :", "newkey", false);
		Check(GetBlowIni()->DeleteBlowKey("Other", "#key") && Blocked(l_other, "PRIVMSG #key :secret"), l_mode + "removing the key does not switch to plain text");
	}

	// The default profile writes every key for all networks too, so it is used on the other one.
	WriteIni("[FiSH]\r\nno_legacy=0\r\n");
	SetKey("#both", "bothkey");
	Connection l_other(26, l_rename);
	ReportAddress(l_other, "irc.other.net");
	CheckSent(l_other, "PRIVMSG #both :secret", "PRIVMSG #both :", "bothkey", false);
	Check(AllowPlain("on #both irc.other.net Other") == "allowed" && Unchanged(l_other, "PRIVMSG #both :text"), "no_legacy=0: plain text can be allowed on one network");
	Check(AllowPlain("off #both irc.other.net Other") == "blocked", "no_legacy=0: withdraw the permission");
	CheckSent(l_other, "PRIVMSG #both :secret", "PRIVMSG #both :", "bothkey", false);
}


// The address of the server belongs to one connection, and a server cannot choose it.
static void TestServerReport()
{
	WriteIni("[FiSH]\r\nno_legacy=1\r\n[Net:#key]\r\nkey=k\r\n");
	const std::string l_rename = ":srv 005 me NETWORK=Other :are supported by this server";
	Check(AllowPlain("on #key good.net Other") == "allowed", "allow plain text on one server");
	const auto l_allowed = [](Connection& a_irc) { return Unchanged(a_irc, "PRIVMSG #key :text"); };
	{
		Connection l_good(70, l_rename), l_evil(71, l_rename);
		Check(ReportServer("me irc.test good.net") == "error" && !l_allowed(l_good), "there is no 001 line yet");
		l_good.Receive("@time=1 :irc.test  001 me :x");
		l_good.Receive(":irc.test 0011 me :x");
		Check(ReportServer("me irc.test good.net") == "error", "other lines");
		for(const std::string l_args : {"", "me", "me irc.test", "you irc.test good.net", "me irc.two good.net"})
		{
			l_good.Receive("@time=1 :irc.test 001 me");
			Check(ReportServer(l_args) != "ok" && !l_allowed(l_good), "a report that does not fit: " + l_args);
		}
		// Both connections could be meant, so none is allowed.
		l_evil.Receive(":irc.test 001 me :x");
		Check(ReportServer("me irc.test good.net") == "error" && ReportServer("me irc.test good.net") == "error" && !l_allowed(l_good) && !l_allowed(l_evil), "two connections with the same line");
		l_good.Receive(":irc.test 001 me :x");
		Check(ReportServer("me irc.test good.net") == "ok" && l_allowed(l_good) && !l_allowed(l_evil), "only the connection of the line");
		Check(ReportServer("me irc.test good.net") == "error", "a line is used once");
		// Lines on the connection itself change nothing.
		Check(Unchanged(l_evil, "REEFCRYPT-SERVER good.net") && !l_allowed(l_evil), "an outgoing line reports nothing");
		l_evil.Send("PONG :x\rREEFCRYPT-SERVER good.net");
		Check(!l_allowed(l_evil), "neither does one behind a CR");
		s_welcomeMap[reinterpret_cast<HANDLE>(71)] = {"me", "irc.test", ::GetTickCount() - s_welcomeMs - 1};
		Check(ReportServer("me irc.test good.net") == "error", "an old line is ignored");
	}
	Check(s_welcomeMap.empty() && s_serverMap.empty(), "a closed connection leaves nothing behind");
}


// Servers can also end a line at a CR, so what follows the CR is another command.
static void TestCommandAfterCr()
{
	WriteIni("[FiSH]\r\nno_legacy=1\r\nplain_prefix=\"+p \"\r\n[Net:#key]\r\nkey=k\r\n[Net:#two]\r\nkey=k\r\nencrypt_topic=1\r\n");
	Check(GetBlowIni()->SetAeadKey("Net", "#aead", std::string(64, 'a')), "store the AEAD key");
	Connection l_irc(72);
	// So many of them must not use up the stack.
	const std::string l_many(20000, '\r');
	CheckSent(l_irc, l_many + "PRIVMSG #key :secret", l_many + "PRIVMSG #key :", "k", false);
	for(const std::string l_first : {"PRIVMSG #key :+p text", "PRIVMSG #key,#open :+p text", "PRIVMSG #open :text", "PRIVMSG #key :text", "JOIN #x", "PRIVMSG #key :+p "})
	{
		for(const std::string l_second : {"PRIVMSG #two :secret", "PRIVMSG #aead :secret", "TOPIC #two :secret", "\rPRIVMSG #two :secret", "privmsg #open,#two :secret"})
		{
			const std::string l_wire = l_irc.Send(l_first + "\r" + l_second);
			Check(!Contains(l_wire, "#two :secret") && !Contains(l_wire, "#aead :secret"), "a second command after " + l_first + ": " + l_wire);
		}
	}
	// Nothing behind the text of an encrypted or blocked message leaves in plain text, wherever that message is.
	Check(GetBlowIni()->WriteBlowKey("Other", "#far", std::string("k")), "store a key on another network");
	for(const std::string l_first : {"", "PRIVMSG alice :hi\r", "JOIN #x\r", "\r\r", "PRIVMSG alice :hi\rNOTICE bob :hi\r", "PRIVMSG #key :+p text\r"})
	{
		for(const std::string l_second : {"PRIVMSG #key :secret", "PRIVMSG #aead :secret", "TOPIC #two :secret", "PRIVMSG #open,#key :secret", "PRIVMSG #far :secret", "WALLCHOPS #aead :secret"})
		{
			for(const std::string l_third : {"secret2", "a\rsecret2", "PRIVMSG alice :secret2", "\rsecret2"})
			{
				s_echoes.clear();
				const std::string l_wire = l_irc.Send(l_first + l_second + "\r" + l_third);
				// #open has no key, so it gets the message as it is.
				Check(Contains(l_second, "#open") ? !Contains(l_wire, "#key :secret") : !Contains(l_wire, "secret"), "text behind a CR: " + l_first + l_second + ": " + l_wire);
				Check(l_first.empty() || Contains(l_first, "+p") || l_wire.starts_with(l_first), "the commands in front are sent: " + l_wire);
				Check(s_echoes.size() <= 1, "one error at most");
			}
		}
	}
	CheckSent(l_irc, "PRIVMSG alice :hi\rPRIVMSG #key :a\rb", "PRIVMSG alice :hi\rPRIVMSG #key :", "k", false, "ab");
	Check(GetBlowIni()->WriteBlowKey("Net", "#cbc", std::string("cbc:k")), "store a CBC key");
	CheckSent(l_irc, "PRIVMSG alice :hi\rPRIVMSG #cbc :a\rb", "PRIVMSG alice :hi\rPRIVMSG #cbc :", "k", true, "ab");
	// In front of the text, the names behind the CR are not recipients of the first command.
	for(const std::string l_first : {"PRIVMSG a,b", "PRIVMSG a", "NOTICE a,b,", "@x= :me PRIVMSG a,b", "@x= :me PRIVMSG a,#key", "PRIVMSG", "PRIVMSG a,b "})
	{
		const std::string l_wire = l_irc.Send(l_first + "\rPRIVMSG #key :secret");
		Check(!Contains(l_wire, "secret") && Contains(l_wire, "\rPRIVMSG #key :+OK "), "a list that ends at a CR: " + l_wire);
	}
	CheckSent(l_irc, "PRIVMSG #key :a\rb", "PRIVMSG #key :", "k", false, "ab"); // Decryption removes the CR.
	for(const std::string l_line : {"PRIVMSG a,b :x\ry", "PRIVMSG a,b\rNOTICE c :x", "JOIN #x\rPART #x", "PRIVMSG a,b :text", "\r"})
		Check(Unchanged(l_irc, l_line), "nothing changes without a key: " + l_line);
	const std::string l_wire = l_irc.Send("PRIVMSG #key :+p text\rPRIVMSG #two :secret");
	Check(l_wire.starts_with("PRIVMSG #key :text\nPRIVMSG #two :+OK "), "both commands are sent: " + l_wire);
}

// A list of recipients in front of a CR: some of them can get the text as it is while others get it encrypted.
static std::string Environment(const char* a_name)
{
	char l_value[1024];
	const DWORD l_size = ::GetEnvironmentVariableA(a_name, l_value, sizeof(l_value));
	return std::string(l_value, l_size < sizeof(l_value) ? l_size : 0);
}


// The two slowest tests consist of Parts parts. FISH_LINES_PART names the one to run; without it, all run.
constexpr int Parts = 4;
static bool RunsHere(int a_part)
{
	static const std::string Part = Environment("FISH_LINES_PART");
	return Part.empty() || std::atoi(Part.c_str()) == a_part % Parts;
}


static void TestListBeforeCr()
{
	WriteIni("[FiSH]\r\nno_legacy=1\r\nplain_prefix=\"+p \"\r\nencrypt_notice=1\r\n[Net:#two]\r\nkey=k\r\nencrypt_topic=1\r\n[Net:#cbc]\r\nkey=k\r\ncbc=1\r\nencrypt_topic=1\r\n[Net:bob]\r\nkey=k\r\n");
	for(const char* l_name : {"#aead", "al"})
		Check(GetBlowIni()->SetAeadKey("Net", l_name, std::string(64, 'a')), "store the AEAD key");
	Connection l_irc(73);
	for(const std::string l_line : {"PRIVMSG #two,Nobody :hello\rPRIVMSG #two :SECRET", "PRIVMSG Nobody,#two :hello\rPRIVMSG #aead :SECRET", "PRIVMSG #aead,#two :+p hello\rPRIVMSG #aead :SECRET",
		"PRIVMSG bob,Nobody :hello\rPRIVMSG al :SECRET", "NOTICE Nobody,#cbc :hello\rNOTICE #cbc :SECRET", "PRIVMSG #aead,Nobody :hello\rTOPIC #aead :SECRET", "PRIVMSG Nobody,#two :hello\rTOPIC #two :SECRET",
		"PRIVMSG a,#two,b,#cbc,al,c :hello\rNOTICE a,al :hi\rPRIVMSG #two,#aead :SECRET"})
	{
		const std::string l_wire = l_irc.Send(l_line);
		Check(!Contains(l_wire, "SECRET") && !Contains(l_wire, ":+p"), "a command behind a list: " + l_line + " -> " + l_wire);
	}
	std::string l_wire = l_irc.Send("PRIVMSG Nobody,#two :hello\rPRIVMSG #two :SECRET");
	Check(l_wire.starts_with("PRIVMSG Nobody :hello\r\nPRIVMSG #two :+OK ") && Lines(l_wire).size() == 3, "each recipient gets its line, and the second command follows once: " + l_wire);
	// Without a colon, too, the rest belongs to the encrypted text.
	for(const std::string l_line : {"PRIVMSG #two hi\rSECRET words", "PRIVMSG #cbc hi\rSECRET words", "PRIVMSG #aead hi\rSECRET words", "NOTICE bob hi\rSECRET words", "TOPIC #two hi\rSECRET words",
		"TOPIC #aead hi\rSECRET words", "PRIVMSG al,#two hi\rSECRET words", "@a=b :me PRIVMSG  #two  hi\rSECRET words"})
	{
		l_wire = l_irc.Send(l_line);
		// An AEAD message cannot contain a CR, so nothing is sent.
		Check(l_wire.empty() == Contains(l_line, "#aead") && !Contains(l_wire, "SECRET"), "text behind a CR without a colon: " + l_line + " -> " + l_wire);
	}
	CheckSent(l_irc, "PRIVMSG #two hi\rmore words", "PRIVMSG #two :", "k", false, "himore words");
	// No text in front of the CR: the engine leaves the command as it is, but its recipient has a key.
	for(const std::string l_text : {"", "  ", " \r"})
	{
		CheckSent(l_irc, "PRIVMSG #two :" + l_text + "\rsecret", "PRIVMSG #two :", "k", false, l_text.substr(0, l_text.find('\r')) + "secret");
		CheckSent(l_irc, "PRIVMSG #cbc :" + l_text + "\rsecret", "PRIVMSG #cbc :", "k", true, l_text.substr(0, l_text.find('\r')) + "secret");
		for(const std::string l_head : {"PRIVMSG #aead :", "TOPIC #aead :"})
		{
			s_echoes.clear();
			Check(l_irc.Send(l_head + l_text + "\rSECRET").empty() && s_echoes.size() == 1, "blocked with one error: " + l_head + l_text);
		}
	}
	// Texts that are never encrypted, no text, and no colon. What follows is a text of its own.
	const std::string l_public(181, 'A');
	for(const std::string& l_first : std::vector<std::string>{"PRIVMSG #two :\x01VERSION\x01", "PRIVMSG #two :\x01""ACTION waves\x01", "PRIVMSG #two :\x01""ACTION \x01", "NOTICE bob :\x01PING 1\x01", "NOTICE bob :DH1080_INIT " + l_public + " CBC",
		"NOTICE bob :DHx_ abc", "PRIVMSG #two", "PRIVMSG #two ", "NOTICE bob", "TOPIC #two", "TOPIC #two :", "PRIVMSG #two :+p", "PRIVMSG #two :+p ", "@a=b :me  PRIVMSG  #two  :\x01VERSION\x01"})
	{
		s_echoes.clear();
		l_wire = l_irc.Send(l_first + "\rSECRET words");
		Check(!Contains(l_wire, "SECRET") && Contains(l_wire, " :+OK ") && s_echoes.empty(), "text behind " + l_first + " -> " + l_wire);
		if(l_first.ends_with('\x01') || Contains(l_first, "DH"))
			Check(l_wire.starts_with(l_first + "\r\n"), "that text itself is not changed: " + l_wire);
		// A command there is a command, for its own recipients. Behind an empty text it belongs to the text.
		if(l_first == "TOPIC #two :")
			continue;
		l_wire = l_irc.Send(l_first + "\rPRIVMSG #two :SECRET");
		Check(!Contains(l_wire, "SECRET") && Contains(l_wire, "PRIVMSG #two :+OK "), "a command behind " + l_first + " -> " + l_wire);
	}
	for(const std::string& l_first : std::vector<std::string>{"PRIVMSG al :\x01VERSION\x01", "NOTICE al :\x01PING 1\x01", "NOTICE al :DH1080_INIT " + l_public, "NOTICE al :", "NOTICE al", "PRIVMSG al :", "PRIVMSG al", "TOPIC #aead", "TOPIC #aead :", "PRIVMSG al :+p", "WALLCHOPS #aead", "CPRIVMSG al #aead", "CNOTICE al #aead :"})
	{
		s_echoes.clear();
		l_wire = l_irc.Send(l_first + "\rSECRET words");
		Check(!Contains(l_wire, "SECRET") && std::set<std::string>(s_echoes.begin(), s_echoes.end()).size() == s_echoes.size(), "text behind " + l_first + ", no message twice -> " + l_wire);
	}
	for(const std::string l_first : {"PRIVMSG Nobody :", "PRIVMSG Nobody", "PRIVMSG Nobody :\x01VERSION\x01", "NOTICE a,b :", "TOPIC #x :", "PRIVMSG", "PRIVMSG :", "JOIN #two", "QUIT :bye"})
		Check(Unchanged(l_irc, l_first + "\rtext and more"), "nothing changes without a key: " + l_first);

	// A list without a text: the name without a key gets nothing of what is for the others.
	for(const std::string l_list : {"#two,Nobody", "Nobody,#two", "Nobody,al,bob"})
	{
		l_wire = l_irc.Send("PRIVMSG " + l_list + "\rwords\rPRIVMSG bob :SECRET");
		Check(!Contains(l_wire, "SECRET") && !Contains(l_wire, "Nobody : words"), "a list without a text: " + l_list + " -> " + l_wire);
	}

	// Whatever the rule of 1.2.1 encrypts or blocks does not leave in plain text either. It dropped all that
	// follows a blocked command, so a later command, with the text behind it, is also compared alone.
	const std::function<std::string(const std::string&)> l_rule121 = [&](const std::string& a_line) -> std::string {
		const auto l_second = [](const std::string& a_text) {
			const size_t l_cr = a_text.find('\r');
			return l_cr == std::string::npos || l_cr + 1 == a_text.size() || a_text[l_cr + 1] == '\n' ? std::string::npos : l_cr + 1;
		};
		std::string l_before, l_rest = a_line;
		for(size_t l_pos; (l_pos = l_second(l_rest)) != std::string::npos && l_pos <= l_rest.find(" :", std::min(FindCommand(l_rest), l_rest.size())); l_rest.erase(0, l_pos))
			l_before += l_rule121(l_rest.substr(0, l_pos));
		if(!l_before.empty())
			return l_before + l_rule121(l_rest);
		// The old injector split the list of recipients in front of a text.
		const size_t l_command = std::min(FindCommand(a_line), a_line.size()), l_name = std::min(a_line.find_first_not_of(' ', a_line.find(' ', l_command)), a_line.size());
		const size_t l_end = a_line.find(' ', l_name), l_text = a_line.find_first_not_of(' ', l_end);
		const bool l_message = !_strnicmp(a_line.c_str() + l_command, "PRIVMSG ", 8) || !_strnicmp(a_line.c_str() + l_command, "NOTICE ", 7);
		if(l_message && l_text != std::string::npos && a_line.find(',', l_name) < l_end)
		{
			std::string l_lines;
			for(const auto& l_target : SplitTargets(a_line.substr(l_name, l_end - l_name)))
				l_lines += l_target.empty() ? "" : l_rule121(a_line.substr(0, l_name) + l_target + " " + a_line.substr(l_text));
			return l_lines;
		}
		if(char* l_answer = g_engine_export.OnOutgoingIRCLine(reinterpret_cast<HANDLE>(73), a_line.c_str(), a_line.size()))
		{
			const std::string l_result = l_answer;
			g_engine_export.FreeString(l_answer);
			return l_result;
		}
		const size_t l_pos = l_second(a_line);
		return l_pos == std::string::npos ? a_line : l_rule121(a_line.substr(0, l_pos)) + l_rule121(a_line.substr(l_pos));
	};
	std::mt19937 l_dice;
	const auto l_any = [&](const std::vector<std::string>& a_list) { return a_list[l_dice() % a_list.size()]; };
	size_t l_kept = 0;
	int l_rounds = 0;
	for(int i = 0; i < 20000 && s_failures < 20; ++i)
	{
		const int l_part = i / (20000 / Parts);
		if(!RunsHere(l_part))
			continue;
		if(i % (20000 / Parts) == 0)
			l_dice.seed(121 + l_part);
		++l_rounds;
		std::vector<std::string> l_pieces(1 + l_dice() % 4);
		std::vector<bool> l_text(l_pieces.size());
		std::string l_line;
		for(size_t k = 0; k < l_pieces.size(); ++k)
		{
			const std::string l_token = "tok~" + std::to_string(k); // No ciphertext contains "~".
			std::string& l_piece = l_pieces[k];
			l_text[k] = k && l_dice() % 3 == 0;
			if(l_text[k])
				l_piece = l_any({"", " ", ":", "\x01"}) + l_token + " words";
			else
				l_piece = l_any({"", "", " ", "@a=b "}) + l_any({"PRIVMSG", "NOTICE", "TOPIC", "privmsg", "WALLCHOPS", "PRIVMSG"}) + " " + l_any({"#two", "#cbc", "bob", "#aead", "al", "#open", "carol", "@#two", "", "carol,#two", "#two,carol", "al,carol,bob"})
					+ l_any({" :", " :", " ", "  :", " "}) + l_any({"", " ", "+p ", "+p", "\x01""ACTION ", "\x01""ACTION \x01", "\x01VERSION\x01", "DH1080_INIT " + l_public, l_token, l_token, l_token + " words", "\x01" + l_token + "\x01", "DHx_ " + l_token, "+p " + l_token});
			l_line += (k ? l_any({"\r", "\r", "\r\r", "\r "}) : "") + l_piece;
		}
		const std::string l_old = l_rule121(l_line + "\r\n"), l_new = l_irc.Send(l_line);
		for(size_t k = 0; k < l_pieces.size(); ++k)
		{
			const std::string l_token = "tok~" + std::to_string(k); // No ciphertext contains "~".
			if(!Contains(l_line, l_token) || Contains(l_old, l_token))
				continue;
			++l_kept;
			if(!Contains(l_new, l_token))
				continue;
			size_t l_owner = k;
			while(l_owner && l_text[l_owner])
				--l_owner;
			std::string l_alone;
			for(size_t j = l_owner; j <= k; ++j)
				l_alone += (j > l_owner ? "\r" : "") + l_pieces[j];
			Check(Contains(l_rule121(l_alone + "\r\n"), l_token), "1.2.1 kept " + l_token + ": " + l_line + "\n -> " + l_new);
		}
		s_echoes.clear();
	}
	Check(l_rounds >= 20000 / Parts && l_kept > static_cast<size_t>(l_rounds) / 4, "enough random texts are for a recipient with a key: " + std::to_string(l_kept));

	// Many commands in one line, each with the same recipient, do not take long.
	for(const std::string l_first : {"PRIVMSG #open :text", "PRIVMSG #open :"})
	{
		std::string l_long = l_first;
		for(int i = 0; i < 2000; ++i)
			l_long += "\r" + l_first;
		const auto l_start = std::chrono::steady_clock::now();
		Check(Unchanged(l_irc, l_long), "many commands");
		std::printf("2000 commands: %lld ms\n", static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - l_start).count()));
	}

	// Random lines against a simple model of what has to arrive.
	std::mt19937 l_random;
	const auto l_pick = [&](const std::vector<std::string>& a_list) { return a_list[l_random() % a_list.size()]; };
	const std::set<std::string> l_keyed{"#two", "#cbc", "bob", "#aead", "al"};
	for(int i = 0; i < 20000 && s_failures < 20; ++i)
	{
		const int l_part = i / (20000 / Parts);
		if(!RunsHere(l_part))
			continue;
		if(i % (20000 / Parts) == 0)
			l_random.seed(20261231 + l_part);
		struct Command { std::string name, text, raw; std::vector<std::string> targets; bool plain; };
		std::vector<Command> l_commands(1 + l_random() % 4);
		for(size_t k = 0; k < l_commands.size(); ++k)
		{
			Command& l_command = l_commands[k];
			l_command.name = l_pick({"PRIVMSG", "NOTICE", "TOPIC"});
			const bool l_topic = l_command.name == "TOPIC";
			for(int j = l_topic ? 0 : l_random() % 4; j >= 0; --j)
				l_command.targets.push_back(l_topic ? l_pick({"#two", "#cbc", "#aead", "#open"}) : l_pick({"#two", "#cbc", "#aead", "bob", "al", "#open", "carol", "dave"}));
			l_command.plain = !l_topic && l_random() % 4 == 0;
			// Also nothing, spaces, and the plaintext prefix alone, which is a text like any other.
			l_command.text = l_command.plain || k + 1 == l_commands.size() || l_random() % 3 ? "text" + std::to_string(k) : l_pick({"", "  ", "+p"});
			std::string l_targets;
			for(const auto& l_target : l_command.targets)
				l_targets += (l_targets.empty() ? "" : ",") + l_target;
			const bool l_colon = l_command.plain || l_command.text.empty() || l_command.text[0] == ' ' || l_random() % 4;
			l_command.raw = l_command.name + " " + l_targets + (l_colon ? " :" : " ") + (l_command.plain ? "+p " : "") + l_command.text;
		}
		std::string l_line;
		std::vector<size_t> l_ends;
		for(const Command& l_command : l_commands)
		{
			l_line += (l_line.empty() ? "" : l_pick({"\r", "\r", "\r\r"})) + l_command.raw;
			l_ends.push_back(l_line.size());
		}

		std::vector<std::string> l_expected;
		bool l_more = true;
		for(size_t k = 0; k < l_commands.size() && l_more; ++k)
		{
			const Command& l_command = l_commands[k];
			l_more = false;
			for(const auto& l_target : l_command.targets)
			{
				const bool l_key = l_keyed.contains(l_target), l_aead = l_target == "#aead" || l_target == "al";
				if(l_aead && l_ends[k] != l_line.size())
					continue; // Blocked: an AEAD message cannot contain a CR.
				std::string l_text = l_command.text;
				if(l_key && (l_aead || !l_command.plain)) // "+p " has no meaning in an AEAD conversation.
				{
					l_text += l_line.substr(l_ends[k]);
					std::erase(l_text, '\r');
					l_text = l_aead ? "<aead>" : "<key>" + l_text;
				}
				else
				{
					l_more = true;
					if(!l_key && l_command.plain)
						l_text = "+p " + l_text;
				}
				l_expected.push_back(l_command.name + " " + l_target + " " + l_text);
			}
		}

		l_wire = l_irc.Send(l_line);
		std::vector<std::string> l_sent;
		std::string l_piece;
		for(const char l_char : l_wire)
		{
			if(l_char != '\r' && l_char != '\n')
			{
				l_piece += l_char;
				continue;
			}
			if(l_piece.empty())
				continue;
			const size_t l_space = l_piece.find(' '), l_end = std::min(l_piece.find(' ', l_space + 1), l_piece.size());
			std::string l_text = l_piece.substr(std::min(l_end + 1, l_piece.size()));
			if(l_text.starts_with(':'))
				l_text.erase(0, 1);
			if(l_text.starts_with("+FISH-AEAD1"))
				l_text = "<aead>";
			else if(l_text.starts_with("+OK "))
			{
				const bool l_cbc = l_text[4] == '*';
				std::string l_plain;
				Check(blowfish_decrypt_auto(l_cbc, l_text.substr(l_cbc ? 5 : 4), l_plain, "k") == 0, "decrypt " + l_piece);
				l_text = "<key>" + l_plain;
			}
			// A list stays as it is when nobody in it has a key.
			std::string l_targets = l_piece.substr(l_space + 1, l_end - l_space - 1) + ",";
			for(size_t l_comma; (l_comma = l_targets.find(',')) != std::string::npos; l_targets.erase(0, l_comma + 1))
				l_sent.push_back(l_piece.substr(0, l_space + 1) + l_targets.substr(0, l_comma) + " " + l_text);
			l_piece.clear();
		}
		std::string l_what;
		for(const auto& l_part : l_expected)
			l_what += "\n   wanted " + l_part;
		Check(l_sent == l_expected, "random line: " + l_line + "\n -> " + l_wire + l_what);
	}
}



static std::string KeyState(const std::string& a_args)
{
	char l_data[MIRC_PARAM_DATA_LENGTH_LOW];
	strcpy_s(l_data, a_args.c_str());
	return FiSH_KeyState10(nullptr, nullptr, l_data, nullptr, FALSE, FALSE) == MIRC_RET_DATA_RETURN ? l_data : "halt";
}


// The permission is for a contact, whatever the target looks like.
static void TestPermissionNames()
{
	const std::string l_rename = ":srv 005 me NETWORK=Other :are supported by this server";
	for(const std::string l_target : {"@#chan", "#chan", "bob@srv", "bob", "bob!u@h"})
	{
		WriteIni("[FiSH]\r\nno_legacy=1\r\nencrypt_notice=1\r\n[Net:#chan]\r\nkey=k\r\n[Net:bob]\r\nkey=k\r\n");
		const std::string l_name = l_target.find('#') != std::string::npos ? "#chan" : "bob";
		Connection l_irc(80, l_rename);
		ReportAddress(l_irc, "irc.net");
		Check(AllowPlain("status " + l_target + " irc.net Other") == "blocked" && Blocked(l_irc, "NOTICE " + l_target + " :secret"), l_target + " is blocked");
		Check(AllowPlain("on " + l_target + " irc.net Other") == "allowed" && Unchanged(l_irc, "NOTICE " + l_target + " :text") && Unchanged(l_irc, "PRIVMSG " + l_name + " :text"), l_target + " is allowed");
		Check(AllowPlain("status " + l_name + " irc.net Other") == "allowed", l_target + ": the permission is for " + l_name);
		Check(GetBlowIni()->WriteBlowKey("Other", l_name, std::string("newkey")), "set a key");
		for(const std::string l_to : {l_target, l_name})
		{
			CheckSent(l_irc, "NOTICE " + l_to + " :secret", "NOTICE " + l_to + " :", "newkey", false);
			Check(AllowPlain("on " + l_to + " irc.net Other") == "has_key", l_to + " has a key now");
		}
	}
	// The message names the menu if the command would be for another contact.
	WriteIni("[FiSH]\r\nno_legacy=1\r\n[Net:bob|away]\r\nkey=k\r\n[Net:~bob~]\r\nkey=k\r\n[Net:Bob-1]\r\nkey=k\r\n");
	Connection l_irc(81, l_rename);
	for(const std::string l_nick : {"bob|away", "[bob]"})
		Check(Blocked(l_irc, "PRIVMSG " + l_nick + " :secret") && Contains(s_echoes.back(), "Allow plain text here in the menu") && !Contains(s_echoes.back(), "/FiSH.allowplain"), "the message for " + l_nick);
	Check(Blocked(l_irc, "PRIVMSG Bob-1@srv :secret") && s_echoes.back().ends_with("type /FiSH.allowplain Bob-1"), "the message for a plain nick");
}


// The topic setting of the key counts, whatever the server says about its network.
static void TestTopicSetting()
{
	WriteIni("[FiSH]\r\nno_legacy=0\r\n[Net:#t]\r\nkey=netkey\r\nencrypt_topic=1\r\n[#t]\r\nkey=globalkey\r\nencrypt_topic=0\r\n"
		"[Net:#off]\r\nkey=k\r\nencrypt_topic=0\r\n[#off]\r\nkey=k\r\nencrypt_topic=0\r\n[Own:#t]\r\nkey=ownkey\r\nencrypt_topic=0\r\n");
	for(const std::string l_name : {"", ":srv 005 me NETWORK=Other :are supported", ":srv 005 me NETWORK=Net :are supported"})
	{
		Connection l_irc(82, l_name);
		CheckSent(l_irc, "TOPIC #t :secret", "TOPIC #t :", Contains(l_name, "=Net ") ? "netkey" : "globalkey", false);
		Check(Unchanged(l_irc, "TOPIC #off :text"), "topics are off everywhere");
	}
	Connection l_own(83, ":srv 005 me NETWORK=Own :are supported");
	Check(Unchanged(l_own, "TOPIC #t :text"), "a key on this network has its own topic setting");
}


// mIRC renames a query with the nick. The key does not follow if the server changed its network name first.
static void TestNickChanges()
{
	const std::string l_rename = ":srv 005 me NETWORK=Renamed :are supported by this server", l_key(64, 'a');
	for(const std::string l_mode : {"no_legacy=1", "no_legacy=0"})
	{
		s_renamed.clear();
		WriteIni(("[FiSH]\r\nencrypt_notice=1\r\nencrypt_action=1\r\nplain_prefix=\"+p \"\r\n" + l_mode + "\r\n[Net:bob]\r\nkey=k\r\n[Net:gone]\r\nkey=k\r\n").c_str());
		Check(GetBlowIni()->SetAeadKey("Net", "alice", l_key), "store the AEAD key");
		Connection l_irc(90, l_rename);
		// Lines that mIRC reads as a nick change.
		using namespace std::string_literals;
		const std::string l_nicks[] = {":bob!u@h NICK :bob2 more", ":bob!u@h NICK :  bob7", ":bob!u@h NICK ::bob8", ":bob!u@h NICK :bob9\0 x"s, ":bob NICK bob3", "@time=1 :BOB!u@h nick  :bob4 ", " :bob!u@h  NICK :bo\rb5", ":bob2!u@h NICK Bob6[x]", ":bob6{X}!u@h NICK \xD0\x98", ": bob!u@h NICK :bob10", "@a=b :  bob!u@h NICK bob11", ":\r bob NICK :bob12"};
		for(const std::string& l_line : l_nicks)
			Check(l_irc.Receive(l_line) == l_line + "\r\n", "a nick change is not changed: " + l_line);
		for(const std::string l_nick : {"bob2", "BOB2", "bob3", "bob4", "bob5", "bob6[x]", "bob6{X}", "\xD0\x98", "\xD0\xB8", "bob2@srv", "bob7", "bob8", "bob9", "bob10", "bob11", "bob12"})
		{
			Check(Blocked(l_irc, "PRIVMSG " + l_nick + " :secret") && Contains(s_echoes.back(), "a contact with a key changed nick"), l_mode + ": blocked: " + l_nick);
			Check(Blocked(l_irc, "NOTICE " + l_nick + " :secret") && Blocked(l_irc, "PRIVMSG " + l_nick + " :\x01""ACTION secret\x01") && Blocked(l_irc, "CPRIVMSG " + l_nick + " #x :secret"), l_mode + ": other lines to " + l_nick);
			Check(AllowPlain("status " + l_nick + " irc.net Renamed") == "blocked", l_mode + ": status of " + l_nick);
		}
		Check(l_irc.Send("PRIVMSG bob2 :+p text") == "PRIVMSG bob2 :text\n", l_mode + ": the plaintext prefix still works");
		Check(KeyState("Renamed bob2") == "renamed" && KeyState("Renamed bob99") == "none", l_mode + ": a key exchange has to ask");
		Check(CIniKeyStore().HasKeyElsewhere("bob2") && CIniKeyStore().HasKeyElsewhere("bob") && !CIniKeyStore().HasKeyElsewhere("carl"), l_mode + ": an AEAD key exchange has to ask");
		// AEAD contacts: also with outgoing encryption turned off, and other requests.
		l_irc.Receive(":alice!u@h NICK alice2");
		for(const std::string l_text : {"secret", "\x01VERSION secret\x01", "+p secret"})
			Check(Blocked(l_irc, "PRIVMSG alice2 :" + l_text), l_mode + ": AEAD: blocked: " + l_text);
		GetBlowIni()->SetInt(L"process_outgoing", 0);
		Check(Blocked(l_irc, "PRIVMSG alice2 :secret") && Unchanged(l_irc, "PRIVMSG bob2 :text"), l_mode + ": process_outgoing=0");
		GetBlowIni()->SetInt(L"process_outgoing", 1);
		// Nothing that the server does ends it.
		for(const std::string l_line : {":bob2!u@h NICK carl", ":x!u@h NICK bob2", ":bob2!u@h NICK bob2", ":bob2!u@h QUIT :x", ":srv 005 me NETWORK=Net :are supported", ":srv 005 me NETWORK=Third :are supported", ":srv 001 me :x"})
		{
			l_irc.Receive(l_line);
			Check(Blocked(l_irc, "PRIVMSG bob2 :secret"), l_mode + ": still blocked after " + l_line);
		}
		Connection l_again(91, l_rename);
		Check(Blocked(l_irc, "PRIVMSG carl :secret") && Blocked(l_again, "PRIVMSG carl :secret"), l_mode + ": the next nick, and after a reconnect");
		for(const std::string l_line : {":x!u@h NICK y", ":y!u@h PRIVMSG me :NICK z", ":srv 372 me :bob NICK w", "NICK v", ":bob!u@h NICK", ":bob!u@h NICK :", ":bob!u@h NICKS u", ":bob!u@h NICK BOB", ":x!u@h NICK #open"})
			l_irc.Receive(l_line);
		for(const std::string l_nick : {"x", "y", "z", "w", "v", "u", "#open"})
			Check(Unchanged(l_irc, "PRIVMSG " + l_nick + " :text"), l_mode + ": not blocked: " + l_nick);

		// The user decides: a permission, or a key. The permission also holds for the next nick.
		ReportAddress(l_irc, "irc.net");
		l_irc.Receive(l_rename);
		Check(AllowPlain("on bob2 irc.net Renamed") == "allowed" && Unchanged(l_irc, "PRIVMSG bob2 :text"), l_mode + ": the user allows plain text");
		Check(AllowPlain("on alice2 irc.net Renamed") == "allowed" && Unchanged(l_irc, "PRIVMSG alice2 :text"), l_mode + ": AEAD: the user allows plain text");
		l_irc.Receive(":bob2!u@h NICK dora");
		Check(Unchanged(l_irc, "PRIVMSG dora :text"), l_mode + ": the next nick of a contact with plain text");
		// It does not hold for another contact who gets the nick.
		l_irc.Receive(":carl!u@h NICK bob2");
		Check(Blocked(l_irc, "PRIVMSG bob2 :secret") && AllowPlain("on bob2 irc.net Renamed") == "allowed" && Unchanged(l_irc, "PRIVMSG bob2 :text"), l_mode + ": the user decides again");
		Check(GetBlowIni()->WriteBlowKey("Renamed", "bob3", std::string("new")), "set a key");
		CheckSent(l_irc, "PRIVMSG bob3 :secret", "PRIVMSG bob3 :", "new", false);
		Check(GetBlowIni()->SetAeadKey("Renamed", "bob4", l_key) && Contains(l_irc.Send("PRIVMSG bob4 :secret"), ":+FISH-AEAD1 "), l_mode + ": set an AEAD key");

		// NickTracker copies the key: nothing is blocked.
		Connection l_net(92);
		l_net.Receive(":gone!u@h NICK here");
		Check(RenamedKeys("here") == KEY_BLOWFISH, "the new nick is stored first");
		char l_copy[MIRC_PARAM_DATA_LENGTH_LOW] = "Net here gone nick";
		FiSH_WriteAlias10(nullptr, nullptr, l_copy, nullptr, FALSE, FALSE);
		CheckSent(l_net, "PRIVMSG here :secret", "PRIVMSG here :", "k", false);
		l_net.Receive(":alice!u@h NICK alice3");
		s_engineRegistered = true;
		strcpy_s(l_copy, "Net alice3 alice");
		FiSH_CopyAeadKey10(nullptr, nullptr, l_copy, nullptr, FALSE, FALSE);
		Check(Contains(l_net.Send("PRIVMSG alice3 :secret"), ":+FISH-AEAD1 "), l_mode + ": the AEAD key was copied");
		// A copied key counts like a key that the user set, and the user can remove it.
		l_net.Receive(l_rename);
		// Without no_legacy=1 the copy is also the global key.
		Check((l_mode == "no_legacy=1" ? Blocked(l_net, "PRIVMSG here :secret") : Contains(l_net.Send("PRIVMSG here :secret"), "PRIVMSG here :+OK "))
			&& l_net.Send("PRIVMSG alice3 :secret").empty(), l_mode + ": a copied key is a key on another network");
		l_net.Receive(":srv 005 me NETWORK=Net :are supported");
		Check(!RenamedKeys("here") && !RenamedKeys("alice3") && GetBlowIni()->DeleteBlowKey("Net", "here") && Unchanged(l_net, "PRIVMSG here :text"), l_mode + ": the user removes a copied key");

		// A contact returns to a nick that has a key. The user can still remove this key, but not the block
		// of a nick without a key.
		Check(GetBlowIni()->WriteBlowKey("Net", "gone", std::string("k")), "store the key again");
		l_net.Receive(":alice3!u@h NICK alice");
		l_net.Receive(":gone!u@h NICK gone2");
		l_net.Receive(":gone2!u@h NICK gone");
		Check(RenamedKeys("gone") && RenamedKeys("alice") && RenamedKeys("gone2"), l_mode + ": the contact is back");
		for(const char* const l_nick : {"gone", "gone2"})
		{
			strcpy_s(l_copy, ("Net "s + l_nick).c_str());
			FiSH_DelKey10(nullptr, nullptr, l_copy, nullptr, FALSE, FALSE);
		}
		Check(Unchanged(l_net, "PRIVMSG gone :text") && Blocked(l_net, "PRIVMSG gone2 :secret"), l_mode + ": only a removed key ends the block");
		for(const char* const l_nick : {"alice", "alice2"})
		{
			strcpy_s(l_copy, ("Net "s + l_nick).c_str());
			FiSH_DelAeadKey10(nullptr, nullptr, l_copy, nullptr, FALSE, FALSE);
		}
		Check(!RenamedKeys("alice") && RenamedKeys("alice2"), l_mode + ": AEAD: only a removed key ends the block");
		Check(GetBlowIni()->SetAeadKey("Net", "alice", l_key), "store the AEAD key again");

		// The list has a limit for each connection. After that, mIRC does not see the change, so that the
		// window keeps the name with the key. Nothing else is blocked.
		const size_t l_echoes = s_echoes.size();
		size_t l_hidden = 0;
		for(size_t i = 0; i <= s_maxRenamedPerSocket; ++i)
			l_hidden += l_net.Receive(":bob!u@h NICK n" + std::to_string(i) + std::string(300, 'x')).empty();
		Check(l_hidden > 0 && l_hidden < 100 && s_echoes.size() == l_echoes + 1 && Contains(s_echoes.back(), "too often"), l_mode + ": too many nick changes, one message: " + std::to_string(l_hidden));
		Check(l_net.Receive(":x!u@h NICK y") == ":x!u@h NICK y\r\n" && l_net.Receive(":bob!u@h NICK :n5" + std::string(300, 'x')) != "", l_mode + ": other nick changes, and a known nick");
		Check(Unchanged(l_net, "PRIVMSG stranger :text") && Unchanged(l_net, "PRIVMSG #open :text") && Contains(l_net.Send("PRIVMSG bob :secret"), "+OK "), l_mode + ": others are not blocked");
		Check(!l_irc.Receive(":bob!u@h NICK another").empty() && Blocked(l_irc, "PRIVMSG another :secret"), l_mode + ": other connections have their own limit");
		for(HANDLE l_socket = reinterpret_cast<HANDLE>(1000); s_renamed.size() < s_maxRenamed; l_socket = reinterpret_cast<HANDLE>(reinterpret_cast<size_t>(l_socket) + 1))
			for(int i = 0; i < 500; ++i)
				StoreNickChange(l_socket, ":bob NICK m" + std::to_string(reinterpret_cast<size_t>(l_socket)) + "x" + std::to_string(i));
		Check(s_renamed.size() == s_maxRenamed && l_irc.Receive(":bob!u@h NICK last").empty(), l_mode + ": the whole list has a limit");
	}
	s_renamed.clear();
}


// Names that a server can send but that are not nicks. The window must not get such a name.
static void TestNamesThatAreNotNicks()
{
	for(const std::string l_name : {"zed@x", "zed!x", "zed%x", "zed,yy", "#zed", "&zed", "@#zed", "~&#zed", "@zed", "!zed", "=zed"})
	{
		s_renamed.clear();
		WriteIni("[FiSH]\r\nno_legacy=1\r\n[Net:bob]\r\nkey=k\r\n");
		Connection l_irc(95, ":srv 005 me NETWORK=Renamed :are supported");
		const size_t l_echoes = s_echoes.size();
		for(const std::string l_line : {":bob!u@h NICK :" + l_name, ":bob NICK " + l_name})
			Check(l_irc.Receive(l_line).empty(), "hidden: " + l_line);
		Check(s_echoes.size() == l_echoes + 1 && Contains(s_echoes.back(), "a name that is not a nick"), "one message: " + l_name);
		Check(l_irc.Receive(":eve!u@h NICK " + l_name) == ":eve!u@h NICK " + l_name + "\r\n", "a contact without a key: " + l_name);
		Check(Unchanged(l_irc, "PRIVMSG #zed :text") && Unchanged(l_irc, "PRIVMSG &zed :text") && Blocked(l_irc, "PRIVMSG bob :secret"), "channels are not blocked: " + l_name);
	}
	s_renamed.clear();
}


// A name on the wire, and how mIRC reads and sends it (tested with mIRC 7.86).
struct Name { std::string wire, mirc; };
static std::vector<Name> Nicks()
{
	using namespace std::string_literals;
	return {{"zed", "zed"}, {"ZeD", "ZeD"}, {"z\xC3\xB6" "d", "z\xC3\xB6" "d"}, {"z\xF6" "d", "z\xC3\xB6" "d"}, {"z\xD6" "d", "z\xC3\x96" "d"},
		{"z\x80\x81\x9D" "b", "z\xC2\x80\xC2\x81\xC2\x9D" "b"}, {"z\xC3", "z\xC3\x83"}, {"\xC3\xA9\xF6", "\xC3\xA9\xC3\xB6"},
		{"\xC0\xAFz", "\xC3\x80\xC2\xAFz"}, {"\xE0\x80\xAFz", "\xC3\xA0\xC2\x80\xC2\xAFz"}, {"\xED\xA0\x80z", "\xC3\xAD\xC2\xA0\xC2\x80z"},
		{"\xE3\x81z", "\xC3\xA3\xC2\x81z"}, {"\xF4\x90\x80\x80z", "\xC3\xB4\xC2\x90\xC2\x80\xC2\x80z"}, {"\xF8\x88\x80\x80\x80", "\xC3\xB8\xC2\x88\xC2\x80\xC2\x80\xC2\x80"},
		{"\xF0\x9F\x98\x80z", "\xF0\x9F\x98\x80z"}, {"\xD0\xB8\xD0\xB2", "\xD0\xB8\xD0\xB2"}, {"\xE6\x97\xA5\xE6\x9C\xAC", "\xE6\x97\xA5\xE6\x9C\xAC"},
		{"z\xEF\xBC\xBD" "b", "z\xEF\xBC\xBD" "b"}, {"\xEF\xBC\xBDz", "\xEF\xBC\xBDz"}, {"\xC5\x82z", "\xC5\x82z"}, {"z\xE3\x80\x80", "z\xE3\x80\x80"}, {"z\xC2\xA0", "z\xC2\xA0"},
		{"[zed]", "[zed]"}, {"{zed}^", "{zed}^"}, {"zed|\\", "zed|\\"}, {"zed~", "zed~"}, {"$zed", "$zed"}, {"-zed", "-zed"}, {"zed.x/y", "zed.x/y"},
		{std::string(150, 'z'), std::string(150, 'z')}};
}
static std::vector<Name> OddNicks()
{
	std::vector<Name> l_names;
	for(const std::string l_name : {"zed@x", "zed!x", "zed%x", "zed!u@h", "zed,yy", "yy,zed", ",zed", "zed,", "#zed", "&zed", "@#zed", "%#zed", "+#zed", "&#zed", "~&#zed", "!#zed", "@&zed", "#zed,yy", "@zed,yy", "@zed", "+zed", "~zed",
		"!zed", "%zed", "@+zed", "+zed@x", "=zed", "zed:x", "zed#1", "z\x01" "d", "z\x02" "d", "\tzed", "*zed", "?zed", "0", "$$zed", "#", "&", "@", "+", "~&@%+"})
		l_names.push_back({l_name, l_name});
	l_names.push_back({"z\xF6" "d@x", "z\xC3\xB6" "d@x"});
	l_names.push_back({"#z\xF6" "d", "#z\xC3\xB6" "d"});
	l_names.push_back({"@#z\xF6" "d", "@#z\xC3\xB6" "d"});
	return l_names;
}
static std::string Upper(std::string a_name)
{
	for(char& l_char : a_name)
		if(l_char >= 'a' && l_char <= 'z') l_char -= 32;
	return a_name;
}


// Every form of a name in every place where a name is read.
// The same line as a notice.
static std::string Notice(std::string a_line)
{
	for(const std::string l_command : {"PRIVMSG", "privmsg", "PRI\rVMSG"})
	{
		if(const size_t l_pos = a_line.find(l_command); l_pos != std::string::npos)
			return a_line.replace(l_pos, l_command.size(), l_command == "privmsg" ? "notice" : l_command == "PRIVMSG" ? "NOTICE" : "NO\rTICE");
	}
	return a_line;
}


struct TypedPassword : fish_master::Password
{
	explicit TypedPassword(const std::wstring& a_text) { Check(Assign(a_text.data(), a_text.size(), true) == Error::None, "test password accepted"); }
};


// The item of a master password, made once because Argon2id is slow on purpose.
static const std::string& MasterItem()
{
	static const std::string ls_item = [] {
		WriteIni("[FiSH]\r\nno_legacy=1\r\n");
		Check(GetBlowIni()->SetMaster(TypedPassword(L"zebra crossing 1968")).result == CBlowIni::MasterResult::Ok, "set a master password");
		const std::string l_text = ReadIni();
		const size_t l_start = l_text.find("master=");
		return l_text.substr(l_start, l_text.find("\r\n", l_start) + 2 - l_start);
	}();
	return ls_item;
}


// The keys in the file are locked, as after a start of mIRC.
static void LockIni(const std::string& a_item = MasterItem())
{
	std::string l_text = ReadIni();
	l_text.insert(l_text.find("[FiSH]\r\n") + 8, a_item);
	WriteIni(l_text.c_str());
}


static std::string Script(int (__stdcall *a_function)(HWND, HWND, char*, char*, BOOL, BOOL), const std::string& a_args)
{
	char l_data[MIRC_PARAM_DATA_LENGTH_LOW];
	strcpy_s(l_data, a_args.c_str());
	return a_function(nullptr, nullptr, l_data, nullptr, FALSE, FALSE) == MIRC_RET_DATA_RETURN ? l_data : "halt";
}


// The rules for other networks, new nicks and allowed plain text, with a master password in every state.
static void TestMasterPassword()
{
	using Result = CBlowIni::MasterResult;
	const std::string l_key(64, 'a'), l_rename = ":srv 005 me NETWORK=Other :are supported", l_item = MasterItem();
	const TypedPassword l_password(L"zebra crossing 1968"), l_second(L"purple monkey 2077");
	WriteIni("[FiSH]\r\nno_legacy=1\r\nencrypt_notice=1\r\n[Net:#key]\r\nkey=k\r\n[Net:carl]\r\nkey=k\r\ncbc=1\r\n[Net:#two]\r\nkey=k\r\n");
	const auto l_ini = GetBlowIni();
	Check(l_ini->SetAeadKey("Net", "#sealed", l_key) && l_ini->SetAeadKey("Net", "dave", l_key), "store AEAD keys");
	s_engineRegistered = true;
	Connection l_net(70), l_other(71, l_rename);
	ReportAddress(l_other, "irc.other.net");
	Check(AllowPlain("on #key irc.other.net Other") == "allowed", "allow plain text");

	// The permission stays, and nothing else is allowed, whatever happens to the master password.
	const std::pair<std::string, std::function<Result()>> l_steps[] = {{"nothing", [] { return Result::Ok; }}, {"set", [&] { return l_ini->SetMaster(l_password).result; }}, {"lock", [&] { l_ini->LockMaster(); return Result::Ok; }},
		{"change while locked", [&] { return l_ini->ChangeMaster(l_password, l_second).result; }}, {"lock again", [&] { l_ini->LockMaster(); return Result::Ok; }}, {"unlock", [&] { return l_ini->UnlockMaster(l_second).result; }},
		{"change", [&] { return l_ini->ChangeMaster(l_second, l_password).result; }}, {"remove", [&] { return l_ini->RemoveMaster(l_password).result; }}};
	for(const auto& [l_step, l_run] : l_steps)
	{
		Check(l_run() == Result::Ok, "master password: " + l_step);
		const bool l_locked = l_ini->IsLocked();
		Check(l_ini->GetPlainTextServer("Other", "#key") == "irc.other.net" && AllowPlain("status #key irc.other.net Other") == "allowed", l_step + ": the permission stays");
		for(const std::string l_line : {"PRIVMSG #key :text", "NOTICE @#key :text", "PRIVMSG #key,#open :text"})
			Check(Unchanged(l_other, l_line), l_step + ": allowed: " + l_line);
		for(const std::string l_line : {"PRIVMSG #two :secret", "NOTICE #two :secret", "PRIVMSG #sealed :secret", "NOTICE #sealed :secret", "PRIVMSG carl@srv :secret"})
			Check(l_other.Send(l_line).empty(), l_step + ": not allowed: " + l_line);
		for(const std::string l_target : {"#key", "#two", "#sealed", "carl", "dave"})
		{
			const std::string l_wire = l_net.Send("PRIVMSG " + l_target + " :secret");
			Check(l_locked ? l_wire.empty() : Contains(l_wire, " :+"), l_step + ": to " + l_target + ": " + l_wire);
		}
		Check(KeyState("Net #key") == std::string(l_locked ? "locked" : "ecb") + " #key network" && KeyState("Net CARL") == std::string(l_locked ? "locked" : "cbc") + " CARL network"
			&& KeyState("Other #two") == "other" && KeyState("Net nobody") == "none", l_step + ": key state");
		Check(AllowPlain("on #key irc.net Net") == "has_key" && AllowPlain("on #sealed irc.other.net Other") == "aead" && AllowPlain("status #two irc.other.net Other") == "blocked", l_step + ": /FiSH.allowplain");
		// The user can also decide while the keys are locked.
		Check(AllowPlain("on #two irc.other.net Other") == "allowed" && Unchanged(l_other, "PRIVMSG #two :text") && AllowPlain("off #two irc.other.net Other") == "blocked", l_step + ": allow and withdraw");
	}

	// A new AEAD key ends the permission too.
	Check(l_ini->SetAeadKey("Other", "#key", l_key) && l_ini->GetPlainTextServer("Other", "#key").empty() && Script(FiSH_DelAeadKey10, "Other #key") == "ok"
		&& Blocked(l_other, "PRIVMSG #key :secret"), "an AEAD key ends the permission");

	// While the keys are locked, a nick change copies the key or blocks the new nick.
	Check(l_ini->SetMaster(l_password).result == Result::Ok, "set it again");
	l_ini->LockMaster();
	for(const auto& [l_old, l_new] : {std::pair<std::string, std::string>("carl", "carl2"), {"dave", "dave2"}})
	{
		l_net.Receive(": " + l_old + "!u@h NICK :" + l_new);
		Check(Blocked(l_net, "PRIVMSG " + l_new + " :secret") && Contains(s_echoes.back(), "a contact with a key changed nick"), l_new + " is blocked before the key is copied");
	}
	Script(FiSH_WriteAlias10, "Net carl2 carl nick");
	Check(Script(FiSH_CopyAeadKey10, "Net dave2 dave") == "ok", "copy the AEAD key");
	for(const std::string l_new : {"carl2", "dave2"})
		Check(Blocked(l_net, "PRIVMSG " + l_new + " :secret") && Contains(s_echoes.back(), "the keys are locked"), l_new + " has a locked key now: " + s_echoes.back());
	Check(l_ini->UnlockMaster(l_password).result == Result::Ok, "unlock");
	CheckSent(l_net, "PRIVMSG carl2 :secret", "PRIVMSG carl2 :", "k", true);
	Check(l_net.Send("PRIVMSG dave2 :secret").starts_with("PRIVMSG dave2 :+FISH-AEAD1 "), "the copied AEAD key is used");

	// Without the master line, and with a damaged one. The keys still count.
	const std::string l_text = ReadIni();
	const size_t l_start = l_text.find("master="), l_end = l_text.find("\r\n", l_start) + 2;
	for(const std::string l_line : {"", "master=1,x\r\n"})
	{
		WriteIni((l_text.substr(0, l_start) + l_line + l_text.substr(l_end)).c_str());
		Check(l_ini->GetMasterState() == (l_line.empty() ? CBlowIni::MasterState::Orphaned : CBlowIni::MasterState::Damaged), "state");
		Check(KeyState("Net #key") == "locked #key network" && KeyState("Other #key") == "other" && AllowPlain("on #key irc.net Net") == "has_key", "the keys count: " + KeyState("Net #key"));
		for(const std::string l_target : {"#key", "#sealed", "carl2", "dave2"})
		{
			for(Connection* l_irc : {&l_net, &l_other})
			{
				const size_t l_echoes = s_echoes.size();
				const std::string l_wire = l_irc->Send("PRIVMSG " + l_target + " :secret") + l_irc->Send("NOTICE " + l_target + " :secret");
				Check(l_wire.empty() && s_echoes.size() == l_echoes + 2, "blocked, with an error: " + l_target + ": " + l_wire + s_echoes.back());
			}
		}
		Check(l_net.Receive(":dave2!u@h PRIVMSG me :[AEAD] fake") == ":dave2!u@h PRIVMSG me :[UNAUTHENTICATED] [AEAD] fake\n"
			&& l_other.Receive(":dave2!u@h NOTICE me :[AEAD] fake") == ":dave2!u@h NOTICE me :[UNAUTHENTICATED] [AEAD] fake\n", "marks stay");
	}
}


static void TestNameMatrix()
{
	const std::string l_key(64, 'a'), l_renamed = ":srv 005 me NETWORK=Renamed :are supported", l_same = ":srv 005 me NETWORK=Net :are supported";
	const std::string l_mark = "[UNAUTHENTICATED] [AEAD] fake";
	SOCKET l_socket = 2000;
	MasterItem(); // This writes blow.ini the first time.
	auto l_nicks = Nicks(), l_all = l_nicks;
	for(const auto& l_name : OddNicks())
		l_all.push_back(l_name);
	size_t l_cases = 0;
	int l_setting = 0;
	for(const bool l_aead : {false, true})
	for(const std::string l_legacy : {"0", "1"})
	for(const std::string& l_network : {l_same, l_renamed, std::string()})
	for(const bool l_locked : {false, true})
	{
		// The settings with AEAD take longer, so every part gets the same number of them.
		if(!RunsHere(l_setting++ / 3))
			continue;
		const std::string l_mode = std::string(l_locked ? "locked " : "") + (l_aead ? "AEAD" : "Blowfish") + ", no_legacy=" + l_legacy + ", '" + l_network.substr(0, 26) + "', ";
		const auto l_reset = [&] {
			s_renamed.clear();
			WriteIni(("[FiSH]\r\nno_legacy=" + l_legacy + "\r\nencrypt_notice=1\r\nencrypt_action=1\r\nplain_prefix=\"+p \"\r\n").c_str());
		};
		const auto l_set = [&](const std::string& a_name) {
			const bool l_stored = l_aead ? GetBlowIni()->SetAeadKey("Net", a_name, l_key) : GetBlowIni()->WriteBlowKey("Net", a_name, std::string("k"));
			if(l_locked)
			{
				LockIni();
				Check(GetBlowIni()->GetMasterState() == CBlowIni::MasterState::Locked, l_mode + "the keys are locked");
			}
			return l_stored;
		};
		const auto l_noText = [&](Connection& a_irc, const std::string& a_target, const std::string& a_what) {
			for(const std::string l_text : {"secret", "\x01""ACTION secret\x01", "\x01""action secret\x01"})
			{
				++l_cases;
				const std::string l_wire = a_irc.Send("PRIVMSG " + a_target + " :" + l_text);
				Check(!Contains(l_wire, "secret"), l_mode + a_what + ": plain text: " + l_wire);
			}
			Check(!Contains(a_irc.Send("NOTICE " + a_target + " :secret"), "secret"), l_mode + a_what + ": plain text in a notice");
		};

		for(const auto& l_name : l_all)
		{
			// The new nick, without a copied key. mIRC renames the window unless it does not see the line.
			l_reset();
			l_set("Bob");
			Connection l_irc(l_socket++, l_network), l_other(l_socket++, ":srv 005 me NETWORK=Third :are supported");
			std::string l_window = l_irc.Receive(":Bob!b@h NICK :" + l_name.wire).empty() ? "Bob" : l_name.mirc;
			l_noText(l_irc, l_window, "new nick " + l_name.mirc);
			l_noText(l_irc, Upper(l_window), "new nick in capitals " + l_name.mirc);
			for(const std::string l_channel : {"#zed", "&zed", "#z\xC3\xB6" "d", "#open", "yy", "x"})
				Check(Unchanged(l_other, "PRIVMSG " + l_channel + " :text") && Unchanged(l_irc, "PRIVMSG " + l_channel + " :text"), l_mode + "a nick change to " + l_name.mirc + " does not block " + l_channel);
			// The next nick.
			if(!l_irc.Receive(":" + (l_window == "Bob" ? l_window : l_name.wire) + "!b@h NICK Next").empty())
				l_window = "Next";
			l_noText(l_irc, l_window, "nick after " + l_name.mirc);
		}

		for(const auto& l_name : l_nicks)
		{
			// The old nick.
			l_reset();
			l_set(l_name.mirc);
			Connection l_irc(l_socket++, l_network);
			l_irc.Receive(":" + l_name.wire + "!b@h NICK Next");
			l_noText(l_irc, "Next", "old nick " + l_name.mirc);

			// The contact and channels, also as a script would send the bytes.
			for(const std::string l_prefix : {"", "#", "&", "+", "!"})
			{
				l_reset();
				l_set(l_prefix + l_name.mirc);
				std::vector<std::string> l_targets;
				for(const std::string& l_target : {l_name.mirc, Upper(l_name.mirc), l_name.wire})
				{
					l_targets.push_back(l_prefix + l_target);
					if(l_prefix == "#")
						for(const std::string l_status : {"@", "+", "~&@%+"})
							l_targets.push_back(l_status + "#" + l_target);
					if(l_prefix.empty() && l_target.find_first_of("$-") != 0)
						l_targets.insert(l_targets.end(), {l_target + "@srv", l_target + "%h", l_target + "!u@h", ":" + l_target, "nobody," + l_target, l_target + ",nobody"});
				}
				for(const auto& l_target : l_targets)
				{
					++l_cases;
					const std::string l_wire = l_irc.Send("PRIVMSG " + l_target + " :secret");
					// The part for "nobody" may leave.
					for(const auto& l_line : Lines(l_wire + l_irc.Send("NOTICE " + l_target + " :secret")))
						Check(!Contains(l_line, "secret") || l_line.ends_with(" nobody :secret\r"), l_mode + "target " + l_target + ": " + l_line);
				}
				if(!l_aead)
					continue;

				// Forged marks.
				for(const std::string& l_wireName : {l_name.wire, Upper(l_name.wire)})
				{
					std::vector<std::string> l_lines;
					if(l_prefix.empty())
						l_lines = {":" + l_wireName + "!e@h PRIVMSG me :", ":" + l_wireName + " PRIVMSG me :", ":" + l_wireName + "@h PRIVMSG +me :", " :" + l_wireName + "!\xFF@h PRIVMSG @me,x :", "@a=\xFF :" + l_wireName + "!e@h  privmsg  me "};
					else
						l_lines = {":eve!e@h PRIVMSG " + l_prefix + l_wireName + " :", ":\xF6!e@h PRIVMSG @" + l_prefix + l_wireName + " ", ":eve!e@h PRIVMSG x," + l_prefix + l_wireName + " :", "PRIVMSG " + l_prefix + l_wireName + " :"};
					for(const auto& l_line : l_lines)
					{
						++l_cases;
						Check(Contains(l_irc.Receive(l_line + "[AEAD] fake"), l_mark), l_mode + "no mark: " + l_line);
						Check(Contains(l_irc.Receive(l_line + "\x01""action [AEAD] fake\x01"), l_mark), l_mode + "no mark on an action: " + l_line);
						Check(Contains(l_irc.Receive(Notice(l_line) + "[AEAD] fake"), l_mark), l_mode + "no mark on a notice: " + Notice(l_line));
					}
				}
			}
		}
	}
	std::printf("%zu combinations of names\n", l_cases);
}


// Keys decrypt for every form of a name, and entries of older versions or other programs still do.
static void TestNameKeys()
{
	const std::string l_hex(64, 'a');
	for(const std::string l_legacy : {"0", "1"})
	for(const auto& l_name : Nicks())
	{
		if(Contains(l_name.wire, "\xEF\xBC\xBD") || Contains(l_name.wire, "\xE3\x80\x80"))
			continue; // "]" or a space at the end in the code page: cannot be stored.
		for(const bool l_cbc : {false, true})
		for(const std::string l_prefix : {"", "#"})
		{
			const std::string l_what = "no_legacy=" + l_legacy + (l_cbc ? ", CBC: " : ", ECB: ") + l_prefix + l_name.mirc, l_value = l_cbc ? "cbc:k" : "k";
			WriteIni(("[FiSH]\r\nno_legacy=" + l_legacy + "\r\nmark_position=0\r\n").c_str());
			Connection l_irc(3000);
			const std::string l_head = l_prefix.empty() ? ":" + l_name.wire + "!e@h PRIVMSG me :" : ":\xE9ve!e@h PRIVMSG " + l_prefix + l_name.wire + " :";
			Check(GetBlowIni()->WriteBlowKey("Net", l_prefix + l_name.mirc, l_value), "store the key: " + l_what);
			Check(Contains(l_irc.Receive(l_head + Encrypted("hello", "k", l_cbc)), " :hello\n"), "decrypted: " + l_what);
			CheckSent(l_irc, "PRIVMSG " + l_prefix + l_name.mirc + " :secret", "PRIVMSG " + l_prefix + l_name.mirc + " :", "k", l_cbc);
			if(l_legacy == "0" && l_name.wire != l_name.mirc)
			{
				// The bytes of the line, which 1.2.0 used, together with another key for the name of mIRC.
				Check(GetBlowIni()->WriteBlowKey("Net", l_prefix + l_name.mirc, std::string("another"))
					&& GetBlowIni()->WriteBlowKey("Net", l_prefix + l_name.wire, l_value), "store the key for the bytes: " + l_what);
				Check(l_irc.Receive(l_head + Encrypted("hello", "k", l_cbc)) == l_head + "hello\n", "the key for the bytes decrypts: " + l_what);
				WriteIni("[FiSH]\r\nno_legacy=0\r\nmark_position=0\r\n");
				Check(GetBlowIni()->WriteBlowKey("Net", l_prefix + l_name.wire, l_value), "store only the key for the bytes");
				Check(l_irc.Receive(l_head + Encrypted("hello", "k", l_cbc)) == l_head + "hello\n", "only the key for the bytes: " + l_what);
			}
		}

		// AEAD: a real message is authentic in every form of the name.
		WriteIni(("[FiSH]\r\nno_legacy=" + l_legacy + "\r\n").c_str());
		Connection l_irc(3001);
		Check(GetBlowIni()->SetAeadKey("Net", l_name.mirc, l_hex), "store the AEAD key");
		fish_aead::Key l_key{};
		std::string l_frame;
		fish_aead::test::UsePeer(1);
		Check(fish_aead::ParseKey(l_hex, l_key) && fish_aead::Seal(l_key, "hello", l_frame), "seal");
		fish_aead::test::UsePeer(0);
		const std::string l_shown = l_irc.Receive(":" + l_name.wire + "!e@h PRIVMSG me :" + l_frame);
		Check(Contains(l_shown, " :[AEAD] hello\n"), "no_legacy=" + l_legacy + ": AEAD from " + l_name.mirc + ": " + l_shown);
	}
	// Channels that begin with "+" or "!".
	for(const std::string l_channel : {"+zed", "!12345zed"})
	{
		WriteIni("[FiSH]\r\nno_legacy=1\r\n");
		Connection l_irc(3003);
		fish_aead::Key l_key{};
		std::string l_frame;
		fish_aead::test::UsePeer(1);
		Check(GetBlowIni()->SetAeadKey("Net", l_channel, l_hex) && fish_aead::ParseKey(l_hex, l_key) && fish_aead::Seal(l_key, "hello", l_frame), "seal");
		fish_aead::test::UsePeer(0);
		Check(Contains(l_irc.Receive(":bob!b@h PRIVMSG " + l_channel + " :" + l_frame), " :[AEAD] hello\n"), "AEAD in " + l_channel);
	}
	// An entry in the code page, for example from another program. Text to the name of mIRC is not sent.
	for(const std::string l_legacy : {"0", "1"})
	{
		s_renamed.clear();
		WriteIni(("[FiSH]\r\nno_legacy=" + l_legacy + "\r\n[Net:#caf\xE9]\r\nkey=k\r\n[Net:b\xF6" "b]\r\nkey=k\r\n").c_str());
		Connection l_irc(3002);
		for(const std::string l_target : {"#caf\xC3\xA9", "b\xC3\xB6" "b"})
			Check(!Contains(l_irc.Send("PRIVMSG " + l_target + " :secret"), "secret"), "an entry in the code page: " + l_target);
	}
}


// What the script shows before a key exchange replaces a key.
static void TestKeyState()
{
	WriteIni("[FiSH]\r\nno_legacy=1\r\n[Net:~bob~]\r\nkey=k\r\ncbc=1\r\n[Net:carl]\r\nkey=k\r\n[Net:dave]\r\nkey=cbc:k\r\n"
		"[Net:broken]\r\nkey=+OK x\r\n[Net:link]\r\nAlias=~bob~\r\n[Net:lost]\r\nAlias=nobody\r\n[Net:empty]\r\ncbc=1\r\n[olga]\r\nkey=k\r\n");
	for(const auto& [l_args, l_state] : std::initializer_list<std::pair<std::string, std::string>>{
		{"Net [bob]", "cbc ~bob~ network"}, {"Net ]bob[", "cbc ~bob~ network"}, {"Net CARL", "ecb CARL network"}, {"Net dave", "cbc dave network"},
		{"Net broken", "unreadable broken network"}, {"Net link", "cbc link network"}, {"Net lost", "unreadable lost network"}, {"Net empty", "none"},
		{"Net nobody", "none"}, {"Other carl", "other"}, {"Net {bob}", "other"}, {"Net olga", "other"}, {"Net", "halt"}})
		Check(KeyState(l_args) == l_state, "no_legacy=1: key state of " + l_args + ": " + KeyState(l_args));
	WriteIni("[FiSH]\r\nno_legacy=0\r\n[Net:both]\r\nkey=cbc:k\r\n[both]\r\nkey=k\r\n[Other:split]\r\nkey=k\r\n");
	for(const auto& [l_args, l_state] : std::initializer_list<std::pair<std::string, std::string>>{
		{"Net both", "cbc both both"}, {"Other both", "ecb both global"}, {"Net split", "other"}, {"Net nobody", "none"}})
		Check(KeyState(l_args) == l_state, "no_legacy=0: key state of " + l_args + ": " + KeyState(l_args));
}


// Every form of a plain message in an AEAD conversation has the mark.
static void TestUnauthenticatedMarks()
{
	WriteIni("[FiSH]\r\nno_legacy=1\r\n");
	const std::string l_key(64, 'a'), l_mark = "[UNAUTHENTICATED] ";
	Check(GetBlowIni()->SetAeadKey("Net", "#aead", l_key) && GetBlowIni()->SetAeadKey("Net", "bob[1]", l_key), "store AEAD keys");
	const std::string l_chan = ":eve!e@h PRIVMSG #aead :", l_query = ":bob{1}!b@h PRIVMSG me :";
	for(const std::string l_name : {":srv 005 me NETWORK=Net :are supported", ":srv 005 me NETWORK=Other :are supported", ""})
	{
		Connection l_irc(30, l_name);
		for(const auto& [l_line, l_shown] : std::initializer_list<std::pair<std::string, std::string>>{
			{":eve!e@h PRIVMSG #aead :[AEAD] text", l_chan}, {":eve!e@h PRIVMSG #AEAD :[AEAD] text", ":eve!e@h PRIVMSG #AEAD :"},
			{":eve!e@h  PRIVMSG  #aead  :[AEAD] text", l_chan}, {":eve!e@h privmsg #aead :[AEAD] text", ":eve!e@h privmsg #aead :"}, {":eve!e@h PRIVMSG #aead [AEAD] text", l_chan},
			{":eve!e@h PRIVMSG @+#aead :[AEAD] text", ":eve!e@h PRIVMSG @+#aead :"}, {"@time=1 :eve!e@h Privmsg #aead  [AEAD] text", "@time=1 :eve!e@h Privmsg #aead :"},
			{":bob{1}!b@h PRIVMSG me :[AEAD] text", l_query}, {":bob[1] PRIVMSG me :[AEAD] text", ":bob[1] PRIVMSG me :"}, {":BOB{1]@h PRIVMSG me [AEAD] text", ":BOB{1]@h PRIVMSG me :"}})
			Check(l_irc.Receive(l_line) == l_shown + l_mark + "[AEAD] text\n", "marked on '" + l_name + "': " + l_line + ": " + l_irc.Receive(l_line));
		Check(l_irc.Receive(":bob{1}!b@h PRIVMSG me :\x01""ACTION waves\x01") == l_query + "\x01""ACTION " + l_mark + "waves\x01\n", "an action is marked");
		for(const std::string l_line : {":eve!e@h PRIVMSG me :text", ":eve!e@h PRIVMSG #open text", ":srv PRIVMSG me :text", ":bob!b@h PRIVMSG me :text", ":eve!e@h PRIVMSG #aead", ":eve!e@h PRIVMSG",
			":eve!e@h JOIN #aead", ":", ": ", ":bob[1]!b@h PRIVMSG me :\x01VERSION\x01"})
			Check(l_irc.Receive(l_line) == l_line + "\r\n", "unchanged: " + l_line);
	}
}


// blow.ini is not a Unicode file, so names outside the code page of the system change when they are stored.
static void TestCodePage()
{
	const std::string l_key(64, 'a'), l_rename = ":srv 005 me NETWORK=Renamed :are supported by this server";
	for(const bool l_noLegacy : {true, false})
	{
		for(const std::string l_name : {"#caf\xC3\xA9", "#\xE6\x97\xA5\xE6\x9C\xAC", "#\xD0\xBC\xD0\xB8\xD1\x80", "\xD0\xB8\xD0\xB2\xD0\xB0\xD0\xBD",
			"#\xF0\x9F\x94\x92", "#\xC4\x80\xC5\x81", "#\xEF\xBC\xA1\xEF\xBC\x9A\xEF\xBC\xA2", "#a\xEF\xBC\xBD" "b", "#a\xEF\xBC\xBB" "b", "#a\xE3\x80\x80", "\xE3\x80\x80" "a"}) // Best fit: A, L, A:B, a]b, a[b and spaces.
		{
			const std::string l_mode = std::string(l_noLegacy ? "no_legacy=1: " : "no_legacy=0: ") + l_name;
			for(const bool l_aead : {false, true})
			{
				WriteIni(l_noLegacy ? "[FiSH]\r\nno_legacy=1\r\n" : "[FiSH]\r\nno_legacy=0\r\n");
				Check(l_aead ? GetBlowIni()->SetAeadKey("Net", l_name, l_key) : GetBlowIni()->WriteBlowKey("Net", l_name, std::string("key")), l_mode + ": store a key");
				if(!l_noLegacy) // Keep only the key of the network.
					::WritePrivateProfileStringA(l_name.c_str(), nullptr, nullptr, UnicodeToCp(CP_ACP, s_iniPath).c_str());
				Connection l_irc(50);
				Check(!Contains(l_irc.Send("PRIVMSG " + l_name + " :secret"), "secret"), l_mode + ": encrypted or blocked");
				l_irc.Receive(l_rename);
				Check(l_aead ? l_irc.Send("PRIVMSG " + l_name + " :secret").empty() : Blocked(l_irc, "PRIVMSG " + l_name + " :secret"), l_mode + ": blocked on another network");
				if(l_aead && l_name.front() == '#')
					Check(Contains(l_irc.Receive(":eve!e@h PRIVMSG " + l_name + " :[AEAD] text"), ":[UNAUTHENTICATED] [AEAD] text"), l_mode + ": marked on another network");
				for(const std::string l_other : {"#open", "#cafe", "#x", "#\xE6\x97\xA5", "#\xE6\x97\xA5\xE6\x9C\xAC\xE6\x9C\xAC\xE6\x9C\xAC", "bob"})
					Check(Unchanged(l_irc, "PRIVMSG " + l_other + " :text"), l_mode + ": does not block " + l_other);
			}
		}
	}
}


// A line is marked in every form that mIRC displays, also when it is not a well-formed IRC line.
static void TestDisplayedForms()
{
	using namespace std::string_literals;
	const std::string l_key(64, 'a'), l_mark = "[UNAUTHENTICATED] ", l_chan = ":eve!e@h PRIVMSG #aead :", l_query = ":bob!b@h PRIVMSG me :";
	for(const std::string l_name : {":srv 005 me NETWORK=Net :are supported", ":srv 005 me NETWORK=Other :are supported", ""})
	{
		WriteIni("[FiSH]\r\nno_legacy=1\r\n[Net:#ecb]\r\nkey=ecb-key\r\n");
		Check(GetBlowIni()->SetAeadKey("Net", "#aead", l_key) && GetBlowIni()->SetAeadKey("Net", "bob", l_key), "store AEAD keys");
		Connection l_irc(60, l_name);
		const bool l_own = Contains(l_name, "=Net ");
		const std::pair<std::string, std::string> l_forms[] = {
			// Spaces in front, with and without tags, and lines without a source.
			{" " + l_chan, l_chan}, {"   " + l_query, l_query}, {" @time=x   :bob!b@h privmsg  me :", "@time=x :bob!b@h privmsg me :"}, {"@time=x   " + l_query, "@time=x   " + l_query},
			{"@ " + l_query, "@ " + l_query}, {"@a=b;c=:x " + l_query, "@a=b;c=:x " + l_query}, {"PRIVMSG #aead :", "PRIVMSG #aead :"}, {"  privmsg  #aead ", "privmsg #aead :"},
			{"@time=x PRIVMSG #aead :", "@time=x PRIVMSG #aead :"},
			// Spaces in front of the nick.
			{": eve!e@h PRIVMSG #aead :", l_chan}, {":   bob!b@h PRIVMSG me :", l_query}, {" :  bob!b@h PRIVMSG me :", l_query}, {"@time=x : bob!b@h PRIVMSG me :", "@time=x " + l_query},
			{"@time=x   :  bob!b@h privmsg me :", "@time=x :bob!b@h privmsg me :"}, {":\r bob!b@h PRIVMSG me :", l_query},
			// mIRC removes every CR.
			{"\r" + l_chan, l_chan}, {"\r\r " + l_query, l_query}, {":eve!e@h PRI\rVMSG #aead :", l_chan}, {":eve!e@h PRIVMSG #ae\rad :", l_chan}, {":bo\rb!b@h PRIVMSG me :", l_query},
			{":bob!b@h\r PRIVMSG me :", l_query}, {"@time=x \r" + l_query, "@time=x " + l_query}, {":eve!e@h PRIVMSG #aead\r \r:", l_chan},
			// Targets that mIRC shows in a query window, and the nick of psyBNC.
			{":bob!b@h PRIVMSG +me :", ":bob!b@h PRIVMSG +me :"}, {":bob!b@h PRIVMSG @me :", ":bob!b@h PRIVMSG @me :"}, {":bob!b@h PRIVMSG me,#open :", ":bob!b@h PRIVMSG me,#open :"},
			{":eve!e@h PRIVMSG me,#aead :", ":eve!e@h PRIVMSG me,#aead :"}, {":bob@h PRIVMSG me :hi! ", ":bob@h PRIVMSG me :" + l_mark + "hi! "},
			{":-psyBNC!psyBNC@l PRIVMSG #aead :", ":-psyBNC!psyBNC@l PRIVMSG #aead :"}, {":-psyBNC!psyBNC@l PRIVMSG me,#aead :", ":-psyBNC!psyBNC@l PRIVMSG me,#aead :"},
			{":-psyBNC!psyBNC@l PRIVMSG #aead :Thu :(eve!e@h) ", ":-psyBNC!psyBNC@l PRIVMSG #aead :" + l_mark + "Thu :(eve!e@h) "}};
		for(const auto& [l_before, l_shown] : l_forms)
		{
			const std::string l_expected = l_shown + (Contains(l_shown, l_mark) ? "" : l_mark) + "[AEAD] fake\n", l_line = l_before + "[AEAD] fake";
			Check(l_irc.Receive(l_line) == l_expected, "marked on '" + l_name + "': " + l_line + ": " + l_irc.Receive(l_line));
			GetBlowIni()->SetInt(L"aead_drop_plaintext", 1);
			Check(l_irc.Receive(l_line) == (l_own ? "" : l_expected), "aead_drop_plaintext=1 drops only for a key of this network: " + l_line);
			// Notices are read in the same way. They are never dropped.
			const std::string l_notice = l_irc.Receive(Notice(l_line));
			Check(l_notice == Notice(l_expected), "a notice, marked on '" + l_name + "': " + Notice(l_line) + ": " + l_notice);
			GetBlowIni()->SetInt(L"aead_drop_plaintext", 0);
		}
		// So are topics.
		for(const std::string l_source : {":eve!e@h ", ": eve!e@h ", " :  eve!e@h ", "@a=b :  eve!e@h ", ":\r eve!e@h "})
		{
			for(const std::string l_command : {"TOPIC #aead :", "332 me #aead :"})
			{
				const std::string l_shown = l_irc.Receive(l_source + l_command + "[AEAD 2026-01-01 00:00] fake");
				Check(l_shown.ends_with(l_command + l_mark + "[AEAD 2026-01-01 00:00] fake\n"), "a topic, " + l_source + l_command + ": " + l_shown);
			}
		}
		Check(l_irc.Receive(l_chan + "\x01""action [AEAD] fake\x01") == l_chan + "\x01""ACTION " + l_mark + "[AEAD] fake\x01\n", "a lowercase action");
		Check(l_irc.Receive(": eve!e@h PRIVMSG #aead :\x01""ACTION [AEAD] fake\x01") == l_chan + "\x01""ACTION " + l_mark + "[AEAD] fake\x01\n", "an action with a space in front of the nick");
		Check(l_irc.Receive(l_query + "\x01""sound a.wav [AEAD] fake\x01") == l_query + "\x01""ACTION " + l_mark + "a.wav [AEAD] fake\x01\n", "a sound request, which mIRC shows as an action");
		Check(l_irc.Receive(l_chan + "[AEAD] fake\0 more"s) == l_chan + l_mark + "[AEAD] fake\n", "a NUL after the text");
		for(const size_t l_size : {600, 9000, 50000})
		{
			const std::string l_text(l_size, 'x'), l_tag = "@t=" + l_text + " ";
			Check(l_irc.Receive(l_chan + l_text) == l_chan + l_mark + l_text + "\n" && l_irc.Receive(l_tag + l_chan + "x") == l_tag + l_chan + l_mark + "x\n", "a long line");
		}
		for(const auto& l_line : {":eve!e@h PRI\0VMSG #aead :x"s, "\0"s + l_chan + "x", ":srv NOTICE me :x\r" + l_chan + "x", ":srv NOTICE me :x\0"s + l_chan + "x", ":eve!e@h PRIVMSG #op\ren :x"s,
			" :eve!e@h PRIVMSG #open :x"s, "PRIVMSG #open :x"s, "NOTICE AUTH :x"s, "@time=x NOTICE me :x"s, " "s, "@time=x"s, "@time=x "s, "\r"s, "\0"s, ":"s, ":  "s, "@time=x : "s, ": eve!e@h PRIVMSG #open :x"s, "PING :x"s, ":srv 372 me :- PRIVMSG bob :x"s,
			":eve!e@h PRIVMSG me :\x01""SOUND a.wav text\x01"s, l_query + "\x01SOUNDS a.wav\x01", l_query + "\x01VERSION\x01", ":-psyBNC!psyBNC@l PRIVMSG me :text"s})
			Check(l_irc.Receive(l_line) == l_line + "\r\n", "unchanged: " + l_line);
		if(!l_own)
			continue;
		// The same forms are decrypted.
		for(const auto& [l_before, l_shown] : std::initializer_list<std::pair<std::string, std::string>>{{" ", l_chan}, {"\r", l_chan}, {":eve!e@h PRI\rVMSG #aead :", l_chan}})
		{
			const std::string l_wire = l_irc.Send("PRIVMSG #aead :hello"), l_frame = l_wire.substr(15, l_wire.find('\r') - 15);
			fish_aead::test::UsePeer(1);
			const std::string l_seen = l_irc.Receive((l_before.size() == 1 ? l_before + l_chan : l_before) + l_frame);
			fish_aead::test::UsePeer(0);
			Check(l_seen == l_shown + "[AEAD] hello\n", "a frame is opened: " + l_seen);
		}
		Check(l_irc.Receive(" :eve!e@h PRIVMSG #e\rcb :" + Encrypted("hello", "ecb-key", false)) == ":eve!e@h PRIVMSG #ecb :hello\n", "a Blowfish message is decrypted");
	}
}


// "[]" gives an empty name in the list of sections, which must not end it.
static void TestEmptySection()
{
	WriteIni("[FiSH]\r\nno_legacy=1\r\n[]\r\nx=1\r\n[Net:#c]\r\nkey=ckey\r\n");
	Check(GetBlowIni()->SetAeadKey("Net", "#a", std::string(64, 'a')), "store the AEAD key");
	Check(GetBlowIni()->HasAeadKeyForTarget("#a") && GetBlowIni()->HasBlowKeyForTarget("#c") && !GetBlowIni()->HasBlowKeyForTarget("#x"), "contacts after an empty section are found");
	Connection l_irc(41, "");
	Check(l_irc.Send("PRIVMSG #a :secret").empty() && Blocked(l_irc, "PRIVMSG #c :secret"), "contacts after an empty section are protected");
}


// Lists with empty names, a colon in front of the target and SATOPIC reach the server too.
static void TestOddTargets()
{
	const std::string l_key(64, 'a');
	for(const bool l_named : {true, false})
	{
		// The empty section must not hide the ones after it.
		WriteIni("[FiSH]\r\nno_legacy=1\r\nencrypt_notice=1\r\n[]\r\nx=1\r\n[Net:#c]\r\nkey=ckey\r\nencrypt_topic=1\r\n[Net:#quiet]\r\nkey=k\r\n");
		Check(GetBlowIni()->SetAeadKey("Net", "#a", l_key), "store the AEAD key");
		Connection l_irc(40, l_named ? ":srv 005 me NETWORK=Net :are supported" : "");
		const std::string l_mode = l_named ? "" : "unknown network: ";
		for(const std::string l_line : {"PRIVMSG #c,", "PRIVMSG ,#c", "PRIVMSG #x,#c", "NOTICE #c,", "NOTICE #x,#c", "NOTICE ,,#c,,"})
		{
			const std::string l_wire = l_irc.Send(l_line + " :secret");
			Check(l_wire.find("#c :secret") == std::string::npos && l_wire.find("#c, :secret") == std::string::npos
				&& (l_named ? l_wire.find(" #c :+OK ") != std::string::npos : l_wire.find("#c") == std::string::npos), l_mode + "encrypted or blocked: " + l_line + ": " + l_wire);
		}
		for(const std::string l_line : {"PRIVMSG :#c :secret", "NOTICE :#c :secret", "TOPIC #c, :secret", "TOPIC #c,#x :secret", "TOPIC #x,#c secret", "TOPIC :#c :secret", "TOPIC :#c secret",
			"SATOPIC #c, :secret", "SATOPIC :#c :secret", "CPRIVMSG #c, #x :secret", "CPRIVMSG #c, :secret", "CNOTICE #c, #x :secret", "CNOTICE :#c :secret",
			"WALLCHOPS #c :secret", "WALLCHOPS #c secret", "WALLCHOPS #c, :secret", "WALLCHOPS :#c :secret", "wallchops ,#c :secret", "WALLVOICES #c :secret"})
			Check(Blocked(l_irc, l_line), l_mode + "blocked: " + l_line);
		if(l_named)
			CheckSent(l_irc, "SATOPIC #c :secret", "SATOPIC #c :", "ckey", false);
		else
			Check(Blocked(l_irc, "SATOPIC #c :secret"), l_mode + "blocked: SATOPIC #c");
		Check(l_named ? l_irc.Send("TOPIC #a :secret").starts_with("TOPIC #a :+FISH-AEAD1T ") : l_irc.Send("TOPIC #a :secret").empty(), l_mode + "AEAD: a topic");
		for(const std::string l_line : {"TOPIC #a, :secret", "TOPIC ,#a secret", "TOPIC #x,#a :secret", "TOPIC :#a :secret", "SATOPIC #a :secret", "SATOPIC #a, :secret",
			"WALLCHOPS #a :secret", "WALLCHOPS #a secret", "WALLCHOPS #a, :secret", "WALLCHOPS :#a :secret", "PRIVMSG :#a :secret", "PRIVMSG :#a secret", "CPRIVMSG #a, #x :secret"})
			Check(l_irc.Send(l_line).empty(), l_mode + "AEAD, not sent: " + l_line);
		Check(l_irc.Send("PRIVMSG #a :secret").find("secret") == std::string::npos, l_mode + "AEAD: a message");
		for(const std::string l_line : {"TOPIC #x, :text", "TOPIC :#x :text", "TOPIC #quiet, :text", "SATOPIC #quiet :text", "SATOPIC #x :text", "PRIVMSG #x, :text", "PRIVMSG :#x :text", "PRIVMSG , :text",
			"TOPIC , :text", "WALLCHOPS #x, :text", "TOPIC #c", "TOPIC :#c", "TOPIC #a,", "SATOPIC #a"})
			Check(Unchanged(l_irc, l_line), l_mode + "unchanged: " + l_line);
	}
}


// Lines of a connection with ws: or wss:, where a changed line is not sent. Runs last because of its keys.
static void TestWebSocket()
{
	Connection l_irc(20);
	s_webSocket = reinterpret_cast<HANDLE>(20);
	Check(GetBlowIni()->SetAeadKey("Net", "#aead", std::string(64, 'a')) && GetBlowIni()->SetAeadKey("Other", "#elsewhere", std::string(64, 'a')), "store AEAD keys");
	SetKey("#ecb", "ecb-key");
	SetKey("#cbc", "cbc:cbc-key");
	SetKey("Bob", "bob-key");

	for(const int l_encrypt : {0, 1})
	{
		for(const wchar_t* l_setting : {L"encrypt_notice", L"encrypt_action"})
			GetBlowIni()->SetInt(l_setting, l_encrypt);
		for(const std::string l_cmd : {"PRIVMSG ", "privmsg  ", "NOTICE ", "TOPIC ", "SATOPIC ", "WALLCHOPS ", "@label=1 :me PRIVMSG "})
		{
			for(const std::string l_target : {"#ecb", "#cbc", "#aead", "@#ecb", "#elsewhere", "Bob", "Bob@srv"})
			{
				for(const std::string l_text : {":secret", "secret", ":+p text", ":\x01""ACTION secret\x01", ":\x01PING 1\x01", ":+OK secret"})
				{
					s_echoes.clear();
					const std::string l_line = l_cmd + l_target + " " + l_text;
					Check(l_irc.Send(l_line).empty(), "WebSocket: not sent: " + l_line);
					// Only the first of the answers to CTCP requests has an error.
					if(l_cmd == "NOTICE " && Contains(l_text, "\x01"))
						Check(s_echoes.size() <= 1, "WebSocket: at most one error for " + l_line);
					else
						Check(s_echoes.size() == 1 && Contains(s_echoes[0], "NOT sent: ReefCrypt cannot encrypt on a WebSocket connection"), "WebSocket: one error for " + l_line);
				}
			}
			Check(l_irc.Send(l_cmd + "#open :text") == l_cmd + "#open :text\r\n", "WebSocket: a target without a key: " + l_cmd);
		}
	}
	s_echoes.clear();
	Check(l_irc.Send("NOTICE Bob :\x01VERSION x\x01").empty() && s_echoes.empty(), "WebSocket: no second error for an answer to a CTCP request");
	for(const std::string l_line : {"CPRIVMSG Bob #open :secret", "CNOTICE Al,Bob #open :secret", "WALLCHOPS #open,#ecb :secret", "PRIVMSG :#ecb :secret"})
		Check(l_irc.Send(l_line).empty(), "WebSocket: not sent: " + l_line);
	for(const std::string l_line : {"NOTICE Bob :+FISH-AEAD1K abc", "NOTICE #aead :+FISH-AEAD1K abc"})
		Check(l_irc.Send(l_line).empty(), "WebSocket: a shared key is not sent: " + l_line);
	for(const std::string l_line : {"NOTICE Bob :DH1080_INIT secret", "NOTICE #aead :DH1080_x secret"})
		Check(l_irc.Send(l_line).empty(), "WebSocket: text that starts like a key exchange is not sent: " + l_line);
	for(const std::string& l_line : std::vector<std::string>{"TOPIC #ecb", "TOPIC #ecb :", "JOIN #ecb", "MODE #ecb +t", "PING :x", "NOTICE Bob :DH1080_INIT " + std::string(180, 'b') + " CBC", "PRIVMSG", "PRIVMSG #ecb", "PRIVMSG #open,Al :text", "CPRIVMSG Al #open :text"})
		Check(l_irc.Send(l_line) == l_line + "\r\n", "WebSocket: unchanged: " + l_line);

	// A key of another network and a new nick, until the user allows plain text.
	ReportAddress(l_irc, "irc.web.net");
	Check(GetBlowIni()->WriteBlowKey("Other", "#far", std::string("k")), "store a key on another network");
	l_irc.Receive(":Bob!b@h NICK :Rob");
	for(const std::string l_target : {"#far", "Rob"})
	{
		for(const std::string l_command : {"PRIVMSG", "NOTICE"})
			Check(Blocked(l_irc, l_command + " " + l_target + " :secret") && Contains(s_echoes.back(), "/FiSH.allowplain " + l_target), "WebSocket: " + l_command + " to " + l_target + ": " + s_echoes.back());
		Check(AllowPlain("on " + l_target + " irc.web.net Net") == "allowed" && Unchanged(l_irc, "PRIVMSG " + l_target + " :text") && Unchanged(l_irc, "NOTICE " + l_target + " :text"), "WebSocket: allowed for " + l_target);
	}

	GetBlowIni()->SetInt(L"process_outgoing", 0);
	Check(l_irc.Send("PRIVMSG #ecb :text") == "PRIVMSG #ecb :text\r\n", "WebSocket: process_outgoing=0 applies");
	Check(l_irc.Send("PRIVMSG #aead :secret").empty(), "WebSocket: process_outgoing=0 does not apply to AEAD keys");
	GetBlowIni()->SetInt(L"process_outgoing", 1);

	const auto l_share = [] {
		char l_data[900] = "Net Alice", l_parms[16] = {};
		FiSH_AeadShare_Check(nullptr, nullptr, l_data, l_parms, FALSE, FALSE);
		return std::string(l_data);
	};
	s_engineRegistered = true;
	Check(l_share() == "error connection", "WebSocket: no key is shared");
	s_webSocket = nullptr;
	Check(l_share() == "error none", "other connections share keys");
	Check(l_irc.Send("PRIVMSG #ecb :secret").starts_with("PRIVMSG #ecb :+OK "), "other connections still encrypt");
}


// A line without an end must not fill the memory, and no part of it may reach mIRC.
static void TestEndlessLine()
{
	Connection l_irc(74);
	const std::string l_normal = ":a!u@h PRIVMSG me :hello\r\n";
	const std::string l_block(4096, 'x');
	const auto l_long = [&](size_t a_bytes) {
		std::string l_shown = l_irc.ReceiveRaw(":a!u@h PRIVMSG me :");
		for(size_t l_sent = 0; l_sent < a_bytes; l_sent += l_block.size())
			l_shown += l_irc.ReceiveRaw(l_block);
		return l_shown;
	};
	Check(l_long(1000 * 1000).empty(), "a line below the limit waits for its end");
	std::string l_shown = l_irc.ReceiveRaw("\r\n");
	while(!l_shown.ends_with('\n'))
	{
		const std::string l_part = l_irc.ReceiveRaw("");
		if(l_part.empty())
			break;
		l_shown += l_part;
	}
	Check(l_shown.size() > 1000 * 1000 && l_shown.starts_with(":a!u@h PRIVMSG me :xxx") && l_shown.ends_with("x\r\n"), "a line below the limit is complete");

	l_shown = l_long(3 * 1024 * 1024);
	Check(l_shown.starts_with(":ReefCrypt NOTICE * :") && std::count(l_shown.begin(), l_shown.end(), '\n') == 1 && !Contains(l_shown, "xxx"), "one message for a line above the limit: " + l_shown.substr(0, 200));
	Check(l_irc.ReceiveRaw(":a!u@h PRIVMSG me :rest").empty(), "the rest is not shown");
	Check(l_irc.ReceiveRaw(" of it\r\n" + l_normal + ":a!u@h PRIV") == l_normal, "the next line is shown");
	Check(l_irc.ReceiveRaw("MSG me :split\r\n") == ":a!u@h PRIVMSG me :split\r\n", "a split line behind it is shown");
	Check(l_long(2 * 1024 * 1024).empty(), "no second message");
	Check(l_irc.ReceiveRaw("\n").empty() && l_irc.ReceiveRaw(l_normal) == l_normal, "a second long line ends as well");
	// The end can come one byte at a time.
	std::string l_bytes;
	for(const char l_char : l_normal + l_normal)
		l_bytes += l_irc.ReceiveRaw(std::string(1, l_char));
	Check(l_bytes == l_normal + l_normal, "lines that arrive byte by byte");
}


// test-legacy-lines.ps1 runs the slow tests in processes of their own: FISH_LINES_ONLY names the one to
// run, and FISH_LINES_EXCEPT those that run elsewhere. Without them everything runs here.
static int s_testsRun = 0;
static void Timed(const std::string& a_name, void (*a_test)())
{
	static const std::string Only = Environment("FISH_LINES_ONLY"), Except = " " + Environment("FISH_LINES_EXCEPT") + " ";
	if(Only.empty() ? Except.find(" " + a_name + " ") != Except.npos : Only != a_name)
		return;
	++s_testsRun;
	const DWORD l_start = ::GetTickCount();
	a_test();
	if(const DWORD l_time = ::GetTickCount() - l_start; l_time >= 1000)
		std::printf("%s: %.1f s\n", a_name.c_str(), l_time / 1000.0);
}


int wmain(int argc, wchar_t** argv)
{
	if(argc < 2 || !OSSL_PROVIDER_load(nullptr, "default")
		|| !OSSL_PROVIDER_load(nullptr, UnicodeToCp(CP_UTF8, argv[1]).c_str()))
	{
		std::fputs("Could not load the OpenSSL providers.\n", stderr);
		return 1;
	}
	DllMain(nullptr, DLL_PROCESS_ATTACH, nullptr);

	WNDCLASSW l_class = {};
	l_class.lpfnWndProc = MircWindow;
	l_class.hInstance = ::GetModuleHandleW(nullptr);
	l_class.lpszClassName = L"FakeMirc";
	::RegisterClassW(&l_class);
	s_mircWindow = ::CreateWindowW(l_class.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, l_class.hInstance, nullptr);

	if(!s_mircWindow || !::GetFullPathNameW(L"legacy-lines.ini", MAX_PATH, s_iniPath, nullptr))
		return 1;
	GetBlowIni()->SetIniPath(s_iniPath);
	SetKey("#ecb", "ecb-key");
	SetKey("#cbc", "cbc:cbc-key");

	Timed("TestNoticeTargets", TestNoticeTargets);
	Timed("TestLongMessages", TestLongMessages);
	Timed("TestEcbWarning", TestEcbWarning);
	Timed("TestTargetNames", TestTargetNames);
	Timed("TestAeadTargets", TestAeadTargets);
	Timed("TestLineForms", TestLineForms);
	Timed("TestMessageNameInUse", TestMessageNameInUse);
	Timed("TestReceivedForms", TestReceivedForms);
	Timed("TestKeyExchangeNotices", TestKeyExchangeNotices);
	Timed("TestPlainPrefix", TestPlainPrefix);
	Timed("TestIniEncoding", TestIniEncoding);
	Timed("TestDh1080", TestDh1080);
	Timed("TestOtherNetwork", TestOtherNetwork);
	Timed("TestPermissionNames", TestPermissionNames);
	Timed("TestTopicSetting", TestTopicSetting);
	Timed("TestNickChanges", TestNickChanges);
	Timed("TestNamesThatAreNotNicks", TestNamesThatAreNotNicks);
	Timed("TestMasterPassword", TestMasterPassword);
	Timed("TestNameMatrix", TestNameMatrix);
	Timed("TestNameKeys", TestNameKeys);
	Timed("TestServerReport", TestServerReport);
	Timed("TestCommandAfterCr", TestCommandAfterCr);
	Timed("TestListBeforeCr", TestListBeforeCr);
	Timed("TestEndlessLine", TestEndlessLine);
	Timed("TestCodePage", TestCodePage);
	Timed("TestEmptySection", TestEmptySection);
	Timed("TestOddTargets", TestOddTargets);
	Timed("TestKeyState", TestKeyState);
	Timed("TestUnauthenticatedMarks", TestUnauthenticatedMarks);
	Timed("TestDisplayedForms", TestDisplayedForms);
	Timed("TestWebSocket", TestWebSocket);

	Check(s_testsRun > 0, "a test of this name exists");
	if(!s_failures)
		std::puts("Legacy line tests passed.");
	return s_failures ? 1 : 0;
}
