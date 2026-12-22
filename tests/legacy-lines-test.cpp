// Outgoing and incoming legacy (ECB/CBC) lines, driven through the real socket class and
// engine list of fish_inject, with the engine of fish_10 compiled in.
#include "../fish_10/src/fish-main.cpp"
#include "inject-socket.h"
#include <cstdio>
#include <openssl/provider.h>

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


class Connection
{
public:
	explicit Connection(SOCKET a_socket) : m_engines(std::make_shared<CInjectEngines>()), m_id(a_socket), m_socket(a_socket, m_engines)
	{
		m_engines->Register(nullptr, &g_engine_export);
		m_socket.OnSending(false, "CAP LS\r\n", 8);
		m_socket.GetSendBuffer();
		Receive(":srv 005 me NETWORK=Net :are supported by this server");
	}
	~Connection() { m_engines->OnSocketClosed(m_id); }

	// The bytes that would reach the server.
	std::string Send(const std::string& a_line)
	{
		const std::string l_raw = a_line + "\r\n";
		m_socket.OnSending(false, l_raw.data(), l_raw.size());
		return m_socket.GetSendBuffer();
	}

	std::string Receive(const std::string& a_line)
	{
		const std::string l_raw = a_line + "\r\n";
		m_socket.OnReceiving(false, l_raw.data(), l_raw.size());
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

	TestNoticeTargets();
	TestLongMessages();
	TestEcbWarning();
	TestIniEncoding();
	TestDh1080();

	if(!s_failures)
		std::puts("Legacy line tests passed.");
	return s_failures ? 1 : 0;
}
