// AEAD messages, actions and notices as IRC lines, through the engine of fish_10.
#include "../fish_10/src/fish-main.cpp"
#include <cstdio>
#include <openssl/provider.h>

namespace fish_aead::test
{
void UsePeer(std::size_t peer);
}

static int s_failures = 0;
static std::vector<std::string> s_echoes;
static const std::string s_key(64, '7');

static void Check(bool a_ok, const std::string& a_what)
{
	if(!a_ok)
	{
		std::fprintf(stderr, "FAIL: %s\n", a_what.c_str());
		++s_failures;
	}
}


static void CheckEqual(const std::string& a_got, const std::string& a_want, const std::string& a_what)
{
	Check(a_got == a_want, a_what + ": got [" + a_got + "], want [" + a_want + "]");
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


// Alice sends (peer 0) and Bob receives (peer 1). Both use this blow.ini.
static const HANDLE Alice = reinterpret_cast<HANDLE>(1), Bob = reinterpret_cast<HANDLE>(2);

static std::string Result(char* a_result, const std::string& a_line)
{
	const std::string l_result = a_result ? a_result : a_line;
	_FreeString(a_result);
	return l_result;
}


// The bytes that reach the server for a line. Empty when it was dropped.
static std::string Send(const std::string& a_line)
{
	fish_aead::test::UsePeer(0);
	const std::string l_raw = a_line + "\r\n";
	return Result(_OnOutgoingIRCLine(Alice, l_raw.data(), l_raw.size()), l_raw);
}


static std::string Receive(const std::string& a_line)
{
	fish_aead::test::UsePeer(1);
	const std::string l_raw = a_line + "\r\n";
	return Result(_OnIncomingIRCLine(Bob, l_raw.data(), l_raw.size()), l_raw);
}


static std::vector<std::string> Lines(const std::string& a_wire)
{
	std::vector<std::string> l_lines;
	size_t l_start = 0;
	for(size_t l_end; (l_end = a_wire.find("\r\n", l_start)) != std::string::npos; l_start = l_end + 2)
		l_lines.push_back(a_wire.substr(l_start, l_end - l_start));
	Check(l_start == a_wire.size(), "every line is terminated");
	return l_lines;
}


static bool Contains(const std::string& a_text, const std::string& a_part)
{
	return a_text.find(a_part) != std::string::npos;
}


static bool Echoed(const std::string& a_text)
{
	return std::any_of(s_echoes.begin(), s_echoes.end(), [&](const auto& l_echo) { return Contains(l_echo, a_text); });
}


static void CheckDropped(const std::string& a_line, const std::string& a_reason)
{
	s_echoes.clear();
	CheckEqual(Send(a_line), "", a_line + " is dropped");
	Check(s_echoes.size() == 1 && Contains(s_echoes[0], a_reason), a_line + " is reported as: " + a_reason);
}


static const std::string s_from = ":Alice!u@h ";
static const std::string s_warning = "warning, NOTICE is not protected by AEAD";


static std::string Action(const std::string& a_text)
{
	return "\x01""ACTION " + a_text + "\x01";
}


static void TestActions()
{
	for(const std::string l_target : {"#aead", "@#aead", "+#aead", "@+#aead", "Alice"})
	{
		const std::string l_head = "PRIVMSG " + l_target + " :";
		const auto l_wire = Send(l_head + Action("waves  twice "));
		Check(l_wire.starts_with(l_head + "+FISH-AEAD1 ") && !Contains(l_wire, "ACTION") && !Contains(l_wire, "waves"), "an action to " + l_target + " is an ordinary frame");
		CheckEqual(Receive(s_from + Lines(l_wire)[0]), s_from + l_head + "\x01""ACTION [AEAD] waves  twice \x01\n", "an action to " + l_target);
	}
	const auto l_tagged = Send("@label=1 PRIVMSG #aead :" + Action("waves"));
	Check(l_tagged.starts_with("@label=1 PRIVMSG #aead :+FISH-AEAD1 "), "a tagged action keeps its tag");
	CheckEqual(Receive("@time=x " + s_from + Lines(l_tagged)[0].substr(9)), "@time=x " + s_from + "PRIVMSG #aead :\x01""ACTION [AEAD] waves\x01\n", "a tagged action");

	// Typed text with the same prefix is an action, anything close to it is a message.
	const std::string l_head = "PRIVMSG #aead :";
	CheckEqual(Receive(s_from + Lines(Send(l_head + "\x02\x02* waves"))[0]), s_from + l_head + "\x01""ACTION [AEAD] waves\x01\n", "the typed prefix");
	for(const std::string l_text : {"* waves", "\x02\x02*", "\x02\x02* ", "\x02\x02* a\x01""b"})
		CheckEqual(Receive(s_from + Lines(Send(l_head + l_text))[0]), s_from + l_head + "[AEAD] " + l_text + "\n", "a message that is not an action");

	for(const std::string l_text : {"\x01""ACTION \x01", "\x01""ACTION\x01", "\x01""ACTION waves", "\x01""ACTION a\x01""b\x01", "\x01""VERSION\x01", "\x01""ACTIONS x\x01", "\x01"})
		CheckDropped(l_head + l_text, "unsupported IRC message format.");
	CheckDropped("CPRIVMSG Alice #aead :" + Action("waves"), "unsupported IRC message format.");
	CheckDropped("PRIVMSG Mallet :" + Action("waves"), "does not match the key.");

	// Long actions become several complete ones.
	std::string l_words;
	for(int i = 0; l_words.size() < 1200; ++i)
		l_words += "word" + std::to_string(i) + " ";
	for(const size_t l_size : {200, 217, 218, 230, 500, 800})
	{
		const auto l_parts = Lines(Send(l_head + Action(l_words.substr(0, l_size))));
		std::string l_text;
		for(const auto& l_part : l_parts)
		{
			Check(l_part.size() + 2 + 128 <= 512, "an action line fits with the relay prefix");
			const auto l_shown = Receive(s_from + l_part), l_start = s_from + l_head + "\x01""ACTION [AEAD] ";
			Check(l_shown.starts_with(l_start) && l_shown.ends_with("\x01\n"), "each part is an action");
			l_text += l_shown.substr(l_start.size(), l_shown.size() - l_start.size() - 2);
		}
		CheckEqual(l_text, l_words.substr(0, l_size), "the parts give the whole action");
	}
	CheckDropped(l_head + Action(l_words), "message is too long, nothing was sent.");

	// encrypt_action belongs to ECB and CBC.
	for(const int l_value : {1, 0})
	{
		GetBlowIni()->SetInt(L"encrypt_action", l_value);
		Check(Send(l_head + Action("waves")).starts_with(l_head + "+FISH-AEAD1 "), "encrypt_action does not apply to AEAD");
	}
	GetBlowIni()->SetInt(L"process_outgoing", 0);
	CheckDropped(l_head + Action("waves"), "outgoing encryption is disabled.");
	GetBlowIni()->SetInt(L"process_outgoing", 1);
	CheckDropped("PRIVMSG #broken :" + Action("waves"), "message could not be encrypted.");
	CheckEqual(Send("PRIVMSG #open :" + Action("waves")), "PRIVMSG #open :" + Action("waves") + "\r\n", "an action without a key is unchanged");
}


static void TestNotices()
{
	s_echoes.clear();
	for(const std::string l_target : {"#aead", "@#aead", "@+#aead", "&#aead", "Alice", "#AEAD"})
	{
		const std::string l_head = "NOTICE " + l_target + " :";
		const auto l_wire = Send(l_head + "secret text ");
		Check(l_wire.starts_with(l_head + "+FISH-AEAD1N ") && !Contains(l_wire, "secret"), "a notice to " + l_target + " is a notice frame");
		CheckEqual(Receive(s_from + Lines(l_wire)[0]), s_from + l_head + "[AEAD] secret text \n", "a notice to " + l_target);
	}
	Check(std::count_if(s_echoes.begin(), s_echoes.end(), [](const auto& l_echo) {
		return Contains(l_echo, "ReefCrypt AEAD: NOTICE to Alice is now encrypted. Alice needs ReefCrypt 1.3 to read it.") || Contains(l_echo, "NOTICE to #aead is now encrypted."); }) == 2
		&& s_echoes.size() == 5, "each contact is reported once per connection");
	_OnSocketClosed(Alice);
	const std::string l_welcome = ":srv 005 me NETWORK=Net :are supported by this server";
	_OnIncomingIRCLine(Alice, l_welcome.data(), l_welcome.size());
	s_echoes.clear();
	Send("NOTICE Alice :text");
	Check(s_echoes.size() == 1, "a new connection reports the contact again");

	// A frame is accepted once, and only in the command it was sealed for.
	const auto l_notice = Lines(Send("NOTICE #aead :hello"))[0], l_message = Lines(Send("PRIVMSG #aead :hello"))[0];
	const std::string l_noticeFrame = l_notice.substr(l_notice.find('+')), l_messageFrame = l_message.substr(l_message.find('+'));
	for(const std::string& l_line : {"PRIVMSG #aead :" + l_noticeFrame, "NOTICE #aead :" + l_messageFrame,
		"PRIVMSG #aead :+FISH-AEAD1 " + l_noticeFrame.substr(13), "NOTICE #aead :+FISH-AEAD1N " + l_messageFrame.substr(12)})
		CheckEqual(Receive(s_from + l_line), s_from + l_line.substr(0, l_line.find('+')) + "[UNAUTHENTICATED] " + l_line.substr(l_line.find('+')) + "\n", "a frame in the wrong command");
	CheckEqual(Receive(s_from + l_notice), s_from + "NOTICE #aead :[AEAD] hello\n", "the notice still opens");
	CheckEqual(Receive(s_from + l_message), s_from + "PRIVMSG #aead :[AEAD] hello\n", "the message still opens");
	CheckEqual(Receive(s_from + l_notice), s_from + "NOTICE #aead :[UNAUTHENTICATED] " + l_noticeFrame + "\n", "a replayed notice");

	std::string l_long;
	for(int i = 0; l_long.size() < 700; ++i)
		l_long += "word" + std::to_string(i) + " ";
	std::string l_text;
	for(const auto& l_part : Lines(Send("NOTICE #aead :" + l_long)))
	{
		Check(l_part.size() + 2 + 128 <= 512, "a notice line fits with the relay prefix");
		const auto l_shown = Receive(s_from + l_part);
		Check(l_shown.starts_with(s_from + "NOTICE #aead :[AEAD] "), "each part of a long notice opens");
		l_text += l_shown.substr(s_from.size() + 21, l_shown.size() - s_from.size() - 22);
	}
	CheckEqual(l_text, l_long, "the parts give the whole notice");

	CheckDropped("NOTICE #aead :" + l_long + l_long, "notice is too long, nothing was sent.");
	CheckDropped("NOTICE #open,#aead :text", "notice not sent: unsupported IRC message format.");
	CheckDropped("NOTICE #aead two words", "notice not sent: unsupported IRC message format.");
	CheckDropped("NOTICE Mallet :text", "notice blocked because the network or target spelling does not match the key.");
	CheckDropped("NOTICE #broken :text", "notice could not be encrypted.");
	CheckDropped("CNOTICE Alice #open :text", "notice not sent: CNOTICE cannot be encrypted.");
	CheckDropped("cnotice Alice #open text", "notice not sent: cnotice cannot be encrypted.");
	for(const std::string l_cmd : {"WALLCHOPS", "WALLHOPS", "WALLVOICES"})
	{
		CheckDropped(l_cmd + " #aead :text", "notice not sent: " + l_cmd + " cannot be encrypted.");
		CheckEqual(Send(l_cmd + " #open :text"), l_cmd + " #open :text\r\n", l_cmd + " without a key is unchanged");
	}
	GetBlowIni()->SetInt(L"process_outgoing", 0);
	CheckDropped("NOTICE #aead :text", "notice blocked because outgoing encryption is disabled.");
	GetBlowIni()->SetInt(L"process_outgoing", 1);
}


static void TestNoticeExemptions()
{
	for(const std::string l_cmd : {"NOTICE Alice :", "CNOTICE Alice #open :", "NOTICE Both :"})
	{
		s_echoes.clear();
		for(const std::string l_text : {"DHAEAD1_INIT abc-_9", "DHAEAD2_REPLY abc", "+FISH-AEAD1K abc", "DH1080_INIT abc CBC", "DH1080_FINISH_cbc abc="})
			CheckEqual(Send(l_cmd + l_text), l_cmd + l_text + "\r\n", l_cmd + l_text + " stays as it is");
		Check(s_echoes.empty(), "key exchange notices are silent");
	}
	// Typed text that only starts like a key exchange is protected.
	for(const std::string l_text : {"DHAEAD1_INIT is a secret", "DHAEAD1_INIT", "DHAEAD1_INIT ", "DHAEAD1_ abc", "DHAEAD1_init abc", "DHAEAD3_INIT abc",
		"DHAEAD1_INIT  abc", "DHAEAD1_INIT abc=", "+FISH-AEAD1K two words", "+FISH-AEAD1N abc", "DHL has your parcel", " DH1080_INIT abc"})
	{
		Check(Send("NOTICE Alice :" + l_text).starts_with("NOTICE Alice :+FISH-AEAD1N "), "[" + l_text + "] is sealed");
		CheckEqual(Receive(s_from + "NOTICE me :" + l_text), s_from + "NOTICE me :[UNAUTHENTICATED] " + l_text.substr(0, l_text.find_last_not_of(' ') + 1) + "\n", "[" + l_text + "] is marked");
	}
	for(const std::string l_text : {"DHAEAD1_INIT abc", "DHAEAD2_EK abc", "+FISH-AEAD1K abc", "DH1080_INIT abc CBC", "\x01VERSION mIRC\x01"})
		CheckEqual(Receive(s_from + "NOTICE me :" + l_text), s_from + "NOTICE me :" + l_text + "\r\n", l_text + " reaches mIRC as it is");

	// CTCP replies, which mIRC sends by itself.
	s_echoes.clear();
	CheckEqual(Send("NOTICE Alice :\x01VERSION mIRC\x01"), "NOTICE Alice :\x01VERSION mIRC\x01\r\n", "a CTCP reply is not encrypted");
	Check(s_echoes.size() == 1 && Echoed(s_warning), "a CTCP reply gives the warning");
}


// "Both" and "#both" have an AEAD key and a CBC key.
static void TestLegacyNotices()
{
	GetBlowIni()->SetInt(L"encrypt_notice", 1);
	for(const std::string l_head : {"NOTICE Both :", "NOTICE #both :", "CNOTICE Both #open :"})
	{
		s_echoes.clear();
		const auto l_wire = Send(l_head + "secret");
		Check(l_wire.starts_with(l_head + "+OK *") && !Contains(l_wire, "secret"), l_head + " keeps the legacy key");
		Check(s_echoes.size() == 1 && Echoed(s_warning), l_head + " gives the warning");
	}
	const auto l_wire = Send("NOTICE Both :secret");
	CheckEqual(Receive(":Both!u@h NOTICE me :" + l_wire.substr(13, l_wire.size() - 14)), ":Both!u@h NOTICE me :[UNAUTHENTICATED] secret\n", "a legacy notice is decrypted and marked");

	// Whatever the legacy settings would send in plaintext is sealed.
	for(const std::string l_text : {"+p secret", "DHL secret"})
	{
		const auto l_sealed = Send("NOTICE Both :" + l_text);
		Check(!Contains(l_sealed, "secret") && Contains(l_sealed, "NOTICE Both :+"), "[" + l_text + "] is not sent in plaintext");
	}
	Check(Send("NOTICE Alice :secret").starts_with("NOTICE Alice :+FISH-AEAD1N "), "encrypt_notice without a legacy key seals the notice");
	CheckEqual(Send("CNOTICE Both #open :+p secret"), "", "CNOTICE is never sent in plaintext");
	Check(Send("PRIVMSG Both :hello").starts_with("PRIVMSG Both :+FISH-AEAD1 "), "messages use the AEAD key");
	GetBlowIni()->SetInt(L"encrypt_notice", 0);
	Check(Send("NOTICE Both :secret").starts_with("NOTICE Both :+FISH-AEAD1N "), "without encrypt_notice the notice is sealed");

	GetBlowIni()->SetInt(L"aead_notice", 0);
	for(const std::string l_line : {"NOTICE Alice :text", "NOTICE #open,#aead :text", "CNOTICE Alice #open :text", "WALLCHOPS #aead :text"})
	{
		s_echoes.clear();
		CheckEqual(Send(l_line), l_line + "\r\n", "aead_notice=0 leaves " + l_line + " alone");
		Check(s_echoes.size() == 1 && Echoed(s_warning), "aead_notice=0 warns about " + l_line);
	}
	GetBlowIni()->SetInt(L"encrypt_notice", 1);
	Check(Send("NOTICE Both :secret").starts_with("NOTICE Both :+OK *"), "aead_notice=0 with encrypt_notice=1");
	GetBlowIni()->SetInt(L"encrypt_notice", 0);
	::WritePrivateProfileStringW(L"FiSH", L"aead_notice", nullptr, L".\\aead-lines.ini");
}


static void TestMarks()
{
	const std::string l_mark = "[UNAUTHENTICATED] ";
	// The way a line is written must not hide it from the marks.
	struct { const char* line; const char* shown; } const l_forms[] = {
		{":Alice!u@h NOTICE me :[AEAD] fake", ":Alice!u@h NOTICE me :"},
		{":Alice!u@h NOTICE #aead :[AEAD] fake", ":Alice!u@h NOTICE #aead :"},
		{":Mallory!u@h NOTICE @+#aead :[AEAD] fake", ":Mallory!u@h NOTICE @+#aead :"},
		{":srv.net NOTICE #aead :[AEAD] fake", ":srv.net NOTICE #aead :"},
		{":Alice NOTICE me :[AEAD] fake", ":Alice NOTICE me :"},
		{":Alice@h NOTICE me :[AEAD] fake", ":Alice@h NOTICE me :"},
		{":Alice!u@h  notice   me  :[AEAD] fake", ":Alice!u@h notice me :"},
		{":Alice!u@h NOTICE me [AEAD] fake", ":Alice!u@h NOTICE me :"},
		{"@time=x :Alice NOTICE me :[AEAD] fake", "@time=x :Alice NOTICE me :"},
		{":Alice PRIVMSG me :[AEAD] fake", ":Alice PRIVMSG me :"},
		{":Alice!u@h privmsg #aead  :[AEAD] fake", ":Alice!u@h privmsg #aead :"},
		{":Alice!u@h PRIVMSG @+#aead :[AEAD] fake", ":Alice!u@h PRIVMSG @+#aead :"},
	};
	for(const auto& l_form : l_forms)
		CheckEqual(Receive(l_form.line), l_form.shown + l_mark + "[AEAD] fake\n", l_form.line);
	CheckEqual(Receive(":Alice!u@h NOTICE me :+OK abcdefghijkl"), ":Alice!u@h NOTICE me :" + l_mark + "+OK abcdefghijkl\n", "legacy ciphertext without a legacy key");

	for(const std::string l_line : {":Carl!u@h NOTICE me :[AEAD] fake", ":srv.net NOTICE me :*** hello", ":srv.net NOTICE * :*** hello", "NOTICE AUTH :*** hello",
		":Carl!u@h NOTICE #open :hello", ":Carl  notice me :hello", ":Alice!u@h JOIN #aead", ":Alice!u@h NOTICE", ":Alice!u@h NOTICE me", ":srv 372 me :- PRIVMSG me :x"})
		CheckEqual(Receive(l_line), l_line + "\r\n", l_line + " is unchanged");

	GetBlowIni()->SetInt(L"aead_drop_plaintext", 1);
	CheckEqual(Receive(s_from + "NOTICE me :hello"), s_from + "NOTICE me :" + l_mark + "hello\n", "aead_drop_plaintext does not drop notices");
	CheckEqual(Receive(s_from + "PRIVMSG me :hello"), "", "aead_drop_plaintext drops messages");
	GetBlowIni()->SetInt(L"aead_drop_plaintext", 0);
}


int main(int argc, char** argv)
{
	wchar_t l_path[MAX_PATH];
	if(argc < 2 || !OSSL_PROVIDER_load(nullptr, "default") || !OSSL_PROVIDER_load(nullptr, argv[1])
		|| !::GetFullPathNameW(L"aead-lines.ini", MAX_PATH, l_path, nullptr))
		return 1;
	DllMain(nullptr, DLL_PROCESS_ATTACH, nullptr);

	WNDCLASSW l_class = {};
	l_class.lpfnWndProc = MircWindow;
	l_class.hInstance = ::GetModuleHandleW(nullptr);
	l_class.lpszClassName = L"FakeMirc";
	::RegisterClassW(&l_class);
	s_mircWindow = ::CreateWindowW(l_class.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, l_class.hInstance, nullptr);
	if(!s_mircWindow)
		return 1;

	const auto l_ini = GetBlowIni();
	l_ini->SetIniPath(l_path);
	for(const char* l_contact : {"#aead", "Alice", "Both", "#both", "#broken"})
		Check(l_ini->SetAeadKey("Net", l_contact, s_key), std::string("store an AEAD key for ") + l_contact);
	Check(l_ini->SetAeadKey("Other", "Mallet", s_key), "store a key on another network");
	::WritePrivateProfileStringW(L"Net:#broken", L"aead_key", L"broken", l_path);
	for(const char* l_contact : {"Both", "#both"})
		Check(l_ini->WriteBlowKey("Net", l_contact, std::string("cbc:legacy-key")), "store a legacy key");
	::WritePrivateProfileStringW(L"FiSH", L"plain_prefix", L"\"+p \"", l_path);
	const std::string l_welcome = ":srv 005 me NETWORK=Net :are supported by this server";
	for(const HANDLE l_socket : {Alice, Bob})
		_OnIncomingIRCLine(l_socket, l_welcome.data(), l_welcome.size());

	TestActions();
	TestNotices();
	TestNoticeExemptions();
	TestLegacyNotices();
	TestMarks();

	if(!s_failures)
		std::puts("AEAD line tests passed.");
	return s_failures ? 1 : 0;
}
