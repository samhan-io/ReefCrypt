// AEAD messages, actions, notices and topics as IRC lines, through the engine of fish_10.
#include "../fish_10/src/fish-main.cpp"
#include <atomic>
#include <thread>
#include <cstdio>
#include <openssl/provider.h>

namespace fish_aead::test
{
void UsePeer(std::size_t peer);
void SetClock(std::int64_t now);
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
	// mIRC sends these for an operator who shares a channel with the contact. They arrive as an ordinary message.
	for(const std::string l_cHead : {"CPRIVMSG Alice #open :", "CPRIVMSG Alice #aead :", "cprivmsg  Alice  &open  :", "@label=1 CPRIVMSG Alice #open :"})
	for(const std::string l_text : {std::string("two words"), std::string("+p secret"), Action("waves")})
	{
		const auto l_wire = Send(l_cHead + l_text);
		Check(l_wire.starts_with(l_cHead + "+FISH-AEAD1 ") && Lines(l_wire).size() == 1, l_cHead + " is sealed: " + l_wire);
		const std::string l_shown = l_text.front() == '\x01' ? "\x01""ACTION [AEAD] waves\x01" : "[AEAD] " + l_text;
		CheckEqual(Receive(s_from + "PRIVMSG me :" + Lines(l_wire)[0].substr(l_cHead.size())), s_from + "PRIVMSG me :" + l_shown + "\n", l_cHead + " is read");
	}
	for(const std::string l_line : {"CPRIVMSG Alice :secret words", "CPRIVMSG Alice secret :words", "CPRIVMSG Alice secret", "CPRIVMSG Alice #open", "CPRIVMSG Alice #open two words", "CPRIVMSG Alice #my secret", "CPRIVMSG Alice +secret word", "CPRIVMSG Alice !secret :more text", "CPRIVMSG #open,Alice #open :secret", "CPRIVMSG :Alice #open :secret", "CPRIVMSG Alice #open :\x01VERSION\x01"})
		CheckDropped(l_line, "unsupported IRC message format.");
	CheckDropped("CPRIVMSG Mallet #open :secret", "does not match the key.");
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
	for(const std::string l_cHead : {"CNOTICE Alice #open ", "cnotice Alice #open "})
	{
		const auto l_wire = Send(l_cHead + ":two words");
		Check(l_wire.starts_with(l_cHead + ":+FISH-AEAD1N "), l_cHead + "is sealed: " + l_wire);
		CheckEqual(Receive(s_from + "NOTICE me " + Lines(l_wire)[0].substr(l_cHead.size())), s_from + "NOTICE me :[AEAD] two words\n", l_cHead + "is read");
	}
	for(const std::string l_line : {"CNOTICE Alice :secret words", "CNOTICE Alice :secret", "CNOTICE Alice secret :words", "CNOTICE Alice secret", "CNOTICE Alice #open two words", "CNOTICE Alice #my secret", "CNOTICE Alice +secret :word",
		"CNOTICE Alice :\x01secret words", "CNOTICE Alice \x01secret words", "CNOTICE Alice \x01VERSION\x01", "CNOTICE Alice #open \x01VERSION\x01", "CNOTICE Alice, :\x01secret", "CNOTICE Both :\x01secret", "CNOTICE #open,Alice #open :secret"})
		CheckDropped(l_line, "notice not sent: unsupported IRC message format.");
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
	// A public key of docs/dh1080.md, and what clients send that do not add the "A" or do not pad the key.
	const std::string l_public = "MgyihCb4H4+Td6Os7ggddI3UvluhqWG5Xe/oMNQ7mAIDnGHYaKXQ69od6y4dJF3jDgZD+98XtOYHqVYW3WHZ1TZ3B8Y/R72kkYC3++pUYvdXu+xIbzYlRmq/xsWkuctxjvgm2Szibxw9PQARZcflQylA0+hAaR9Nh1NZO7qIkNvs55uEbTQaA", l_short = l_public.substr(0, 180);
	for(const std::string l_cmd : {"NOTICE Alice :", "CNOTICE Alice #open :", "NOTICE Both :"})
	{
		s_echoes.clear();
		for(const std::string l_text : {std::string("DHAEAD1_INIT abc-_9"), std::string("DHAEAD2_REPLY abc"), std::string("+FISH-AEAD1K abc"), "DH1080_INIT " + l_public + " CBC", "DH1080_INIT " + l_public,
			"DH1080_FINISH " + l_public + " CBC", "DH1080_FINISH " + l_public, "DH1080_INIT_cbc " + l_public, "DH1080_FINISH_cbc " + l_public, "DH1080_INIT " + l_short, "DH1080_FINISH " + l_short + " CBC", "DH1080_FINISH " + l_public.substr(0, 177)})
			CheckEqual(Send(l_cmd + l_text), l_cmd + l_text + "\r\n", l_cmd + l_text + " stays as it is");
		Check(s_echoes.empty(), "key exchange notices are silent");
	}
	// Typed text that only starts like a key exchange is protected.
	for(const std::string& l_text : std::vector<std::string>{"DHAEAD1_INIT is a secret", "DHAEAD1_INIT", "DHAEAD1_INIT ", "DHAEAD1_ abc", "DHAEAD1_init abc", "DHAEAD3_INIT abc",
		"DHAEAD1_INIT  abc", "DHAEAD1_INIT abc=", "+FISH-AEAD1K two words", "+FISH-AEAD1N abc", "DHL has your parcel", " DH1080_INIT abc",
		"DH1080_x secret text", "DH1080_ [AEAD] fake", "DH1080_INIT", "DH1080_INIT ", "DH1080_INIT abc", "DH1080_INIT abc CBC", "DH1080_INIT [AEAD] fake text", "DH1080_INIT_cbc secret",
		" DH1080_INIT " + l_public, "DH1080_INIT  " + l_public, "DH1080_INIT " + l_public + "A", "DH1080_INIT " + l_public.substr(0, 176), "DH1080_INIT " + l_public + " CBC secret",
		"DH1080_INIT " + l_public + " secret", "DH1080_INIT " + l_short + "=", "DH1080_init " + l_public, "DH1080_FINISH_cbc " + l_public + " CBC", "DH1080_REPLY " + l_public})
	{
		Check(Send("NOTICE Alice :" + l_text).starts_with("NOTICE Alice :+FISH-AEAD1N "), "[" + l_text + "] is sealed");
		CheckEqual(Receive(s_from + "NOTICE me :" + l_text), s_from + "NOTICE me :[UNAUTHENTICATED] " + l_text.substr(0, l_text.find_last_not_of(' ') + 1) + "\n", "[" + l_text + "] is marked");
	}
	for(const std::string l_text : {std::string("DHAEAD1_INIT abc"), std::string("DHAEAD2_EK abc"), std::string("+FISH-AEAD1K abc"), "DH1080_INIT " + l_public + " CBC", "DH1080_FINISH_cbc " + l_public, "DH1080_FINISH " + l_public.substr(0, 178), std::string("\x01VERSION mIRC\x01")})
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
	Check(Send("CNOTICE Both #open :+p secret").starts_with("CNOTICE Both #open :+FISH-AEAD1N "), "CNOTICE is never sent in plaintext");
	Check(Send("PRIVMSG Both :hello").starts_with("PRIVMSG Both :+FISH-AEAD1 "), "messages use the AEAD key");
	GetBlowIni()->SetInt(L"encrypt_notice", 0);
	Check(Send("NOTICE Both :secret").starts_with("NOTICE Both :+FISH-AEAD1N "), "without encrypt_notice the notice is sealed");

	GetBlowIni()->SetInt(L"aead_notice", 0);
	for(const std::string l_line : {"NOTICE Alice :text", "NOTICE #open,#aead :text", "CNOTICE Alice #open :text"})
	{
		s_echoes.clear();
		CheckEqual(Send(l_line), l_line + "\r\n", "aead_notice=0 leaves " + l_line + " alone");
		Check(s_echoes.size() == 1 && Echoed(s_warning), "aead_notice=0 warns about " + l_line);
	}
	for(const std::string l_line : {"WALLCHOPS #aead :text", "WALLHOPS #aead :text", "WALLVOICES #aead :text", "wallchops #aead text", "WALLCHOPS #aead :\x01text\x01"})
	{
		s_echoes.clear();
		CheckEqual(Send(l_line), "", "aead_notice=0 does not send " + l_line);
		Check(s_echoes.size() == 1 && Echoed("cannot be encrypted"), "aead_notice=0 says why " + l_line + " is not sent");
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
		// Spaces in front, with and without tags. No source: mIRC shows a notice of the server.
		{" :Alice!u@h PRIVMSG #aead :[AEAD] fake", ":Alice!u@h PRIVMSG #aead :"},
		{"   :Alice!u@h NOTICE me [AEAD] fake", ":Alice!u@h NOTICE me :"},
		{" @time=x   :Alice!u@h privmsg  me :[AEAD] fake", "@time=x :Alice!u@h privmsg me :"},
		{"@time=x   :Alice!u@h PRIVMSG me :[AEAD] fake", "@time=x   :Alice!u@h PRIVMSG me :"},
		{"@ :Alice!u@h PRIVMSG me :[AEAD] fake", "@ :Alice!u@h PRIVMSG me :"},
		{"NOTICE #aead :[AEAD] fake", "NOTICE #aead :"},
		{"  notice  #aead [AEAD] fake", "notice #aead :"},
		{"@time=x NOTICE #aead :[AEAD] fake", "@time=x NOTICE #aead :"},
		{"PRIVMSG #aead :[AEAD] fake", "PRIVMSG #aead :"},
		// A notice without a target is shown as one to the user.
		{":Alice!u@h NOTICE :[AEAD] fake", ":Alice!u@h NOTICE * :"},
		{":Alice!u@h NOTICE  :[AEAD] fake", ":Alice!u@h NOTICE * :"},
		// Targets that mIRC shows in the query window or the status window.
		{":Alice!u@h NOTICE * :[AEAD] fake", ":Alice!u@h NOTICE * :"},
		{":Alice!u@h PRIVMSG +me :[AEAD] fake", ":Alice!u@h PRIVMSG +me :"},
		{":Alice!u@h PRIVMSG @me :[AEAD] fake", ":Alice!u@h PRIVMSG @me :"},
		{":Alice!u@h PRIVMSG me,#open :[AEAD] fake", ":Alice!u@h PRIVMSG me,#open :"},
		{":Eve!u@h PRIVMSG me,#aead :[AEAD] fake", ":Eve!u@h PRIVMSG me,#aead :"},
		{":Eve!u@h NOTICE %#aead,me :[AEAD] fake", ":Eve!u@h NOTICE %#aead,me :"},
		// The psyBNC log format is for private messages, and anybody can use that nick.
		{":-psyBNC!psyBNC@l PRIVMSG #aead :[AEAD] fake", ":-psyBNC!psyBNC@l PRIVMSG #aead :"},
		{":-psyBNC!psyBNC@l PRIVMSG #aead :Thu :(Eve!u@h) [AEAD] fake", ":-psyBNC!psyBNC@l PRIVMSG #aead :"},
		{":Alice!u@h PRIVMSG #aead :\x01""action [AEAD] fake", ":Alice!u@h PRIVMSG #aead :\x01""ACTION "},
		// mIRC removes every CR.
		{":Alice!u@h PRI\rVMSG #aead :[AEAD] fake", ":Alice!u@h PRIVMSG #aead :"},
		{":Alice!u@h PRIVMSG #ae\rad :[AEAD] fake", ":Alice!u@h PRIVMSG #aead :"},
		{":Al\rice!u@h NOTICE me :[AEAD]\r fake\r", ":Alice!u@h NOTICE me :"},
		{"\r\r:Alice!u@h PRIVMSG me :[AEAD] fake", ":Alice!u@h PRIVMSG me :"},
		{"@time=x \r:Alice!u@h PRIVMSG me :[AEAD] fake", "@time=x :Alice!u@h PRIVMSG me :"},
	};
	for(const auto& l_form : l_forms)
	{
		const std::string l_line = l_form.line, l_end = Contains(l_line, "Thu") ? "Thu :(Eve!u@h) [AEAD] fake\n" : "[AEAD] fake\n";
		CheckEqual(Receive(l_line), l_form.shown + l_mark + l_end, l_line);
	}
	CheckEqual(Receive(s_from + "PRIVMSG me :\x01""sound a.wav [AEAD] fake\x01"), s_from + "PRIVMSG me :\x01""ACTION " + l_mark + "a.wav [AEAD] fake\x01\n", "a sound request, which mIRC shows as an action");
	for(const std::string l_line : {":Carl!u@h PRIVMSG me :\x01""SOUND a.wav text\x01", ":Alice!u@h PRIVMSG me :\x01""SOUNDS a.wav text\x01", ":Alice!u@h NOTICE me :\x01""SOUND a.wav text\x01", ":Alice!u@h PRIVMSG me :\x01VERSION\x01"})
		CheckEqual(Receive(l_line), l_line + "\r\n", l_line + " is unchanged");
	CheckEqual(Receive(":Alice!u@h NOTICE word"), ":Alice!u@h NOTICE * :" + l_mark + "word\n", "a notice with only one word");
	// Names of a long list are not looked up. Such a line is marked, and does not take long.
	const auto l_names = [](size_t a_count) {
		std::string l_list;
		for(size_t i = 0; i < a_count; ++i)
			l_list += "n" + std::to_string(i) + ",";
		return l_list + "me";
	};
	for(const std::string l_command : {"PRIVMSG", "NOTICE"})
	{
		std::string l_list = l_names(19);
		CheckEqual(Receive(":Eve!u@h " + l_command + " " + l_list + " :hello"), ":Eve!u@h " + l_command + " " + l_list + " :hello\r\n", "a list without a key");
		l_list += ",#aead"; // The name that has the key is the last of 21.
		CheckEqual(Receive(":Eve!u@h " + l_command + " " + l_list + " :[AEAD] fake"), ":Eve!u@h " + l_command + " " + l_list + " :" + l_mark + "[AEAD] fake\n", "more names than are looked up");
		l_list = l_names(18) + ",#aead";
		CheckEqual(Receive(":Eve!u@h " + l_command + " " + l_list + " :[AEAD] fake"), ":Eve!u@h " + l_command + " " + l_list + " :" + l_mark + "[AEAD] fake\n", "the last name that is looked up");
		l_list = l_names(20000);
		const auto l_start = std::chrono::steady_clock::now();
		CheckEqual(Receive(":Eve!u@h " + l_command + " " + l_list + " :[AEAD] fake"), ":Eve!u@h " + l_command + " " + l_list + " :" + l_mark + "[AEAD] fake\n", "a very long list");
		Check(std::chrono::steady_clock::now() - l_start < std::chrono::seconds(1), "a very long list is read at once");
	}
	CheckEqual(Receive("TOP\rIC #aead :fake"), "TOPIC #aead :" + l_mark + "fake\n", "a CR in a topic line");
	// mIRC ignores what follows a NUL. The result still ends the line.
	using namespace std::string_literals;
	CheckEqual(Receive(":Alice!u@h PRIVMSG #aead :fake\0 more"s), ":Alice!u@h PRIVMSG #aead :" + l_mark + "fake\n", "a NUL in the text");
	for(const auto& l_line : {":Alice!u@h PRI\0VMSG #aead :fake"s, "\0:Alice!u@h PRIVMSG #aead :fake"s, ":srv NOTICE me :x\0:Alice!u@h PRIVMSG #aead :fake"s, ":srv NOTICE me :x\r:Alice!u@h PRIVMSG #aead :fake"s,
		":Carl!u@h PRIVMSG #op\ren :x"s, " :Carl!u@h PRIVMSG #open :x"s, "@time=x NOTICE me :x"s, ":Carl!u@h NOTICE :x"s, "NOTICE x"s, " "s, "@time=x"s, "@time=x "s, "\r"s, "\0"s})
		CheckEqual(Receive(l_line), l_line + "\r\n", "a line that shows no message in an AEAD conversation is unchanged");
	for(const size_t l_size : {600, 5000, 9000, 100000})
	{
		const std::string l_text(l_size, 'x'), l_tag = "@t=" + l_text + " ";
		CheckEqual(Receive(s_from + "PRIVMSG #aead :" + l_text), s_from + "PRIVMSG #aead :" + l_mark + l_text + "\n", "a long line");
		CheckEqual(Receive(l_tag + s_from + "PRIVMSG #aead :fake"), l_tag + s_from + "PRIVMSG #aead :" + l_mark + "fake\n", "long tags");
	}
	// The same forms with a real frame are opened.
	struct { const char* before; const char* after; const char* command; } const l_sealed[] = {
		{" :Bob!u@h PRIVMSG #aead ", ":Bob!u@h PRIVMSG #aead :", "PRIVMSG"}, {"@a=b NOTICE #aead :", "@a=b NOTICE #aead :", "NOTICE"},
		{":Bob!u@h PRI\rVMSG #aead :", ":Bob!u@h PRIVMSG #aead :", "PRIVMSG"}, {"NOTICE #aead :", "NOTICE #aead :", "NOTICE"}};
	for(const auto& l_form : l_sealed)
	{
		const std::string l_head = std::string(l_form.command) + " #aead :";
		const auto l_frame = Lines(Send(l_head + "hello"))[0].substr(l_head.size());
		CheckEqual(Receive(l_form.before + l_frame), l_form.after + std::string("[AEAD] hello\n"), std::string(l_form.before) + " with a frame");
		CheckEqual(Receive(l_form.before + l_frame), l_form.after + l_mark + l_frame + "\n", std::string(l_form.before) + " with a replayed frame");
	}
	CheckEqual(Receive(":Alice!u@h NOTICE me :+OK abcdefghijkl"), ":Alice!u@h NOTICE me :" + l_mark + "+OK abcdefghijkl\n", "legacy ciphertext without a legacy key");

	for(const std::string l_line : {":Carl!u@h NOTICE me :[AEAD] fake", ":srv.net NOTICE me :*** hello", ":srv.net NOTICE * :*** hello", "NOTICE AUTH :*** hello",
		":Carl!u@h NOTICE #open :hello", ":Carl  notice me :hello", ":Alice!u@h JOIN #aead", ":Alice!u@h NOTICE", ":Alice!u@h NOTICE ", ":Alice!u@h NOTICE :", ":Alice!u@h PRIVMSG me", ":Alice!u@h PRIVMSG #aead", ":srv 372 me :- PRIVMSG me :x"})
		CheckEqual(Receive(l_line), l_line + "\r\n", l_line + " is unchanged");

	GetBlowIni()->SetInt(L"aead_drop_plaintext", 1);
	CheckEqual(Receive(s_from + "NOTICE me :hello"), s_from + "NOTICE me :" + l_mark + "hello\n", "aead_drop_plaintext does not drop notices");
	for(const std::string l_line : {s_from + "PRIVMSG me :hello", " " + s_from + "PRIVMSG me :hello", std::string("PRIVMSG #aead :hello"), s_from + "PRI\rVMSG +me :hello"})
		CheckEqual(Receive(l_line), "", "aead_drop_plaintext drops messages");
	GetBlowIni()->SetInt(L"aead_drop_plaintext", 0);
}


// 2026-01-01 00:00 in the time zone of this test.
static constexpr std::int64_t NewYear = 1767225600;


static void SetTopicLength(const std::string& a_value)
{
	const std::string l_line = ":srv 005 me TOPICLEN=" + a_value + " :are supported by this server\r\n";
	_OnIncomingIRCLine(Alice, l_line.data(), l_line.size());
}


static void TestTopics()
{
	fish_aead::test::SetClock(NewYear);
	s_echoes.clear();
	const std::string l_head = "TOPIC #aead :", l_mark = "[AEAD 2026-01-01 00:00] ";

	// Every form of the command that a server accepts.
	struct { const char* line; const char* sent; } const l_forms[] = {
		{"TOPIC #aead :two  words ", "TOPIC #aead :"},
		{"topic  #aead   :two  words ", "topic #aead :"},
		{"@label=1 TOPIC #aead :two  words ", "@label=1 TOPIC #aead :"},
		{":Alice!u@h TOPIC #aead :two  words ", ":Alice!u@h TOPIC #aead :"},
		{"  @a=b  :Alice  Topic #AEAD :two  words ", "  @a=b  :Alice  Topic #AEAD :"},
	};
	for(const auto& l_form : l_forms)
	{
		const auto l_wire = Send(l_form.line);
		Check(l_wire.starts_with(std::string(l_form.sent) + "+FISH-AEAD1T ") && !Contains(l_wire, "words"), std::string(l_form.line) + " is sealed");
		const auto l_frame = Lines(l_wire)[0].substr(std::strlen(l_form.sent));
		CheckEqual(Receive(s_from + l_head + l_frame), s_from + l_head + l_mark + "two  words \n", "a topic change");
		CheckEqual(Receive(":srv 332 me #aead :" + l_frame), ":srv 332 me #aead :" + l_mark + "two  words \n", "a topic on join");
	}
	const auto l_word = Send("TOPIC #aead secret");
	Check(l_word.starts_with(l_head + "+FISH-AEAD1T "), "a topic without a colon is sealed");
	CheckEqual(Receive(s_from + Lines(l_word)[0]), s_from + l_head + l_mark + "secret\n", "a topic without a colon");
	Check(Lines(Send(l_head + "same"))[0] != Lines(Send(l_head + "same"))[0], "the same topic twice gives different frames");
	for(const std::string l_line : {"TOPIC #aead", "TOPIC #aead ", "TOPIC #aead :", "TOPIC #aead :  ", "TOPIC", "TOPIC #open :text", "TOPIC #open text", "SATOPIC #open :text", "TOPIC #open,#other :text"})
		CheckEqual(Send(l_line), l_line + "\r\n", l_line + " is unchanged");
	Check(s_echoes.empty(), "topics are silent");
	const std::string l_format = "topic not sent: unsupported IRC message format.";
	for(const std::string l_line : {"TOPIC #aead two words", "TOPIC #open,#aead :text", "TOPIC :#aead secret", "TOPIC :#aead :secret"})
		CheckDropped(l_line, l_format);
	CheckDropped("SATOPIC #aead :text", "topic not sent: SATOPIC cannot be encrypted.");
	CheckDropped("TOPIC Mallet :text", "topic blocked because the network or target spelling does not match the key.");
	CheckDropped("TOPIC #broken :text", "topic could not be encrypted.");
	CheckDropped(l_head + "a\x01""b", "topic could not be encrypted.");
	CheckDropped(l_head + "\x01""ACTION x\x01", "topic could not be encrypted.");
	CheckDropped(l_head + "a\rb", "topic could not be encrypted.");
	GetBlowIni()->SetInt(L"process_outgoing", 0);
	CheckDropped(l_head + "text", "topic blocked because outgoing encryption is disabled.");
	GetBlowIni()->SetInt(L"process_outgoing", 1);
	Check(Send(l_head + "+p secret").starts_with(l_head + "+FISH-AEAD1T "), "the plaintext prefix does not apply");
	fish_aead::test::SetClock(-1);
	CheckDropped(l_head + "text", "topic could not be encrypted.");
	fish_aead::test::SetClock(NewYear);

	// Length. The line limit applies without TOPICLEN, and never more than it.
	const std::string l_long(600, 'x');
	const size_t l_lineCapacity = fish_aead::TopicCapacity(512 - 2 - 128 - l_head.size());
	struct { const char* length; size_t capacity; } const l_limits[] = {
		{nullptr, l_lineCapacity}, {"160", 72}, {"200", 102}, {"300", 177}, {"307", 182}, {"390", std::min<size_t>(244, l_lineCapacity)}, {"99999999999999999999", l_lineCapacity},
		{"1000", l_lineCapacity}, {"0", 0}, {"63", 0}, {"200", 102}, {"", l_lineCapacity}};
	for(const auto& l_limit : l_limits)
	{
		if(l_limit.length)
			SetTopicLength(l_limit.length);
		const std::string l_name = l_limit.length ? l_limit.length : "none";
		if(l_limit.capacity)
		{
			const auto l_line = Lines(Send(l_head + l_long.substr(0, l_limit.capacity)))[0];
			Check(l_line.size() + 2 + 128 <= 512 && (!std::atoi(l_name.c_str()) || l_line.size() - l_head.size() <= std::strtoul(l_name.c_str(), nullptr, 10)), "the longest topic fits, TOPICLEN " + l_name);
			CheckEqual(Receive(s_from + l_line), s_from + l_head + l_mark + l_long.substr(0, l_limit.capacity) + "\n", "the longest topic, TOPICLEN " + l_name);
		}
		CheckDropped(l_head + l_long.substr(0, l_limit.capacity + 1), "topic not sent: " + std::to_string(l_limit.capacity + 1) + " bytes, but only " + std::to_string(l_limit.capacity) + " fit on this server.");
	}
	SetTopicLength("160");
	_OnSocketClosed(Alice);
	const std::string l_welcome = ":srv 005 me NETWORK=Net TOPICLEN=200 :are supported by this server";
	_OnIncomingIRCLine(Alice, l_welcome.data(), l_welcome.size());
	CheckDropped(l_head + l_long.substr(0, 103), "topic not sent: 103 bytes, but only 102 fit on this server.");
	SetTopicLength("");

	// A cut topic is not authentic.
	const auto l_whole = Lines(Send(l_head + "a topic that the server cuts"))[0];
	const auto l_cut = l_whole.substr(0, l_whole.size() - 4);
	CheckEqual(Receive(s_from + l_cut), s_from + l_head + "[UNAUTHENTICATED] " + l_cut.substr(l_head.size()) + "\n", "a cut topic");
}


static void TestTopicMarks()
{
	const std::string l_head = "TOPIC #aead :", l_mark = "[UNAUTHENTICATED] ";
	fish_aead::test::SetClock(NewYear);
	const auto l_seal = [&](const std::string& a_text) { return Lines(Send(l_head + a_text))[0].substr(l_head.size()); };
	const auto l_frame = l_seal("dated");

	// Every way of writing the line that mIRC displays. A mark must not be avoidable.
	struct { const char* before; const char* after; } const l_forms[] = {
		{":Eve!u@h TOPIC #aead :", ":Eve!u@h TOPIC #aead :"},
		{":Eve TOPIC #aead :", ":Eve TOPIC #aead :"},
		{"TOPIC #aead :", "TOPIC #aead :"},
		{":Eve!u@h  topic   #AEAD   :", ":Eve!u@h  topic #AEAD :"},
		{":Eve!u@h TOPIC #aead ", ":Eve!u@h TOPIC #aead :"},
		{"@time=x :Eve!u@h TOPIC #aead :", "@time=x :Eve!u@h TOPIC #aead :"},
		{"@time=x TOPIC #aead :", "@time=x TOPIC #aead :"},
		{":srv 332 me #aead :", ":srv 332 me #aead :"},
		{":srv  332  me  #aead ", ":srv  332 me #aead :"},
		{"332 me #aead :", "332 me #aead :"},
		{"  @time=x   :srv 332 me #aead :", "  @time=x   :srv 332 me #aead :"},
		{":srv 0332 me #aead :", ":srv 0332 me #aead :"},
		{":srv +332x me #aead ", ":srv +332x me #aead :"},
	};
	for(const auto& l_form : l_forms)
	{
		const std::string l_before = l_form.before, l_after = l_form.after;
		CheckEqual(Receive(l_before + "[AEAD] fake"), l_after + l_mark + "[AEAD] fake\n", l_before + " in plain text");
		CheckEqual(Receive(l_before + "+OK abcdefghijkl"), l_after + l_mark + "+OK abcdefghijkl\n", l_before + " without a legacy key");
		CheckEqual(Receive(l_before + l_frame), l_after + "[AEAD 2026-01-01 00:00] dated\n", l_before + " with a frame");
		CheckEqual(Receive(l_before + l_frame + " more"), l_after + l_mark + l_frame + " more\n", l_before + " with more than a frame");
	}

	// Lines that are not a topic of an AEAD channel stay as they are. /list is not a conversation.
	for(const auto& l_line : std::vector<std::string>{":srv 322 me #aead 5 :" + l_frame, ":srv 322 me #aead 5 :[+nt] plain", ":srv 322 me #aead 5 :[AEAD] fake", ":srv 331 me #aead :No topic is set",
		":srv 333 me #aead Eve 1767225600", ":Eve!u@h TOPIC #aead :", ":Eve!u@h TOPIC #aead", ":srv 332 me #aead", ":srv 332 me", ":Eve!u@h TOPIC #open :[AEAD] fake", ":srv 332 me #open :plain",
		":srv 332 me #open :" + l_frame, ":srv 3320 me #aead :text", ":Eve!u@h TOPICS #aead :text"})
		CheckEqual(Receive(l_line), l_line + "\r\n", l_line + " is unchanged");
	CheckEqual(Receive(":Eve!u@h TOPIC Mallet :" + l_frame), ":Eve!u@h TOPIC Mallet :" + l_mark + l_frame + "\n", "a frame for a key on another network");
	CheckEqual(Receive(":Eve!u@h TOPIC Mallet :hello"), ":Eve!u@h TOPIC Mallet :" + l_mark + "hello\n", "plain text for a key on another network");
	CheckEqual(Receive(":Eve!u@h TOPIC #broken :" + l_frame), ":Eve!u@h TOPIC #broken :" + l_mark + l_frame + "\n", "an unusable key");
	GetBlowIni()->SetInt(L"aead_drop_plaintext", 1);
	CheckEqual(Receive(s_from + l_head + "hello"), s_from + l_head + l_mark + "hello\n", "aead_drop_plaintext does not drop topics");
	GetBlowIni()->SetInt(L"aead_drop_plaintext", 0);
	GetBlowIni()->SetInt(L"process_incoming", 0);
	CheckEqual(Receive(s_from + l_head + l_frame), s_from + l_head + l_frame + "\r\n", "process_incoming=0 leaves topics alone");
	GetBlowIni()->SetInt(L"process_incoming", 1);

	// A frame of another kind is never a topic, and a topic is never anything else.
	const auto l_message = Lines(Send("PRIVMSG #aead :hello"))[0].substr(15), l_notice = Lines(Send("NOTICE #aead :hello"))[0].substr(14);
	const std::string l_topicMarker(fish_aead::TopicMarker);
	for(const auto& l_text : {l_message, l_notice, l_topicMarker + l_message.substr(12), l_topicMarker + l_notice.substr(13)})
	{
		CheckEqual(Receive(s_from + l_head + l_text), s_from + l_head + l_mark + l_text + "\n", "another frame as a topic");
		CheckEqual(Receive(":srv 332 me #aead :" + l_text), ":srv 332 me #aead :" + l_mark + l_text + "\n", "another frame as a topic on join");
	}
	for(const auto& l_text : {l_frame, "+FISH-AEAD1 " + l_frame.substr(13), "+FISH-AEAD1N " + l_frame.substr(13)})
	{
		for(const std::string l_cmd : {"PRIVMSG #aead :", "NOTICE #aead :"})
			CheckEqual(Receive(s_from + l_cmd + l_text), s_from + l_cmd + l_mark + l_text + "\n", "a topic frame as " + l_cmd);
	}

	// Dates. Other tests used this key with the same or an earlier time.
	const auto l_shown = [&](const std::string& a_frame, bool a_live) {
		const std::string l_line = a_live ? s_from + l_head : ":srv 332 me #aead :";
		const auto l_result = Receive(l_line + a_frame);
		Check(l_result.starts_with(l_line), "the topic line keeps its start");
		return l_result.substr(l_line.size());
	};
	fish_aead::test::SetClock(NewYear + 3600);
	const auto l_newer = l_seal("newer");
	fish_aead::test::SetClock(NewYear + 3600 + 660);
	const auto l_future = l_seal("future");
	fish_aead::test::SetClock(NewYear + 3600);
	CheckEqual(l_shown(l_frame, false), "[AEAD 2026-01-01 00:00] dated\n", "an old topic on join");
	CheckEqual(l_shown(l_frame, true), "[AEAD OLD TOPIC 2026-01-01 00:00] dated\n", "an old topic set again");
	CheckEqual(l_shown(l_future, true), "[AEAD WRONG DATE 2026-01-01 01:11] future\n", "a topic from the future");
	CheckEqual(l_shown(l_newer, true), "[AEAD 2026-01-01 01:00] newer\n", "a new topic");
	CheckEqual(l_shown(l_frame, false), "[AEAD OLD TOPIC 2026-01-01 00:00] dated\n", "an old topic after a newer one");
	fish_aead::test::SetClock(400000000000); // Later than mIRC and Windows can show.
	const auto l_far = l_seal("far");
	fish_aead::test::SetClock(NewYear + 3600);
	CheckEqual(l_shown(l_far, false), "[AEAD WRONG DATE 0000-00-00 00:00] far\n", "a date that cannot be shown");

	// People edit the topic with its mark. Exactly one mark goes away.
	const auto l_edited = [&](const std::string& a_text) { return l_shown(l_seal(a_text), true); };
	const std::string l_now = "[AEAD 2026-01-01 01:00] ";
	for(const std::string l_old : {"[AEAD 2025-12-31 23:59] ", "[AEAD OLD TOPIC 2025-12-31 23:59] ", "[AEAD WRONG DATE 0000-00-00 00:00] ", "[UNAUTHENTICATED] "})
	{
		CheckEqual(l_edited(l_old + "text"), l_now + "text\n", l_old + " is removed");
		CheckEqual(l_edited(l_old + l_old + " text"), l_now + l_old + " text\n", "one " + l_old + " is removed");
		CheckDropped(l_head + l_old, "topic not sent: there is no text after the mark. To clear the topic, remove the mark too.");
	}
	CheckDropped(l_head + "[AEAD 2025-12-31 23:59]", "topic not sent: there is no text after the mark.");
	for(const std::string l_text : {"[AEAD] text", "[AEAD 2025-12-31] text", "[AEAD 2025-12-31 23:59]text", "[AEAD 2025-12-31 23:5x] text", "[AEAD OLD 2025-12-31 23:59] text",
		"[aead 2025-12-31 23:59] text", " [AEAD 2025-12-31 23:59] text", "[AEAD 2025-12-31T23:59] text", "x", "["})
		CheckEqual(l_edited(l_text), l_now + l_text + "\n", "[" + l_text + "] is kept");
	const wchar_t* const l_iniPath = L".\\aead-lines.ini";
	::WritePrivateProfileStringW(L"FiSH", L"aead_mark", L"safe:", l_iniPath);
	CheckEqual(l_edited("text"), "safe: 2026-01-01 01:00 text\n", "a mark without a bracket");
	CheckEqual(l_edited("safe: OLD TOPIC 2025-12-31 23:59 text"), "safe: 2026-01-01 01:00 text\n", "a mark without a bracket is removed");
	::WritePrivateProfileStringW(L"FiSH", L"aead_mark", nullptr, l_iniPath);
}


// "#both" has an AEAD key and a CBC key.
static void TestLegacyTopics()
{
	const std::string l_head = "TOPIC #both :", l_warning = "warning, TOPIC is not protected by AEAD";
	s_echoes.clear();
	Check(Send(l_head + "secret").starts_with(l_head + "+FISH-AEAD1T ") && s_echoes.empty(), "without encrypt_topic, AEAD protects the topic");
	Check(GetBlowIni()->SetSectionBool("Net", "#both", L"encrypt_topic", true), "enable topic encryption");
	std::string l_wire;
	for(const std::string l_text : {"secret", "[UNAUTHENTICATED] secret"})
	{
		s_echoes.clear();
		l_wire = Send("@label=1 " + l_head + l_text);
		Check(l_wire.starts_with("@label=1 " + l_head + "+OK *") && !Contains(l_wire, "secret"), "with encrypt_topic, the legacy key stays in use");
		Check(s_echoes.size() == 1 && Echoed(l_warning), "a legacy topic gives the warning");
		const auto l_cipher = l_wire.substr(9 + l_head.size(), l_wire.size() - 10 - l_head.size());
		CheckEqual(Receive(s_from + l_head + l_cipher), s_from + l_head + "[UNAUTHENTICATED] secret\n", "a legacy topic is decrypted and marked");
		CheckEqual(Receive(":srv 332 me #both " + l_cipher), ":srv 332 me #both :[UNAUTHENTICATED] secret\n", "a legacy topic on join");
	}
	s_echoes.clear();
	const auto l_prefixed = Send(l_head + "+p secret");
	Check(l_prefixed.starts_with(l_head + "+FISH-AEAD1T ") && s_echoes.empty(), "the plaintext prefix never sends a topic in plain text");
	GetBlowIni()->SetInt(L"process_outgoing", 0);
	CheckDropped(l_head + "secret", "topic blocked because outgoing encryption is disabled.");
	GetBlowIni()->SetInt(L"process_outgoing", 1);
	Check(GetBlowIni()->SetSectionBool("Net", "#both", L"encrypt_topic", false), "disable topic encryption");

	// Channels with only a Blowfish key keep the behaviour of 1.2.
	CheckEqual(Send("TOPIC #blowfish :secret"), "TOPIC #blowfish :secret\r\n", "encrypt_topic is off");
	Check(GetBlowIni()->SetSectionBool("Net", "#blowfish", L"encrypt_topic", true), "enable topic encryption");
	l_wire = Send("TOPIC #blowfish :secret");
	Check(l_wire.starts_with("TOPIC #blowfish :+OK ") && !Contains(l_wire, "+OK *"), "encrypt_topic is on");
	const auto l_cipher = l_wire.substr(17, l_wire.size() - 18);
	for(const std::string l_line : {s_from + "TOPIC #blowfish :", std::string(":srv 332 me #blowfish :"), std::string(":srv 322 me #blowfish 5 :")})
	{
		CheckEqual(Receive(l_line + l_cipher), l_line + "secret\n", l_line + " is decrypted without a mark");
		CheckEqual(Receive(l_line + "plain"), l_line + "plain\r\n", l_line + " in plain text is unchanged");
	}
}


// aead_show_old
static void TestOldMessages()
{
	const std::string l_unauthenticated = "[UNAUTHENTICATED] ";
	fish_aead::test::SetClock(NewYear + 86400);
	std::vector<std::pair<std::string, std::string>> l_lines; // the line and what follows its mark
	for(const std::string l_head : {"PRIVMSG #aead :", "NOTICE #aead :", "PRIVMSG Alice :"})
		l_lines.emplace_back(s_from + Lines(Send(l_head + "hello  there"))[0], "hello  there");
	l_lines.emplace_back(s_from + Lines(Send("PRIVMSG #aead :" + Action("waves")))[0], "waves");
	const auto l_receive = [&](size_t a_index, const std::string& a_mark) {
		const auto& [l_line, l_text] = l_lines[a_index];
		const auto l_head = l_line.substr(0, l_line.find(" :+") + 2);
		const bool l_opened = a_mark != l_unauthenticated, l_action = l_opened && a_index == 3;
		CheckEqual(Receive("@time=2026-01-02T00:00:00.000Z " + l_line), "@time=2026-01-02T00:00:00.000Z " + l_head + (l_action ? "\x01""ACTION " : "") + a_mark
			+ (l_opened ? l_text : l_line.substr(l_head.size())) + (l_action ? "\x01" : "") + "\n", a_mark + l_text);
	};
	const std::string l_old = "[AEAD OLD 2026-01-02 00:00] ";

	fish_aead::test::SetClock(NewYear + 86400 + 601);
	for(size_t i = 0; i < l_lines.size(); ++i)
		l_receive(i, l_unauthenticated); // Off by default.
	GetBlowIni()->SetInt(L"aead_show_old", 1);
	for(const int l_drop : {0, 1})
	{
		GetBlowIni()->SetInt(L"aead_drop_plaintext", l_drop);
		for(size_t i = 0; i < l_lines.size(); ++i)
			l_receive(i, l_old);
	}
	GetBlowIni()->SetInt(L"aead_drop_plaintext", 0);

	// Not authentic, from the future, sent by ourselves or of another kind: as before.
	std::string l_changed = l_lines[0].first;
	l_changed[l_changed.size() - 8] = l_changed[l_changed.size() - 8] == 'A' ? 'B' : 'A';
	Check(Contains(Receive(l_changed), " :" + l_unauthenticated + "+FISH-AEAD1 "), "an old frame that was changed");
	auto l_moved = l_lines[0].first;
	l_moved.replace(l_moved.find("PRIVMSG"), 7, "NOTICE");
	Check(Contains(Receive(l_moved), " :" + l_unauthenticated + "+FISH-AEAD1 "), "an old message as a notice");
	fish_aead::test::UsePeer(0);
	const std::string l_own = l_lines[0].first + "\r\n";
	Check(Contains(Result(_OnIncomingIRCLine(Alice, l_own.data(), l_own.size()), l_own), " :" + l_unauthenticated + "+FISH-AEAD1 "), "an old message of our own session");
	fish_aead::test::SetClock(NewYear + 86400 - 601);
	for(size_t i = 0; i < l_lines.size(); ++i)
		l_receive(i, l_unauthenticated);

	// Inside the window nothing changes: accepted once, then refused as a replay, with either value.
	fish_aead::test::SetClock(NewYear + 86400 + 600);
	for(size_t i = 0; i < l_lines.size(); ++i)
	{
		l_receive(i, "[AEAD] ");
		l_receive(i, l_unauthenticated);
	}
	fish_aead::test::SetClock(NewYear + 86400 + 601);
	l_receive(0, l_old);
	GetBlowIni()->SetInt(L"aead_show_old", 0);
	l_receive(0, l_unauthenticated);
	fish_aead::test::SetClock(INT64_MIN);
}


static std::string Export(int (__stdcall *a_function)(HWND, HWND, char*, char*, BOOL, BOOL), const std::string& a_data)
{
	char l_data[4096] = {}, l_parms[16] = {};
	strcpy_s(l_data, a_data.c_str());
	a_function(nullptr, nullptr, l_data, l_parms, FALSE, FALSE);
	return l_data;
}


// A name that can take part in sharing must mean one nick or channel only when it is used in a line.
static void TestShareNames()
{
	int l_nicks = 0, l_channels = 0;
	const std::string l_marks = "~&@%+!#[]{}|\\^`_-:,*?$= \r\x01\x7f\x80\xA0\xC3\xA9\xE9\xFF" "aZ0";
	std::vector<std::string> l_names{""};
	for(size_t l_from = 0, l_length = 1; l_length <= 3; ++l_length)
	{
		const size_t l_to = l_names.size();
		for(size_t i = l_from; i < l_to; ++i)
			for(const char l_char : l_marks)
				l_names.push_back(l_names[i] + l_char);
		l_from = l_to;
	}
	for(const auto& l_name : l_names)
	{
		const std::string l_read = ReadLikeMirc(l_name); // The script passes the name like this.
		if(fish_aead_share::ValidNick(l_read))
		{
			++l_nicks;
			Check(IsOnlyNick(l_read) && KeyNames(l_read).size() == 1 && SplitTargets(l_read).size() == 1 && l_read.find_first_of(" \r") == std::string::npos, "a nick only: [" + l_read + "]");
		}
		if(fish_aead_share::protocol::ValidChannel(l_read))
		{
			++l_channels;
			Check(KeyNames(l_read).size() == 1 && StatusTargetNames(l_read).empty() && SplitTargets(l_read).size() == 1, "one channel only: [" + l_read + "]");
		}
	}
	Check(l_nicks > 1000 && l_channels > 100, "enough names");
	// Nicks that are equal for key sharing are equal for the nick changes too.
	for(const auto& [l_one, l_two] : {std::pair<std::string, std::string>("a[b]\\~", "A{B}|^"), {"Nick", "nICK"}})
		Check(fish_aead_kx::FoldNick(l_one) == fish_aead_kx::FoldNick(l_two) && FoldNick(l_one) == FoldNick(l_two), "the same nick");
}


// The exports for sharing a key, with blow.ini and the connections.
static void TestKeyShare()
{
	const auto l_ini = GetBlowIni();
	const auto l_code = [](const std::string& a_key) { std::string l_result; fish_aead_kx::VerificationCode(a_key, l_result); return l_result; };
	const auto l_verify = [&](const std::string& a_network, const std::string& a_nick, const std::string& a_key) {
		std::string l_tag;
		Check(l_ini->SetAeadKey(a_network, a_nick, a_key) && fish_aead_kx::VerifiedTag(a_key, l_tag) && l_ini->SetAeadVerified(a_network, a_nick, l_tag), "store a verified key");
			CheckEqual(Export(FiSH_AeadVerifyMark, a_network + " " + a_nick + " " + l_code(a_key)), s_engineRegistered ? "ok" : "error", "confirm");
	};
	const std::string l_private(64, 'a'), l_channel(64, 'b'), l_other(64, 'c');
	l_verify("Net", "Carol", l_private);
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Carol"), "error connection", "without the hooks");
	s_engineRegistered = true;
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Carol"), "error unconfirmed", "a mark of an older version");
	l_verify("Net", "Carol", l_private);
	Check(l_ini->SetAeadKey("Net", "#share", l_channel), "store a channel key");
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Carol"), "ok", "check");
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Alice"), "error unverified Both", "not verified, with the key of another nick");
	CheckEqual(Export(FiSH_AeadShare_Check, "Net nobody"), "error none", "no key");
	CheckEqual(Export(FiSH_AeadShare_Check, "Elsewhere Carol"), "error connection", "a network without a connection");
	CheckEqual(Export(FiSH_AeadShare_Check, "Net"), "error invalid", "a missing word");

	// The private key must belong to this contact only.
	l_verify("Net", "Carol_away", l_private);
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Carol"), "ok", "the same key for another nick on the network");
	// A nick change copies the key, never the mark, and does not touch an existing entry.
	CheckEqual(Export(FiSH_CopyAeadKey10, "Net Dora Carol"), "ok", "copy the key");
	Check(l_ini->GetAeadKey("Net", "Dora") == l_private && l_ini->GetAeadVerified("Net", "Dora").empty() && l_ini->GetAeadVerified("Net", "Dora", true).empty(), "the key without a mark");
	Check(Export(FiSH_AeadShare_Check, "Net Dora").starts_with("error unverified Carol"), "the refusal names the other nick");
	std::string l_tag;
	Check(fish_aead_kx::VerifiedTag(l_private, l_tag) && l_ini->SetAeadVerified("Net", "Dora", l_tag), "the copied mark of an older version");
	Check(Export(FiSH_AeadShare_Check, "Net Dora").starts_with("error unconfirmed Carol"), "it does not count for sharing");
	Check(l_ini->SetAeadVerified("Net", "Dora", l_ini->GetAeadVerified("Net", "Carol", true), true), "the mark of the other nick");
	Check(Export(FiSH_AeadShare_Check, "Net Dora").starts_with("error unconfirmed Carol"), "it belongs to one nick");
	Check(Export(FiSH_AeadVerifyMark, "Net Dora " + l_code(l_private)) == "ok" && Export(FiSH_AeadShare_Check, "Net Dora") == "ok"
		&& Export(FiSH_AeadShare_Check, "Net Carol") == "ok", "confirmed for both nicks");
	CheckEqual(Export(FiSH_CopyAeadKey10, "Net Dora Carol"), "error", "an existing key stays");
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Dora"), "ok", "and its own mark too");
	Check(Export(FiSH_DelAeadKey10, "Net Dora") == "ok" && l_ini->GetAeadVerified("Net", "Dora", true).empty(), "removed with its marks");
	Check(l_ini->SetAeadKey("Other", "Carol", std::string(64, 'A')), "store on another network");
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Carol"), "error reused", "the same key on another network");
	Check(Export(FiSH_DelAeadKey10, "Other Carol") == "ok" && l_ini->SetAeadKey("Net", "#leak[1]", l_private), "store for a channel");
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Carol"), "error reused", "the same key for a channel");
	Check(Export(FiSH_DelAeadKey10, "Net #leak[1]") == "ok", "remove");
	for(const std::string l_name : {"+chan", "!chan", "@#ops", "&chan"})
	{
		Check(l_ini->SetAeadKey("Net", l_name, l_private), "store for " + l_name);
		CheckEqual(Export(FiSH_AeadShare_Check, "Net Carol"), "error reused", "the same key for " + l_name);
		Check(Export(FiSH_DelAeadKey10, "Net " + l_name) == "ok", "remove " + l_name);
	}
	CheckEqual(Export(FiSH_AeadShare_Check, "Net Carol"), "ok", "only for nicks again");

	// The code that the user compared, not the key that is stored by now.
	Check(l_ini->SetAeadKey("Net", "Gina", l_other), "a new key after the question");
	CheckEqual(Export(FiSH_AeadVerifyMark, "Net Gina " + l_code(l_private)), "mismatch", "the code of the earlier key");
	Check(l_ini->GetAeadVerified("Net", "Gina").empty() && l_ini->GetAeadVerified("Net", "Gina", true).empty(), "no mark");
	CheckEqual(Export(FiSH_AeadVerifyMark, "Net nobody " + l_code(l_private)), "none", "no key to mark");
	// Another thread stores a key at the same time: before the comparison, or after both marks.
	int l_marked = 0;
	for(int i = 0; i < 300; ++i)
	{
		Check(l_ini->SetAeadKey("Net", "Gina", l_private), "the compared key");
		std::atomic<bool> l_go = false;
		std::thread l_exchange([&] { while(!l_go) {} l_ini->SetAeadKey("Net", "Gina", l_other); });
		l_go = true;
		const std::string l_result = Export(FiSH_AeadVerifyMark, "Net Gina " + l_code(l_private));
		l_exchange.join();
		l_marked += l_result == "ok";
		Check(l_result == "ok" || l_result == "mismatch", "marked or not: " + l_result);
		Check(l_ini->GetAeadKey("Net", "Gina") == l_other && l_ini->GetAeadVerified("Net", "Gina").empty()
			&& l_ini->GetAeadVerified("Net", "Gina", true).empty(), "the new key has no mark");
	}
	std::printf("marked before the other thread: %d of 300\n", l_marked);
	Check(Export(FiSH_DelAeadKey10, "Net Gina") == "ok", "remove");

	// Both sides use this blow.ini: the channel key is replaced before the offer arrives.
	fish_aead::test::UsePeer(0);
	CheckEqual(Export(FiSH_AeadShare_Offer, "1 Net Carol #share " + l_code(l_other)), "error changed", "another key than shown");
	const std::string l_offer = Export(FiSH_AeadShare_Offer, "1 Net Carol #share " + l_code(l_channel));
	Check(l_offer.starts_with("offer +FISH-AEAD1K ") && !Contains(l_offer, l_channel), "an offer");
	const std::string l_text = l_offer.substr(6);
	CheckEqual(Send("NOTICE Carol :" + l_text), "NOTICE Carol :" + l_text + "\r\n", "the offer is sent as it is");
	CheckEqual(Receive(":Carol!u@h NOTICE me :" + l_text), ":Carol!u@h NOTICE me :" + l_text + "\r\n", "the offer reaches the script");
	// The forms that mIRC reads in the same way: the script gets them without a mark too.
	for(const std::string l_line : {": Carol!u@h NOTICE me :" + l_text, " :Carol!u@h NOTICE me :" + l_text, "@time=1  :  Carol!u@h NOTICE me :" + l_text})
		CheckEqual(Receive(l_line), l_line + "\r\n", "[" + l_line.substr(0, 30) + "] reaches the script");
	const std::string l_split = Receive(":Carol!u@h NO\rTICE me :" + l_text);
	Check(Contains(l_split, l_text) && !Contains(l_split, "UNAUTHENTICATED"), "a CR inside");
	// More text behind the frame is no key notice.
	Check(Contains(Receive(":Carol!u@h NOTICE me :" + l_text + " words"), "[UNAUTHENTICATED] "), "text behind a frame is marked");
	// The rules for keys of other networks and for changed nicks do not hold back an offer or an answer.
	const std::string l_offerLine = "NOTICE Carol :" + l_text;
	Check(Export(FiSH_WriteKey10, "raw_bytes Elsewhere Carol cbc:elsewhere") == "ok" && l_ini->SetAeadKey("Elsewhere", "Carol", l_other), "keys on another network");
	CheckEqual(Send(l_offerLine), l_offerLine + "\r\n", "an offer to a contact with keys elsewhere");
	CheckEqual(Receive(":Carol!u@h NOTICE me :" + l_text), ":Carol!u@h NOTICE me :" + l_text + "\r\n", "an offer from this contact");
	Check(Export(FiSH_WriteKey10, "raw_bytes Net Carol cbc:here") == "ok", "a Blowfish key here");
	l_ini->SetInt(L"encrypt_notice", 1);
	CheckEqual(Send(l_offerLine), l_offerLine + "\r\n", "an offer to a contact with a Blowfish key");
	l_ini->SetInt(L"aead_notice", 0);
	CheckEqual(Send(l_offerLine), l_offerLine + "\r\n", "the settings for notices do not matter");
	l_ini->SetInt(L"aead_notice", 1);
	l_ini->SetInt(L"encrypt_notice", 0);
	Check(l_ini->DeleteBlowKey("Net", "Carol") && l_ini->DeleteBlowKey("Elsewhere", "Carol") && l_ini->SetAeadKey("Elsewhere", "Carol", {}), "remove them");
	Receive(":Carol!u@h NICK Carla");
	Check(RenamedKeys("Carla") == KEY_AEAD && Send("PRIVMSG Carla :secret").empty(), "the new nick has no key yet");
	CheckEqual(Send("NOTICE Carla :" + l_text), "NOTICE Carla :" + l_text + "\r\n", "an answer to the new nick");
	Check(Export(FiSH_CopyAeadKey10, "Net Carla Carol") == "ok" && !RenamedKeys("Carla") && Export(FiSH_AeadShare_Check, "Net Carla").starts_with("error unverified "), "the copied key encrypts, but is not verified");
	Check(Export(FiSH_DelAeadKey10, "Net Carla") == "ok", "remove");
	fish_aead::test::UsePeer(1);
	Check(l_ini->SetAeadKey("Net", "#share", l_other), "store another key");
	CheckEqual(Export(FiSH_AeadShare_Receive, "1 Net Carol " + l_text), "offered replace first " + l_code(l_channel) + " #share", "receive");
	CheckEqual(l_ini->GetAeadKey("Net", "#share"), l_other, "nothing is stored yet");
	CheckEqual(Export(FiSH_AeadShare_Pending, "1 Net Carol 0"), "1", "pending");
	CheckEqual(Export(FiSH_AeadShare_Accept, "1 Net Carol #share " + l_code(l_channel) + " 0"), "error exists", "without replace");
	Check(l_ini->SetPlainTextServer("Net", "#share", "irc.test"), "plain text was allowed");
	::SetFileAttributesW(L"aead-lines.ini", FILE_ATTRIBUTE_READONLY);
	CheckEqual(Export(FiSH_AeadShare_Accept, "1 Net Carol #share " + l_code(l_channel) + " 1"), "error store", "a read-only file");
	::SetFileAttributesW(L"aead-lines.ini", FILE_ATTRIBUTE_NORMAL);
	Check(Export(FiSH_AeadShare_Accept, "1 Net Carol #share " + l_code(l_channel) + " 1").starts_with("ok +FISH-AEAD1K "), "accept");
	CheckEqual(l_ini->GetAeadKey("Net", "#share"), l_channel, "the key is stored");
	CheckEqual(l_ini->GetPlainTextServer("Net", "#share"), "", "a shared key ends the permission for plain text");
	Check(l_ini->SetPlainTextServer("Net", "#share", "irc.test"), "allowed again");

	// Rekey, and a new key only replaces the one that was shown.
	CheckEqual(Export(FiSH_AeadShare_Rekey, "1 Net #share " + l_code(l_other) + " 1"), "error changed", "rekey");
	const std::string l_rekeyed = Export(FiSH_AeadShare_Rekey, "1 Net #share " + l_code(l_channel) + " 1");
	CheckEqual(l_rekeyed, "ok " + l_code(l_ini->GetAeadKey("Net", "#share")), "the new code");
	CheckEqual(l_ini->GetPlainTextServer("Net", "#share"), "", "so does a new key");
	CheckEqual(Export(FiSH_AeadShare_Left, "Net Carol #share"), "0", "the old key does not count");
	CheckEqual(Export(FiSH_AeadShare_Unanswered, "1"), "none", "nobody can answer the offer of the old key any more");
	CheckEqual(Export(FiSH_AeadShare_Room, "1 Net #share 2"), "ok", "room");
	CheckEqual(Export(FiSH_AeadShare_Room, "1 Net #share x"), "error full", "no number");
	CheckEqual(Export(FiSH_AeadShare_Nick, "1 Net Carol Caro"), "ok", "nick");
	CheckEqual(Export(FiSH_AeadShare_Reset, "1"), "ok", "reset");
	CheckEqual(Export(FiSH_AeadShare_Unanswered, "1"), "none", "after a reset");
}


int main(int argc, char** argv)
{
	wchar_t l_path[MAX_PATH];
	if(argc < 2 || !OSSL_PROVIDER_load(nullptr, "default") || !OSSL_PROVIDER_load(nullptr, argv[1])
		|| !::GetFullPathNameW(L"aead-lines.ini", MAX_PATH, l_path, nullptr))
		return 1;
	DllMain(nullptr, DLL_PROCESS_ATTACH, nullptr);
	_putenv_s("TZ", "UTC0");
	_tzset();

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
	Check(l_ini->WriteBlowKey("Net", "#blowfish", std::string("old-key")), "store a legacy key without AEAD");
	::WritePrivateProfileStringW(L"FiSH", L"plain_prefix", L"\"+p \"", l_path);
	const std::string l_welcome = ":srv 005 me NETWORK=Net :are supported by this server";
	for(const HANDLE l_socket : {Alice, Bob})
		_OnIncomingIRCLine(l_socket, l_welcome.data(), l_welcome.size());

	TestActions();
	TestNotices();
	TestNoticeExemptions();
	TestLegacyNotices();
	TestMarks();
	TestTopics();
	TestTopicMarks();
	TestLegacyTopics();
	TestOldMessages();
	TestKeyShare();
	TestShareNames();

	if(!s_failures)
		std::puts("AEAD line tests passed.");
	return s_failures ? 1 : 0;
}
