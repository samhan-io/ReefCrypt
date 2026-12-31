// The master password of blow.ini: vectors, the rewrites with a failure at every step, and what
// the engine of fish_10 does with IRC lines while the keys are locked. Built by tests/test-master.ps1.
//
//   master-test <libcrypto-legacy.dll> [fish_10.dll]
//   master-test prepare <libcrypto-legacy.dll> <folder>
//   master-test old <libcrypto-legacy.dll> <folder of a release> <folder>
//   master-test race <libcrypto-legacy.dll> <blow.ini> <part> <n> <name of an event>   (started by itself)
//   master-test memory <libcrypto-legacy.dll> <blow.ini> <folder of fish_10.dll>   (started by itself)
//   master-test crash <libcrypto-legacy.dll> <blow.ini> <set|unlock|change|remove> <step> <n>   (started by itself)
#include "targetver.h"
#include "fish-inject-engine.h"
#undef FISH_INJECT_ENGINE_DLLNAME
#define FISH_INJECT_ENGINE_DLLNAME nullptr // This program stands in for fish_inject.dll.
#include "../fish_10/src/fish-main.cpp"
#include "master_ids.h"
#include <cstdio>
#include <fstream>
#include <functional>
#include <iterator>
#include <random>
#include <sddl.h>
#include <openssl/provider.h>

#pragma comment(lib, "advapi32.lib")

namespace fish_master::test
{
extern bool (*s_step)(const char* a_step, const std::wstring& a_copy);
bool Header(std::wstring_view a_line, std::wstring& ar_name);
}

static HANDLE s_webSocket;
extern "C" __declspec(dllexport) int IsWebSocketConnection(HANDLE a_socket) { return a_socket && a_socket == s_webSocket; }

using State = CBlowIni::MasterState;
using MasterResult = CBlowIni::MasterResult;

static int s_failures = 0, s_checks = 0;
static std::vector<std::string> s_echoes;
static std::wstring s_folder;
static std::string s_context;

static void Check(bool a_ok, const std::string& a_what)
{
	++s_checks;
	if(!a_ok)
	{
		std::fprintf(stderr, "FAIL: %s%s\n", s_context.empty() ? "" : (s_context + ": ").c_str(), a_what.c_str());
		++s_failures;
	}
}

static void CheckEqual(const std::string& a_got, const std::string& a_want, const std::string& a_what)
{
	Check(a_got == a_want, a_what + ": got [" + a_got + "], want [" + a_want + "]");
}

static bool Contains(const std::string& a_text, const std::string& a_part)
{
	return a_text.find(a_part) != std::string::npos;
}

static std::string ReadAll(const std::wstring& a_path)
{
	std::ifstream l_file(a_path.c_str(), std::ios::binary);
	return { std::istreambuf_iterator<char>(l_file), std::istreambuf_iterator<char>() };
}

static void WriteAll(const std::wstring& a_path, const std::string& a_bytes)
{
	std::ofstream l_file(a_path.c_str(), std::ios::binary | std::ios::trunc);
	l_file.write(a_bytes.data(), static_cast<std::streamsize>(a_bytes.size()));
	l_file.close();
	Check(ReadAll(a_path) == a_bytes, "test file written");
}

static bool FileExists(const std::wstring& a_path)
{
	return ::GetFileAttributesW(a_path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// The copies that rewrites left.
static std::vector<std::wstring> Copies(const std::wstring& a_path)
{
	std::vector<std::wstring> l_copies;
	WIN32_FIND_DATAW l_data;
	const HANDLE l_find = ::FindFirstFileW((a_path + L".reefcrypt-*").c_str(), &l_data);
	if(l_find == INVALID_HANDLE_VALUE)
		return l_copies;
	do
		l_copies.push_back(a_path.substr(0, a_path.rfind(L'\\') + 1) + l_data.cFileName);
	while(::FindNextFileW(l_find, &l_data));
	::FindClose(l_find);
	return l_copies;
}

static std::string Replace(std::string a_text, const std::string& a_from, const std::string& a_to)
{
	const auto l_pos = a_text.find(a_from);
	Check(l_pos != std::string::npos, "[" + a_from + "] is in the test text");
	return l_pos == std::string::npos ? a_text : a_text.replace(l_pos, a_from.size(), a_to);
}

static std::string Bytes(int a_from, int a_count)
{
	std::string l_bytes;
	for(int i = 0; i < a_count; ++i)
		l_bytes += static_cast<char>(a_from + i);
	return l_bytes;
}

static const std::string s_aeadHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
static const std::wstring s_password = L"correct horse battery staple", s_otherPassword = L"Tr\u00e8s long mot de passe \u20ac";

struct TypedPassword : fish_master::Password
{
	explicit TypedPassword(const std::wstring& a_text) { Check(Assign(a_text.data(), a_text.size(), true) == Error::None, "test password accepted"); }
};


/* ---- vectors and formats ---- */

static const std::string s_vectorItem = "1,65536,3,4,AAECAwQFBgcICQoLDA0ODw,yRoqtHM27kEccSe1CEgZXC5rRpFM5ReEAGDItQVlfsukobWAZVxI-UQGwA5wPEUs";
static const std::string s_vectorKey = "+MP1 EBESExQVFhcYGRobHB0eH_gtKNExrz1C2H1R-gXy4sNeyhcU7McUVQ";
static const std::string s_vectorAeadKey = "+MP1 EBESExQVFhcYGRobHB0eH7x4a5Qs9mgIhebOQWV5-pqEHDgGCv-uHRNshCIRxuw6_2vZUXQz4gZ93ZQOSXZ3KYTFJoxvtFads-CmcWkxvzAF2GXnngYj7eBNnZe1apcz";

static void TestVectors()
{
	s_context = "vectors";
	using namespace fish_master;
	Check(Argon2Available(), "Argon2id is available in the bundled OpenSSL");
	Secret l_dataKey, l_opened;
	test::QueueRandom(Bytes(0x60, 32));
	Check(GenerateDataKey(l_dataKey), "data key");
	const TypedPassword l_password(s_password), l_wrong(L"correct horse battery stapl3");
	std::string l_item, l_value, l_plain;
	test::QueueRandom(Bytes(0, 16));
	Check(CreateMasterItem(l_password, l_dataKey, l_item), "master item created");
	CheckEqual(l_item, s_vectorItem, "master item");
	Check(OpenMasterItem(l_password, s_vectorItem, l_opened) == OpenResult::Ok && l_opened.bytes == l_dataKey.bytes, "master item opens");
	test::QueueRandom(Bytes(0x10, 16));
	Check(SealValue(l_dataKey, Item::Key, "test-key", l_value), "key sealed");
	CheckEqual(l_value, s_vectorKey, "sealed key");
	test::QueueRandom(Bytes(0x10, 16));
	Check(SealValue(l_dataKey, Item::AeadKey, s_aeadHex, l_value), "AEAD key sealed");
	CheckEqual(l_value, s_vectorAeadKey, "sealed AEAD key");
	Check(OpenValue(l_dataKey, Item::Key, s_vectorKey, l_plain) && l_plain == "test-key", "key opens");
	Check(OpenValue(l_dataKey, Item::AeadKey, s_vectorAeadKey, l_plain) && l_plain == s_aeadHex, "AEAD key opens");

	// Two seals of the same key never look the same.
	std::string l_again;
	Check(SealValue(l_dataKey, Item::Key, "test-key", l_value) && SealValue(l_dataKey, Item::Key, "test-key", l_again) && l_value != l_again, "a new salt for every write");

	l_opened.Wipe();
	Check(OpenMasterItem(l_wrong, s_vectorItem, l_opened) == OpenResult::WrongPassword && l_opened.bytes == Secret().bytes, "a wrong password gives nothing");
	// Any changed character of an entry or of the master item is noticed.
	for(size_t i = 0; i < s_vectorKey.size(); ++i)
	{
		std::string l_changed = s_vectorKey;
		l_changed[i] = l_changed[i] == 'A' ? 'B' : 'A';
		Check(!OpenValue(l_dataKey, Item::Key, l_changed, l_plain), "changed character " + std::to_string(i) + " of an entry");
	}
	for(const size_t i : {2u, 8u, 10u, 12u, 20u, 33u, 36u, 60u, 98u})
	{
		std::string l_changed = s_vectorItem;
		l_changed[i] = l_changed[i] == '3' ? '2' : l_changed[i] == '6' ? '5' : l_changed[i] == '4' ? '5' : l_changed[i] == 'A' ? 'B' : 'A';
		Check(OpenMasterItem(l_password, l_changed, l_opened) != OpenResult::Ok, "changed character " + std::to_string(i) + " of the master item");
	}
	Check(!OpenValue(l_dataKey, Item::AeadKey, s_vectorKey, l_plain) && !OpenValue(l_dataKey, Item::Key, s_vectorAeadKey, l_plain), "key and aead_key cannot be swapped");

	const std::string l_salt = ",AAECAwQFBgcICQoLDA0ODw,", l_wrapped = s_vectorItem.substr(s_vectorItem.rfind(',') + 1);
	for(const std::string l_head : {"1,8192,1,1", "1,262144,10,16"})
		Check(ValidMasterItem(l_head + l_salt + l_wrapped), l_head + " is accepted");
	for(const std::string l_head : {"2,65536,3,4", "1,8191,3,4", "1,262145,3,4", "1,65536,0,4", "1,65536,11,4", "1,65536,3,0", "1,65536,3,17",
		"1,065536,3,4", "1,65536,03,4", "1,+65536,3,4", "1,65536 ,3,4", "1,,3,4", "1,65536,3", "1,9999999999,3,4", "", "1,65536,3,4,5"})
		Check(!ValidMasterItem(l_head + l_salt + l_wrapped), "[" + l_head + "] is damaged");
	for(const std::string& l_item2 : {std::string(), std::string("1"), s_vectorItem + ",", s_vectorItem + "A", s_vectorItem.substr(0, s_vectorItem.size() - 1),
		s_vectorItem + "=", Replace(s_vectorItem, "ODw,", "ODx,"), Replace(s_vectorItem, ",AAEC", ",EC")})
		Check(!ValidMasterItem(l_item2), "[" + l_item2 + "] is damaged");

	for(const std::string l_text : {"+MP1", "+MP1 ", "+MP1 !", "+MP1 AAAA", "+MP2 EBES", "test"})
		Check(!HasSealedForm(l_text) && !OpenValue(l_dataKey, Item::Key, l_text, l_plain), "[" + l_text + "] is not a sealed value");
	Check(!SealValue(l_dataKey, Item::Key, "", l_value) && !SealValue(l_dataKey, Item::Key, std::string(MaxSealedPlaintext + 1, 'x'), l_value), "limits of a sealed value");
	Check(SealValue(l_dataKey, Item::Key, std::string(MaxSealedPlaintext, 'x'), l_value) && l_value.size() < 4095, "the longest value fits in the read buffer");

	// Passwords are compared and hashed in NFC.
	Password l_composed, l_decomposed;
	Check(l_composed.Assign(L"caf\u00e9 cr\u00e8me", 10, true) == Password::Error::None && l_decomposed.Assign(L"cafe\u0301 cre\u0300me", 12, true) == Password::Error::None
		&& l_composed == l_decomposed && l_composed.View() == "caf\xc3\xa9 cr\xc3\xa8me", "NFC and UTF-8");
	Password l_text;
	Check(l_text.Assign(L"1234567", 7, true) == Password::Error::TooShort && l_text.View().empty(), "7 characters");
	Check(l_text.Assign(L"12345678", 8, true) == Password::Error::None, "8 characters");
	Check(l_text.Assign(L"e\u0301234567", 8, true) == Password::Error::TooShort, "7 characters in NFC");
	Check(l_text.Assign(L"1", 1, false) == Password::Error::None && l_text.Assign(L"", 0, false) == Password::Error::TooShort, "any length but none to unlock");
	Check(l_text.Assign(std::wstring(256, L'\u20ac').c_str(), 256, true) == Password::Error::None && l_text.View().size() == 768, "256 characters");
	std::wstring l_emoji;
	for(int i = 0; i < 256; ++i)
		l_emoji += L"\U0001F420";
	Check(l_text.Assign(l_emoji.c_str(), l_emoji.size(), true) == Password::Error::None && l_text.View().size() == 1024, "256 characters outside the BMP");
	Check(l_text.Assign(std::wstring(257, L'x').c_str(), 257, true) == Password::Error::TooLong && l_text.Assign(std::wstring(5000, L'x').c_str(), 5000, true) == Password::Error::TooLong, "too long");
	Check(l_text.Assign(L"1234567\xD800", 8, true) == Password::Error::Invalid, "a lone surrogate");
	s_context.clear();
}


/* ---- standing in for mIRC ---- */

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

static const HANDLE Known = reinterpret_cast<HANDLE>(1), Unknown = reinterpret_cast<HANDLE>(2), Other = reinterpret_cast<HANDLE>(3);

static std::string Result(char* a_result, const std::string& a_line)
{
	const std::string l_result = a_result ? a_result : a_line;
	_FreeString(a_result);
	return l_result;
}

static std::string Send(const std::string& a_line, HANDLE a_socket = Known)
{
	const std::string l_raw = a_line + "\r\n";
	return Result(_OnOutgoingIRCLine(a_socket, l_raw.data(), l_raw.size()), l_raw);
}

static std::string Receive(const std::string& a_line)
{
	const std::string l_raw = a_line + "\r\n";
	return Result(_OnIncomingIRCLine(Known, l_raw.data(), l_raw.size()), l_raw);
}

typedef int(__stdcall* MircFunction)(HWND, HWND, char*, char*, BOOL, BOOL);

static std::string Export(MircFunction a_function, const std::string& a_data)
{
	std::vector<char> l_buffer(8192);
	memcpy(l_buffer.data(), a_data.data(), a_data.size());
	return a_function(nullptr, nullptr, l_buffer.data(), nullptr, FALSE, TRUE) == MIRC_RET_DATA_RETURN ? std::string(l_buffer.data()) : "<none>";
}


/* ---- files ---- */

struct Expected
{
	std::string network, contact, key;
	bool cbc;
	std::string aead;
};

struct TestFile
{
	std::string name, text;
	std::vector<Expected> keys;
	bool plain = false; // Has keys that are not wrapped, so that a removal cannot give the same bytes.
	int hidden = 0; // Open keys in a second section of the same name, which Windows never reads.
};

static std::string Wrapped(const std::string& a_key)
{
	std::string l_value;
	Check(blowfish_encrypt(a_key, l_value, "blowinikey"), "wrap");
	return "+OK " + l_value;
}

static std::string Utf16(const std::string& a_text)
{
	std::string l_result = "\xFF\xFE";
	for(const wchar_t l_char : UnicodeFromCp(CP_ACP, a_text))
	{
		l_result += static_cast<char>(l_char & 255);
		l_result += static_cast<char>(l_char >> 8);
	}
	return l_result;
}

static std::vector<TestFile> TestFiles()
{
	const std::string l_contacts =
		"; contacts\r\n"
		"[Net:#ecb]\r\nkey=" + Wrapped("ecb secret") + "\r\ndate=01/02/2020\r\nencrypt_topic=1\r\n\r\n"
		"[Net:#cbc]\r\nkey=" + Wrapped("cbc secret") + "\r\ncbc=1\r\n"
		"[Net:#aead]\r\naead_key=" + Wrapped(s_aeadHex) + "\r\naead_verified=0123456789abcdef\r\n"
		"[Net:Both]\r\nkey=" + Wrapped("cbc:both secret") + "\r\ncbc=1\r\naead_key=" + Wrapped(s_aeadHex) + "\r\n"
		"[:aead:Net:6e5b615d]\r\naead_key=" + Wrapped(s_aeadHex) + "\r\n"
		"[Net:linked]\r\nAlias=#cbc\r\n";
	const std::vector<Expected> l_keys = {
		{"Net", "#ecb", "ecb secret", false, ""}, {"Net", "#cbc", "cbc secret", true, ""}, {"Net", "#aead", "", false, s_aeadHex},
		{"Net", "Both", "cbc:both secret", true, s_aeadHex}, {"Net", "n[a]", "", false, s_aeadHex}, {"Net", "linked", "cbc secret", true, ""}};
	const std::string l_options = "[FiSH]\r\n; a comment\r\nprocess_incoming=1\r\nplain_prefix=\"+p \"\r\n";
	std::vector<TestFile> l_files;
	l_files.push_back({"UTF-8, no_legacy", l_options + "no_legacy=1\r\nmark_encrypted=\" \xC2\xB7\"\r\n[Net:zo\xEB]\r\nkey=" + Wrapped("utf8 k\xC3\xABy") + "\r\n" + l_contacts, l_keys});
	l_files.back().keys.push_back({"Net", "zo\xC3\xAB", "utf8 k\xC3\xABy", false, ""});
	// ANSI, with a contact and a mark outside ASCII and the [contact] sections of old versions.
	const std::string l_ansi = l_options + "mark_encrypted=\" \xB7\"\r\n[Net:zo\xEB]\r\nkey=" + Wrapped("ansi k\xEBy") + "\r\n[zo\xEB]\r\nkey=" + Wrapped("ansi k\xEBy")
		+ "\r\n[oldnick]\r\nkey=" + Wrapped("global secret") + "\r\ncbc=1\r\n" + l_contacts;
	auto l_ansiKeys = l_keys;
	l_ansiKeys.insert(l_ansiKeys.end(), {{"Net", "zo\xEB", "ansi k\xEBy", false, ""}, {"Net", "oldnick", "global secret", true, ""}});
	l_files.push_back({"ANSI", l_ansi, l_ansiKeys});
	l_files.push_back({"UTF-16", Utf16(l_ansi), l_ansiKeys});
	l_files.push_back({"[FiSH] at the end", l_contacts + l_options, l_keys});
	l_files.push_back({"no [FiSH]", l_contacts, l_keys});
	// Section names that are empty or appear twice, other line ends and spaces.
	std::string l_unusual = "\n[FiSH]\nprocess_incoming=1\n\n[]\nx=1\n[ ]\n; key=x\n" + l_contacts + "[NET:#ECB]\nother=1\n\n\n[Net:last]\ndate=x\n  key  =   " + Wrapped("last secret") + "   \n; end\n";
	for(size_t l_pos = 0; (l_pos = l_unusual.find("[Net:#aead]\r\n", l_pos)) != std::string::npos; l_pos += 5)
		l_unusual.replace(l_pos + 11, 2, "\n");
	l_files.push_back({"unusual lines", l_unusual, l_keys});
	l_files.back().keys.push_back({"Net", "last", "last secret", false, ""});
	// Keys in every form that people type or that old versions wrote.
	TestFile l_plain{"plain keys", l_options + l_contacts + "[Net:p1]\r\nkey=plain secret\r\n[Net:p2]\r\nkey=cbc:plain cbc\r\n[Net:p3]\r\nkey=cbc:plain flag\r\ncbc=1\r\n"
		"[Net:p4]\r\nkey = \" spaced \"\r\n[Net:p5]\r\naead_key=" + s_aeadHex + "\r\n[Net:p6]\r\nkey=" + Wrapped("cbc:wrapped prefix") + "\r\n[p7]\r\nkey=pl\xE4in\r\n[FISH]\r\nkey=ignored", l_keys, true, 1};
	l_plain.keys.insert(l_plain.keys.end(), {{"Net", "p1", "plain secret", false, ""}, {"Net", "p2", "plain cbc", true, ""}, {"Net", "p3", "plain flag", true, ""},
		{"Net", "p4", " spaced ", false, ""}, {"Net", "p5", "", false, s_aeadHex}, {"Net", "p6", "wrapped prefix", true, ""}, {"Net", "p7", "pl\xE4in", false, ""}});
	l_files.push_back(l_plain);
	return l_files;
}


static void CheckKeys(const CBlowIni& a_ini, const TestFile& a_file, const std::string& a_when)
{
	for(const auto& l_key : a_file.keys)
	{
		bool l_cbc = false, l_unreadable = false, l_broken = false;
		CheckEqual(a_ini.GetBlowKey(l_key.network, l_key.contact, l_cbc, &l_unreadable, &l_broken), l_key.key, a_when + ", key of " + l_key.contact);
		Check(l_key.key.empty() || l_cbc == l_key.cbc, a_when + ", mode of " + l_key.contact);
		Check(!l_unreadable && !l_broken, a_when + ", " + l_key.contact + " is readable");
		CheckEqual(a_ini.GetAeadKey(l_key.network, l_key.contact), l_key.aead, a_when + ", AEAD key of " + l_key.contact);
	}
}


static void CheckLocked(const CBlowIni& a_ini, const TestFile& a_file, const std::string& a_when)
{
	Check(a_ini.IsLocked(), a_when + " is locked");
	for(const auto& l_key : a_file.keys)
	{
		bool l_cbc = false, l_unreadable = false, l_broken = false;
		CheckEqual(a_ini.GetBlowKey(l_key.network, l_key.contact, l_cbc, &l_unreadable, &l_broken), "", a_when + ", no key of " + l_key.contact);
		Check(l_unreadable == !l_key.key.empty(), a_when + ", " + l_key.contact + " has an unreadable key");
		CheckEqual(a_ini.GetAeadKey(l_key.network, l_key.contact), l_key.aead.empty() ? "" : "invalid", a_when + ", AEAD key of " + l_key.contact);
		CheckEqual(a_ini.KeyState(l_key.network, l_key.contact), l_key.aead.empty() ? "legacy" : l_key.key.empty() ? "aead" : "both", a_when + ", state of " + l_key.contact);
		Check(a_ini.HasStoredKey("", l_key.contact), a_when + ", " + l_key.contact + " without a known network");
	}
	Check(!a_ini.HasStoredKey("Net", "nobody") && !a_ini.HasStoredKey("", "nobody"), a_when + ", a contact without a key");
}


// Nothing that opens a key without the password is left in the file.
static void CheckProtected(const std::wstring& a_path, const TestFile& a_file, const std::string& a_when)
{
	std::string l_text = ReadAll(a_path);
	if(l_text.starts_with("\xFF\xFE"))
		std::erase(l_text, '\0');
	Check(!Contains(l_text, "key=+OK ") && !Contains(l_text, "key = \"") && !Contains(l_text, s_aeadHex) && !Contains(l_text, "key=plain") && !Contains(l_text, "key=cbc:"), a_when + ": no open key is left");
	Check(Contains(l_text, "master=1,65536,3,4,"), a_when + ": the master item is there");
	Check(ReadAll(a_path).substr(0, 2) == a_file.text.substr(0, 2), a_when + ": the encoding is the same");
}


static std::wstring NewFile(const TestFile& a_file)
{
	static int ls_number = 0;
	const std::wstring l_path = s_folder + L"\\blow" + std::to_wstring(++ls_number) + L".ini";
	WriteAll(l_path, a_file.text);
	return l_path;
}


static void TestLifeCycle()
{
	const TypedPassword l_password(s_password), l_other(s_otherPassword);
	for(const auto& l_file : TestFiles())
	{
		s_context = l_file.name;
		const std::wstring l_path = NewFile(l_file);
		CBlowIni l_ini(l_path);
		Check(l_ini.GetMasterState() == State::Off, "off at first");
		CheckKeys(l_ini, l_file, "off");
		Check(ReadAll(l_path) == l_file.text, "reading changes nothing");
		for(const auto l_result : {l_ini.UnlockMaster(l_password).result, l_ini.ChangeMaster(l_password, l_other).result, l_ini.RemoveMaster(l_password).result})
			Check(l_result == MasterResult::WrongState, "nothing to unlock, change or remove");

		const auto l_set = l_ini.SetMaster(l_password);
		Check(l_set.result == MasterResult::Ok && l_set.protectedKeys >= 6 && l_set.openKeys == l_file.hidden, "set");
		Check(l_ini.GetMasterState() == State::Unlocked, "unlocked after setting it");
		CheckKeys(l_ini, l_file, "set");
		CheckProtected(l_path, l_file, "set");
		Check(l_ini.SetMaster(l_other).result == MasterResult::WrongState, "set twice");

		CBlowIni l_restarted(l_path);
		Check(l_restarted.GetMasterState() == State::Locked, "locked after a restart");
		CheckLocked(l_restarted, l_file, "restarted");
		const std::string l_bytes = ReadAll(l_path);
		Check(l_restarted.UnlockMaster(l_other).result == MasterResult::WrongPassword && l_restarted.IsLocked(), "wrong password");
		Check(l_restarted.ChangeMaster(l_other, l_password).result == MasterResult::WrongPassword, "change with a wrong password");
		Check(l_restarted.RemoveMaster(l_other).result == MasterResult::WrongPassword, "remove with a wrong password");
		Check(ReadAll(l_path) == l_bytes, "a wrong password changes nothing");
		const auto l_unlocked = l_restarted.UnlockMaster(l_password);
		Check(l_unlocked.result == MasterResult::Ok && l_unlocked.protectedKeys == 0 && l_unlocked.openKeys == l_file.hidden && ReadAll(l_path) == l_bytes, "unlock");
		CheckKeys(l_restarted, l_file, "unlocked");
		l_restarted.LockMaster();
		CheckLocked(l_restarted, l_file, "locked again");
		// Another copy of mIRC with the same file is not affected.
		CheckKeys(l_ini, l_file, "the first instance");

		Check(l_restarted.ChangeMaster(l_password, l_other).result == MasterResult::Ok, "change");
		CheckKeys(l_restarted, l_file, "changed");
		CheckProtected(l_path, l_file, "changed");
		const auto l_line = l_bytes.find("master=1,");
		if(l_line != std::string::npos)
			Check(Replace(ReadAll(l_path), ReadAll(l_path).substr(l_line, s_vectorItem.size() + 7), l_bytes.substr(l_line, s_vectorItem.size() + 7)) == l_bytes, "a change replaces one line");
		CheckLocked(l_ini, l_file, "the first instance after the change");
		Check(l_ini.UnlockMaster(l_password).result == MasterResult::WrongPassword && l_ini.UnlockMaster(l_other).result == MasterResult::Ok, "only the new password opens it");

		Check(l_ini.RemoveMaster(l_other).result == MasterResult::Ok && l_ini.GetMasterState() == State::Off, "remove");
		CheckKeys(l_ini, l_file, "removed");
		CheckKeys(l_restarted, l_file, "removed by another instance");
		Check(l_restarted.GetMasterState() == State::Off, "the other instance sees it");
		if(!l_file.plain && l_file.name != "no [FiSH]")
			Check(ReadAll(l_path) == l_file.text, "removing it restores the file byte for byte");
		Check(!Contains(ReadAll(l_path), "+MP1"), "no protected key is left");
		Check(Copies(l_path).empty(), "no copy is left");
	}
	s_context.clear();
}


/* ---- failures ---- */

static std::string s_failStep;
static int s_failNumber = 0, s_seen = 0;
static std::function<bool(const std::wstring&)> s_failAction;

static bool FailStep(const char* a_step, const std::wstring& a_copy)
{
	if(s_failStep != a_step || ++s_seen != s_failNumber)
		return true;
	return s_failAction(a_copy);
}

enum class Operation { Set, Unlock, Change, Remove };
static const std::pair<const char*, Operation> s_operations[] = {
	{"set", Operation::Set}, {"unlock", Operation::Unlock}, {"change", Operation::Change}, {"remove", Operation::Remove}};

static CBlowIni::MasterChange Run(const CBlowIni& a_ini, Operation a_operation)
{
	const TypedPassword l_password(s_password), l_other(s_otherPassword);
	switch(a_operation)
	{
	case Operation::Set: return a_ini.SetMaster(l_password);
	case Operation::Unlock: return a_ini.UnlockMaster(l_password);
	case Operation::Change: return a_ini.ChangeMaster(l_password, l_other);
	default: return a_ini.RemoveMaster(l_password);
	}
}

// The file each operation starts from.
static TestFile StartFile(Operation a_operation)
{
	TestFile l_file = TestFiles()[1];
	if(a_operation == Operation::Set)
		return l_file;
	const std::wstring l_path = NewFile(l_file);
	Check(CBlowIni(l_path).SetMaster(TypedPassword(s_password)).result == MasterResult::Ok, "start file");
	l_file.text = ReadAll(l_path);
	if(a_operation == Operation::Unlock)
	{
		// Keys added by hand, which the next unlock protects.
		l_file.text += "[Net:manual]\r\nkey=typed secret\r\n[Net:manual2]\r\naead_key=" + s_aeadHex + "\r\n";
		l_file.keys.insert(l_file.keys.end(), {{"Net", "manual", "typed secret", false, ""}, {"Net", "manual2", "", false, s_aeadHex}});
	}
	return l_file;
}

// Whatever happened, one of the two passwords, or none, opens every key.
static bool OpensEverything(const std::wstring& a_path, const TestFile& a_file, const std::string& a_when)
{
	const CBlowIni l_ini(a_path);
	const State l_state = l_ini.GetMasterState();
	for(const auto& l_copy : Copies(a_path))
	{
		const auto l_text = ReadAll(l_copy);
		Check(l_state == State::Off && (Contains(l_text, "+MP1 ") || Contains(l_text, "master=1")), a_when + ": the copy is removed at the next start, unless it is protected and blow.ini is not");
		::DeleteFileW(l_copy.c_str());
	}
	if(l_state == State::Locked)
	{
		const bool l_old = l_ini.UnlockMaster(TypedPassword(s_password)).result == MasterResult::Ok;
		const bool l_new = !l_old && l_ini.UnlockMaster(TypedPassword(s_otherPassword)).result == MasterResult::Ok;
		Check(l_old || l_new, a_when + ": a password opens the file");
	}
	else
		Check(l_state == State::Off, a_when + ": the file is protected or not, never damaged");
	const int l_before = s_failures;
	CheckKeys(l_ini, a_file, a_when);
	return s_failures == l_before;
}

static const char* const s_steps[] = {"copy", "permissions", "entry", "master", "verify", "flush", "swap"};

static void TestInjectedFailures()
{
	struct Damage
	{
		const char* name;
		std::function<bool(const std::wstring&)> action;
		bool mayPass; // The damage may hit a place that the step writes afterwards.
	};
	const Damage l_damages[] = {
		{"the call fails", [](const std::wstring&) { return false; }, false},
		{"the copy is cut in half", [](const std::wstring& a_copy) { const auto l_bytes = ReadAll(a_copy); WriteAll(a_copy, l_bytes.substr(0, l_bytes.size() / 2)); return true; }, false},
		{"the copy is empty", [](const std::wstring& a_copy) { WriteAll(a_copy, ""); return true; }, false},
		{"the copy is gone", [](const std::wstring& a_copy) { ::DeleteFileW(a_copy.c_str()); return true; }, false},
		{"one letter of a key changes", [](const std::wstring& a_copy) {
			auto l_bytes = ReadAll(a_copy);
			const auto l_pos = l_bytes.find("\r\nkey=") + 6 + 20;
			l_bytes[l_pos] = l_bytes[l_pos] == 'a' ? 'b' : 'a';
			WriteAll(a_copy, l_bytes);
			return true; }, true},
		{"another line changes", [](const std::wstring& a_copy) { WriteAll(a_copy, Replace(ReadAll(a_copy), "; a comment", "; another comment")); return true; }, false},
	};
	for(const auto& [l_name, l_operation] : s_operations)
	{
		const TestFile l_file = StartFile(l_operation);
		for(const char* l_step : s_steps)
		{
			if((l_operation == Operation::Change && !strcmp(l_step, "entry")) || (l_operation == Operation::Unlock && !strcmp(l_step, "master")))
				continue;
			for(const auto& l_damage : l_damages)
			{
				s_context = std::string(l_name) + ", " + l_step + ", " + l_damage.name;
				// The keys are written with the whole text, so earlier damage to the text is gone then.
				const bool l_repaired = !strcmp(l_step, "permissions") && l_operation != Operation::Change;
				const std::wstring l_path = NewFile(l_file);
				const CBlowIni l_ini(l_path);
				s_failStep = l_step;
				s_failNumber = 1;
				s_seen = 0;
				s_failAction = l_damage.action;
				fish_master::test::s_step = FailStep;
				const auto l_change = Run(l_ini, l_operation);
				fish_master::test::s_step = nullptr;
				Check(s_seen >= 1, "the step was reached");
				if(l_operation == Operation::Unlock && l_repaired && l_change.protectedKeys == 2)
					Check(l_change.openKeys == 0 && ReadAll(l_path) != l_file.text, "protected");
				else if(l_operation == Operation::Unlock)
				{
					// The keys themselves are unlocked, only the new protection failed.
					Check(l_change.result == MasterResult::Ok && l_change.protectedKeys == 0 && l_change.openKeys == 2, "unlocked, and the open keys are reported");
					CheckKeys(l_ini, l_file, "after the failure");
				}
				else if(l_change.result == MasterResult::Ok)
					Check(l_damage.mayPass || l_repaired, "the failure is noticed");
				else
					Check(l_change.result == MasterResult::File || l_change.result == MasterResult::Unreadable || l_change.result == MasterResult::Failed, "reported");
				if(l_change.result != MasterResult::Ok || (l_operation == Operation::Unlock && !l_change.protectedKeys))
					Check(ReadAll(l_path) == l_file.text, "the file is untouched");
				Check(Copies(l_path).empty(), "the copy is deleted");
				OpensEverything(l_path, l_file, "after a restart");
				// The operation works once the cause is gone.
				if(l_change.result != MasterResult::Ok)
				{
					Check(Run(l_ini, l_operation).result == MasterResult::Ok, "the next try works");
					CheckKeys(l_ini, l_file, "after the next try");
				}
			}
		}
	}
	s_context.clear();
}


// A real crash: this program starts itself, and the child ends itself in the middle of the work.
static void TestCrashes(const std::wstring& a_provider)
{
	wchar_t l_self[MAX_PATH];
	::GetModuleFileNameW(nullptr, l_self, MAX_PATH);
	for(const auto& [l_name, l_operation] : s_operations)
	{
		const TestFile l_file = StartFile(l_operation);
		int l_crashes = 0, l_replaced = 0;
		for(const char* l_step : {"copy", "permissions", "entry", "master", "verify", "flush", "swap", "done"})
		{
			for(int l_number = 1; l_number <= 12; ++l_number)
			{
				s_context = std::string(l_name) + ", crash at " + l_step + " " + std::to_string(l_number);
				const std::wstring l_path = NewFile(l_file);
				std::wstring l_command = L"\"" + std::wstring(l_self) + L"\" crash \"" + a_provider + L"\" \"" + l_path + L"\" "
					+ UnicodeFromCp(CP_ACP, l_name) + L" " + UnicodeFromCp(CP_ACP, l_step) + L" " + std::to_wstring(l_number);
				STARTUPINFOW l_startup{sizeof(l_startup)};
				PROCESS_INFORMATION l_process{};
				DWORD l_code = 0;
				Check(::CreateProcessW(nullptr, l_command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &l_startup, &l_process) != 0, "child started");
				::WaitForSingleObject(l_process.hProcess, 60000);
				::GetExitCodeProcess(l_process.hProcess, &l_code);
				::CloseHandle(l_process.hThread);
				::CloseHandle(l_process.hProcess);
				if(l_code != 77)
				{
					Check(l_code == 0, "the child ends in the planned way");
					break; // This step does not come that often.
				}
				++l_crashes;
				if(!strcmp(l_step, "done"))
					++l_replaced;
				else
					Check(ReadAll(l_path) == l_file.text, "the old file is still in place");
				OpensEverything(l_path, l_file, "after a restart");
			}
		}
		Check(l_crashes >= 7 && l_replaced == 1, "the child crashed at every step");
	}
	s_context.clear();
}


/* ---- several copies of mIRC with one blow.ini ---- */

static HANDLE StartChild(const wchar_t* a_mode, const std::wstring& a_provider, const std::wstring& a_arguments)
{
	wchar_t l_self[MAX_PATH];
	::GetModuleFileNameW(nullptr, l_self, MAX_PATH);
	std::wstring l_command = L"\"" + std::wstring(l_self) + L"\" " + a_mode + L" \"" + a_provider + L"\" " + a_arguments;
	STARTUPINFOW l_startup{sizeof(l_startup)};
	PROCESS_INFORMATION l_process{};
	Check(::CreateProcessW(nullptr, l_command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &l_startup, &l_process) != 0, "child started");
	::CloseHandle(l_process.hThread);
	return l_process.hProcess;
}

static DWORD EndOf(HANDLE a_process)
{
	DWORD l_code = 0;
	Check(::WaitForSingleObject(a_process, 120000) == WAIT_OBJECT_0, "the child ends");
	::GetExitCodeProcess(a_process, &l_code);
	::CloseHandle(a_process);
	return l_code;
}

// The key that a child stores for a contact of its own.
static std::string RaceKey(const std::string& a_contact) { return "secret of " + a_contact; }
constexpr int RaceKeys = 40, RaceTurns = 6;

// Part of a race. All children start at the same moment.
static int RaceChild(wchar_t** argv)
{
	const std::string l_part = UnicodeToCp(CP_ACP, argv[4]), l_number = UnicodeToCp(CP_ACP, argv[5]);
	const HANDLE l_event = ::OpenEventW(SYNCHRONIZE, FALSE, argv[6]);
	const CBlowIni l_ini(argv[3]);
	const TypedPassword l_password(s_password), l_other(s_otherPassword);
	fish_master::Argon2Available();
	if(!l_event || ::WaitForSingleObject(l_event, 30000) != WAIT_OBJECT_0)
		return 100;
	if(l_part == "set")
		return static_cast<int>(l_ini.SetMaster(l_number == "1" ? l_password : l_other).result);
	if(l_part == "change")
	{
		if(l_ini.UnlockMaster(l_password).result == MasterResult::Ok)
			return static_cast<int>(l_ini.ChangeMaster(l_password, TypedPassword(L"new password " + std::wstring(argv[5]))).result);
		return static_cast<int>(MasterResult::WrongPassword);
	}
	if(l_part == "turn") // Turns the password on and off all the time.
	{
		int l_done = 0;
		for(int i = 0; i < 200 && l_done < RaceTurns; ++i)
		{
			const auto l_result = i % 2 ? l_ini.RemoveMaster(l_password).result : l_ini.SetMaster(l_password).result;
			l_done += l_result == MasterResult::Ok;
			if(l_result == MasterResult::Unreadable || l_result == MasterResult::Damaged || l_result == MasterResult::Orphaned || l_result == MasterResult::WrongPassword)
				return 110 + static_cast<int>(l_result);
		}
		return l_done == RaceTurns ? 0 : 101;
	}
	if(l_part == "write") // Stores keys, and only believes what it is told.
	{
		for(int i = 0; i < RaceKeys; ++i)
		{
			const std::string l_contact = "w" + l_number + "_" + std::to_string(i);
			const DWORD l_start = ::GetTickCount();
			while(!(i % 2 ? l_ini.SetAeadKey("Net", l_contact, s_aeadHex) : l_ini.WriteBlowKey("Net", l_contact, RaceKey(l_contact))))
			{
				if(::GetTickCount() - l_start > 60000)
					return 102;
				if(l_ini.GetMasterState() == State::Locked)
					l_ini.UnlockMaster(l_password);
			}
		}
		return 0;
	}
	if(l_part == "read") // A contact with a key never looks like one without.
	{
		const DWORD l_start = ::GetTickCount();
		while(::GetTickCount() - l_start < 4000)
		{
			for(const std::string l_contact : {"#ecb", "linked", "oldnick"})
			{
				const auto l_key = FindTargetKey(l_ini, "Net", l_contact);
				if(!l_key.Exists() || (!l_key.key.empty() && l_key.key != "ecb secret" && l_key.key != "cbc secret" && l_key.key != "global secret"))
					return 103;
			}
			if(l_ini.GetAeadKey("Net", "#aead").empty() && !l_ini.HasAeadKeyForTarget("#aead"))
				return 104;
			if(l_ini.GetMasterState() == State::Orphaned)
				return 105;
		}
		return 0;
	}
	return 107;
}

// Starts the parts together and returns their exit codes.
static std::vector<DWORD> Race(const std::wstring& a_provider, const std::wstring& a_path, const std::vector<std::wstring>& a_parts)
{
	static int ls_race = 0;
	const std::wstring l_name = L"ReefCryptRace" + std::to_wstring(::GetCurrentProcessId()) + L"_" + std::to_wstring(++ls_race);
	const HANDLE l_event = ::CreateEventW(nullptr, TRUE, FALSE, l_name.c_str());
	std::vector<HANDLE> l_children;
	for(size_t i = 0; i < a_parts.size(); ++i)
		l_children.push_back(StartChild(L"race", a_provider, L"\"" + a_path + L"\" " + a_parts[i] + L" " + std::to_wstring(i + 1) + L" " + l_name));
	::Sleep(120 + ls_race % 5 * 10);
	::SetEvent(l_event);
	std::vector<DWORD> l_codes;
	for(const HANDLE l_child : l_children)
		l_codes.push_back(EndOf(l_child));
	::CloseHandle(l_event);
	return l_codes;
}

// No key is stored in the form of the other state.
static void CheckForms(const std::wstring& a_path, const std::string& a_when)
{
	const std::string l_text = ReadAll(a_path);
	const bool l_protected = Contains(l_text, "\nmaster=1,");
	Check(!Contains(l_text, l_protected ? "key=+OK " : "+MP1 "), a_when + ": every key has the form of the file");
	Check(Copies(a_path).empty(), a_when + ": no copy is left");
}

static void TestRaces(const std::wstring& a_provider)
{
	const TestFile l_open = TestFiles()[1], l_protected = StartFile(Operation::Remove);
	constexpr DWORD Ok = static_cast<DWORD>(MasterResult::Ok);
	int l_wins[2] = {};
	for(int l_round = 0; l_round < 40; ++l_round)
	{
		s_context = "two set it, round " + std::to_string(l_round);
		const std::wstring l_path = NewFile(l_open);
		const auto l_codes = Race(a_provider, l_path, {L"set", L"set"});
		Check((l_codes[0] == Ok) != (l_codes[1] == Ok), "exactly one is told that its password is set");
		const int l_loser = l_codes[0] == Ok, l_winner = !l_loser;
		++l_wins[l_winner];
		Check(l_codes[l_loser] == static_cast<DWORD>(MasterResult::WrongState), "the other is told why not");
		const CBlowIni l_ini(l_path);
		Check(l_ini.UnlockMaster(TypedPassword(l_winner ? s_password : s_otherPassword)).result == MasterResult::WrongPassword
			&& l_ini.UnlockMaster(TypedPassword(l_winner ? s_otherPassword : s_password)).result == MasterResult::Ok, "exactly that password opens the file");
		CheckKeys(l_ini, l_open, "afterwards");
		CheckForms(l_path, "afterwards");
	}
	for(int l_round = 0; l_round < 20; ++l_round)
	{
		s_context = "two change it, round " + std::to_string(l_round);
		const std::wstring l_path = NewFile(l_protected);
		const auto l_codes = Race(a_provider, l_path, {L"change", L"change"});
		Check((l_codes[0] == Ok) != (l_codes[1] == Ok), "exactly one is told that its password is set");
		const CBlowIni l_ini(l_path);
		Check(l_ini.UnlockMaster(TypedPassword(L"new password " + std::to_wstring(l_codes[0] == Ok ? 1 : 2))).result == MasterResult::Ok, "exactly that password opens the file");
		CheckKeys(l_ini, l_protected, "afterwards");
		CheckForms(l_path, "afterwards");
	}
	for(int l_round = 0; l_round < 8; ++l_round)
	{
		s_context = "set and remove, two writers and a reader, round " + std::to_string(l_round);
		TestFile l_file = l_open;
		const std::wstring l_path = NewFile(l_file);
		const auto l_codes = Race(a_provider, l_path, {L"turn", L"write", L"write", L"read"});
		for(size_t i = 0; i < l_codes.size(); ++i)
			CheckEqual(std::to_string(l_codes[i]), "0", "result of part " + std::to_string(i + 1));
		for(const std::string l_writer : {"2", "3"})
		{
			for(int i = 0; i < RaceKeys; ++i)
			{
				const std::string l_contact = "w" + l_writer + "_" + std::to_string(i);
				l_file.keys.push_back({"Net", l_contact, i % 2 ? "" : RaceKey(l_contact), false, i % 2 ? s_aeadHex : ""});
			}
		}
		const CBlowIni l_ini(l_path);
		if(l_ini.GetMasterState() != State::Off)
			Check(l_ini.UnlockMaster(TypedPassword(s_password)).result == MasterResult::Ok, "the password opens the file");
		CheckKeys(l_ini, l_file, "no key is lost");
		CheckForms(l_path, "afterwards");
	}
	std::printf("Races: 40 rounds of two \"set\" (%d and %d wins), 20 of two \"change\", 8 of set and remove with writers and a reader.\n", l_wins[0], l_wins[1]);
	s_context.clear();
}


static int s_blockedWrites = 0;

// The same in a fixed order: at every step of a rewrite, somebody else wants to write.
static void TestForcedOrder()
{
	CBlowIni::OnWriteBlocked = [] { ++s_blockedWrites; };
	for(const auto& [l_name, l_operation] : s_operations)
	{
		const TestFile l_file = StartFile(l_operation);
		for(const char* l_step : s_steps)
		{
			s_context = std::string(l_name) + ", another mIRC at " + l_step;
			const std::wstring l_path = NewFile(l_file);
			const CBlowIni l_ini(l_path);
			static const CBlowIni* ls_other;
			const CBlowIni l_other(l_path);
			ls_other = &l_other;
			s_failStep = l_step, s_failNumber = 1, s_seen = 0;
			static std::string ls_seen;
			ls_seen.clear();
			s_failAction = [](const std::wstring&) {
				std::thread([] {
					CBlowIni::WriteLock l_write;
					ls_other->LockForWriting(l_write, 50, false);
					ls_seen = l_write ? "lock " : "";
					bool l_cbc = false;
					if(!ls_other->GetBlowKey("Net", "#ecb", l_cbc).empty() || ls_other->IsLocked())
						ls_seen += "key ";
				}).join();
				return true;
			};
			fish_master::test::s_step = FailStep;
			const auto l_change = Run(l_ini, l_operation);
			fish_master::test::s_step = nullptr;
			Check(l_change.result == MasterResult::Ok, "done");
			if(s_seen)
				CheckEqual(ls_seen, "key ", "nobody else can write, but reading works");
			OpensEverything(l_path, l_file, "afterwards");
		}
	}

	const TestFile l_file = StartFile(Operation::Unlock);
	const std::wstring l_path = NewFile(l_file), l_offPath = NewFile(TestFiles()[1]);
	const CBlowIni l_ini(l_path), l_locked(l_path), l_off(l_offPath);
	Check(l_ini.UnlockMaster(TypedPassword(s_password)).result == MasterResult::Ok, "unlock");
	WriteAll(l_path, l_file.text);
	for(const bool l_abandoned : {false, true})
	{
		s_context = l_abandoned ? "abandoned mutex" : "mutex in use";
		// The thread has the mutex of both files. Then it returns them, or ends without doing so.
		const HANDLE l_ready = ::CreateEventW(nullptr, TRUE, FALSE, nullptr), l_end = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
		std::thread l_thread([&] {
			std::vector<CBlowIni::WriteLock*> l_held;
			for(const auto* l_other : {new CBlowIni(l_path), new CBlowIni(l_offPath)})
			{
				auto* const l_write = new CBlowIni::WriteLock;
				l_other->LockForWriting(*l_write);
				Check(!!*l_write, "locked");
				if(!l_abandoned)
					l_held.push_back(l_write);
			}
			::SetEvent(l_ready);
			::WaitForSingleObject(l_end, INFINITE);
			for(auto* l_write : l_held)
				delete l_write;
		});
		::WaitForSingleObject(l_ready, INFINITE);
		if(!l_abandoned)
		{
			const std::string l_before = ReadAll(l_path);
			s_blockedWrites = 0;
			const DWORD l_start = ::GetTickCount();
			Check(!l_ini.WriteBlowKey("Net", "x", std::string("secret")), "no key is written");
			const DWORD l_time = ::GetTickCount() - l_start;
			Check(l_time >= 2900 && l_time < 5000, "the time limit is kept: " + std::to_string(l_time));
			Check(s_blockedWrites == 1, "the user is told once");
			Check(!l_ini.SetAeadKey("Net", "x", s_aeadHex) && !l_ini.DeleteBlowKey("Net", "#ecb") && !l_ini.SetInt(L"x", 1) && !l_ini.SetString("x", "1"), "nothing else is written");
			Check(l_ini.GetAeadKey("Net", "#aead") == s_aeadHex && !l_ini.IsLocked(), "reading works");
			const auto l_unlocked = l_locked.UnlockMaster(TypedPassword(s_password));
			Check(l_unlocked.result == MasterResult::Ok && l_unlocked.openKeys == 2, "unlocking works, and the open keys are reported");
			Check(l_ini.ChangeMaster(TypedPassword(s_password), TypedPassword(s_otherPassword)).result == MasterResult::Busy && l_ini.RemoveMaster(TypedPassword(s_password)).result == MasterResult::Busy
				&& l_off.SetMaster(TypedPassword(s_password)).result == MasterResult::Busy, "the operations say why they fail");
			Check(ReadAll(l_path) == l_before, "the file is untouched");
		}
		::SetEvent(l_end);
		l_thread.join();
		Check(l_ini.WriteBlowKey("Net", "x", std::string("secret")), "afterwards, keys are written again");
		::CloseHandle(l_ready);
		::CloseHandle(l_end);
	}
	CBlowIni::OnWriteBlocked = nullptr;
	s_context.clear();
}


// Every way to write the path of the same file leads to the same mutex.
static void TestSpellings()
{
	s_context = "spellings of the path";
	const std::wstring l_folder = s_folder + L"\\Folder with a long name", l_link = s_folder + L"\\junction", l_path = l_folder + L"\\long name of blow.ini";
	::CreateDirectoryW(l_folder.c_str(), nullptr);
	std::wstring l_upper = l_path, l_slashes = l_path;
	std::ranges::replace(l_slashes, L'\\', L'/');
	::CharUpperW(l_upper.data());
	_wsystem((L"mklink /j \"" + l_link + L"\" \"" + l_folder + L"\" >nul").c_str());
	std::vector<std::pair<std::string, std::wstring>> l_spellings = {{"upper case", l_upper}, {"slashes", l_slashes}, {"dots", l_folder + L"\\.\\..\\Folder with a long name\\long name of blow.ini"},
		{"relative", L"files\\Folder with a long name\\long name of blow.ini"}, {"junction", l_link + L"\\long name of blow.ini"}, {"long path", L"\\\\?\\" + l_path}};
	wchar_t l_drive[] = L"B:";
	while(l_drive[0] <= L'Z' && ::GetDriveTypeW((std::wstring(l_drive) + L"\\").c_str()) != DRIVE_NO_ROOT_DIR)
		++l_drive[0];
	Check(::DefineDosDeviceW(0, l_drive, l_folder.c_str()) != 0, "a drive letter for the folder");
	l_spellings.push_back({"subst", std::wstring(l_drive) + L"\\long name of blow.ini"});
	for(const bool l_exists : {false, true})
	{
		if(l_exists)
		{
			WriteAll(l_path, TestFiles()[1].text);
			wchar_t l_short[MAX_PATH] = {};
			if(::GetShortPathNameW(l_path.c_str(), l_short, MAX_PATH) && l_path != l_short)
				l_spellings.push_back({"short names", l_short});
			if(_wsystem((L"mklink \"" + l_link + L".ini\" \"" + l_path + L"\" >nul 2>nul").c_str()) == 0)
				l_spellings.push_back({"symbolic link", l_link + L".ini"});
		}
		const CBlowIni l_ini(l_path), l_different(l_folder + L"\\another.ini");
		CBlowIni::WriteLock l_write;
		l_ini.LockForWriting(l_write);
		Check(!!l_write, "locked");
		std::thread([&] {
			for(const auto& [l_name, l_spelling] : l_spellings)
			{
				CBlowIni::WriteLock l_second;
				CBlowIni(l_spelling).LockForWriting(l_second, 20, false);
				Check(!l_second, l_name + (l_exists ? "" : ", no file yet"));
			}
			CBlowIni::WriteLock l_second;
			l_different.LockForWriting(l_second, 20, false);
			Check(!!l_second, "another file has its own mutex");
		}).join();
	}
	::DefineDosDeviceW(DDD_REMOVE_DEFINITION, l_drive, nullptr);
	::RemoveDirectoryW(l_link.c_str());
	std::printf("Spellings of a path with one mutex:");
	for(const auto& l_spelling : l_spellings)
		std::printf(" %s,", l_spelling.first.c_str());
	std::printf(" as expected.\n");
	s_context.clear();
}


static void TestLargeFile()
{
	s_context = "3000 contacts";
	TestFile l_file{"", "[FiSH]\r\nprocess_incoming=1\r\n", {}};
	for(int i = 0; i < 3000; ++i)
	{
		const std::string l_contact = "nick" + std::to_string(i), l_key = "secret " + std::to_string(i);
		l_file.text += "[Net:" + l_contact + "]\r\nkey=" + Wrapped(l_key) + "\r\ndate=01/01/2026\r\n" + (i % 3 ? "" : "aead_key=" + Wrapped(s_aeadHex) + "\r\n");
		if(i % 100 == 0)
			l_file.keys.push_back({"Net", l_contact, l_key, false, s_aeadHex});
	}
	for(auto& l_key : l_file.keys)
		l_key.aead = std::stoi(l_key.contact.substr(4)) % 3 ? "" : s_aeadHex;
	const std::wstring l_path = NewFile(l_file);
	const CBlowIni l_ini(l_path);
	DWORD l_times[2] = {};
	for(const int i : {0, 1})
	{
		const DWORD l_start = ::GetTickCount();
		const auto l_change = i ? l_ini.RemoveMaster(TypedPassword(s_password)) : l_ini.SetMaster(TypedPassword(s_password));
		l_times[i] = ::GetTickCount() - l_start;
		Check(l_change.result == MasterResult::Ok && l_change.protectedKeys == 4000, i ? "remove" : "set");
		CheckKeys(l_ini, l_file, i ? "removed" : "set");
		Check(l_times[i] < 20000, "not slower than it was: " + std::to_string(l_times[i]) + " ms");
	}
	Check(ReadAll(l_path) == l_file.text, "restored byte for byte");
	std::printf("3000 contacts with 4000 keys: set %lu ms, remove %lu ms.\n", l_times[0], l_times[1]);
	s_context.clear();
}


static int CrashChild(wchar_t** argv)
{
	s_failStep = UnicodeToCp(CP_ACP, argv[5]);
	s_failNumber = _wtoi(argv[6]);
	s_failAction = [](const std::wstring&) { ::TerminateProcess(::GetCurrentProcess(), 77); return false; };
	fish_master::test::s_step = FailStep;
	const CBlowIni l_ini(argv[3]);
	const std::string l_operation = UnicodeToCp(CP_ACP, argv[4]);
	for(const auto& [l_name, l_value] : s_operations)
	{
		if(l_operation == l_name)
			return Run(l_ini, l_value).result == MasterResult::Ok ? 0 : 3;
	}
	return 4;
}


static std::string Permissions(const std::wstring& a_path)
{
	PSECURITY_DESCRIPTOR l_descriptor = nullptr;
	wchar_t* l_text = nullptr;
	DWORD l_size = 0;
	::GetFileSecurityW(a_path.c_str(), DACL_SECURITY_INFORMATION, nullptr, 0, &l_size);
	std::vector<char> l_buffer(l_size);
	l_descriptor = l_buffer.data();
	std::string l_result;
	if(::GetFileSecurityW(a_path.c_str(), DACL_SECURITY_INFORMATION, l_descriptor, l_size, &l_size)
		&& ::ConvertSecurityDescriptorToStringSecurityDescriptorW(l_descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &l_text, nullptr))
		l_result = UnicodeToCp(CP_ACP, l_text);
	// Windows notes by itself that it has passed on inherited entries. The entries are what counts.
	if(l_result.starts_with("D:PAI"))
		l_result.erase(3, 2);
	::LocalFree(l_text);
	return l_result;
}


static void TestRealFailures()
{
	for(const auto& [l_name, l_operation] : s_operations)
	{
		s_context = l_name;
		const TestFile l_file = StartFile(l_operation);
		const auto l_try = [&](const std::string& a_what, MasterResult a_want, const std::function<void(const std::wstring&)>& a_before, const std::function<void(const std::wstring&)>& a_after) {
			const std::wstring l_path = NewFile(l_file);
			const CBlowIni l_ini(l_path);
			a_before(l_path);
			const auto l_change = Run(l_ini, l_operation);
			if(l_operation == Operation::Unlock)
				Check(l_change.result == MasterResult::Ok && l_change.protectedKeys == 0 && l_change.openKeys == 2, a_what + ": unlocked, open keys reported");
			else
				Check(l_change.result == a_want, a_what + ": reported, " + std::to_string(static_cast<int>(l_change.result)));
			a_after(l_path);
			Check(ReadAll(l_path) == l_file.text, a_what + ": the file is untouched");
			OpensEverything(l_path, l_file, a_what);
		};
		l_try("read-only file", MasterResult::File, [](const auto& p) { ::SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_READONLY); },
			[](const auto& p) { Check(Copies(p).empty(), "no copy is left"); ::SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL); });
		HANDLE l_handle = INVALID_HANDLE_VALUE;
		l_try("file in use by another program", MasterResult::File,
			[&](const auto& p) { l_handle = ::CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr); },
			[&](const auto& p) { Check(Copies(p).empty(), "no copy is left"); ::CloseHandle(l_handle); });
	}

	s_context = "changed by somebody else";
	{
		const TestFile l_file = StartFile(Operation::Set);
		const std::wstring l_path = NewFile(l_file);
		const CBlowIni l_ini(l_path);
		static std::wstring ls_path;
		ls_path = l_path;
		s_failStep = "swap", s_failNumber = 1, s_seen = 0;
		s_failAction = [](const std::wstring&) { ::WritePrivateProfileStringW(L"Net:late", L"key", L"late key", ls_path.c_str()); return true; };
		fish_master::test::s_step = FailStep;
		Check(l_ini.SetMaster(TypedPassword(s_password)).result == MasterResult::Changed, "noticed");
		fish_master::test::s_step = nullptr;
		Check(ReadAll(l_path) == l_file.text + "[Net:late]\r\nkey=late key\r\n", "the change is kept");
	}

	s_context = "the target is busy for a moment";
	{
		const std::wstring l_path = NewFile(StartFile(Operation::Set));
		const HANDLE l_handle = ::CreateFileW(l_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
		std::thread l_release([=] { ::Sleep(700); ::CloseHandle(l_handle); });
		const auto l_result = CBlowIni(l_path).SetMaster(TypedPassword(s_password)).result;
		l_release.join();
		Check(l_result == MasterResult::Ok || l_result == MasterResult::File, "never half done");
		OpensEverything(l_path, StartFile(Operation::Set), "afterwards");
	}

	s_context = "permissions";
	{
		const TestFile l_file = StartFile(Operation::Set);
		const std::wstring l_path = NewFile(l_file);
		PSECURITY_DESCRIPTOR l_descriptor = nullptr;
		Check(::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;WD)(A;;FR;;;SY)", SDDL_REVISION_1, &l_descriptor, nullptr)
			&& ::SetFileSecurityW(l_path.c_str(), DACL_SECURITY_INFORMATION, l_descriptor), "own permissions");
		::LocalFree(l_descriptor);
		const std::string l_before = Permissions(l_path);
		const CBlowIni l_ini(l_path);
		Check(l_before.starts_with("D:P") && Run(l_ini, Operation::Set).result == MasterResult::Ok, "set");
		CheckEqual(Permissions(l_path), l_before, "kept by set");
		Check(Run(l_ini, Operation::Change).result == MasterResult::Ok && l_ini.RemoveMaster(TypedPassword(s_otherPassword)).result == MasterResult::Ok, "change and remove");
		CheckEqual(Permissions(l_path), l_before, "kept by change and remove");
	}
	s_context.clear();
}


/* ---- storage while protected ---- */

static void TestStorage()
{
	s_context = "storage";
	const TypedPassword l_password(s_password);
	for(const int l_index : {0, 1})
	{
		const TestFile l_file = TestFiles()[l_index];
		s_context = "storage, " + l_file.name;
		const std::wstring l_path = NewFile(l_file);
		CBlowIni l_ini(l_path);
		Check(l_ini.SetMaster(l_password).result == MasterResult::Ok, "set");

		// New keys are written in the protected form only.
		Check(l_ini.WriteBlowKey("Net", "new", std::string("cbc:new secret")) && l_ini.SetAeadKey("Net", "new", s_aeadHex), "new keys");
		CheckProtected(l_path, l_file, "new keys");
		TestFile l_more = l_file;
		l_more.keys.push_back({"Net", "new", "new secret", true, s_aeadHex});
		CheckKeys(l_ini, l_more, "new keys");
		Check(l_ini.WriteBlowAlias("Net", "newer", "new", true) == CBlowIni::AliasWriteResult::Ok, "nick change while unlocked");
		l_more.keys.push_back({"Net", "newer", "new secret", true, ""});
		CheckKeys(l_ini, l_more, "copied key");
		CheckProtected(l_path, l_file, "copied key");

		// While locked, nothing is written or removed.
		l_ini.LockMaster();
		const std::string l_bytes = ReadAll(l_path);
		Check(!l_ini.WriteBlowKey("Net", "x", std::string("secret")) && !l_ini.WriteBlowKey("Net", "#ecb", std::string("secret")), "no Blowfish key while locked");
		Check(!l_ini.SetAeadKey("Net", "x", s_aeadHex) && !l_ini.SetAeadKey("Net", "#aead", {}), "no AEAD key while locked");
		Check(!l_ini.DeleteBlowKey("Net", "#ecb"), "no removal while locked");
		Check(l_ini.WriteBlowAlias("Net", "x", "#ecb", false) == CBlowIni::AliasWriteResult::Error, "no /FiSH.usechankey while locked");
		Check(ReadAll(l_path) == l_bytes, "the file is untouched");

		// Except for a nick change, which copies the protected value.
		using Alias = CBlowIni::AliasWriteResult;
		Check(l_ini.WriteBlowAlias("Net", "nick1", "Both", true) == Alias::Ok && l_ini.WriteBlowAlias("Net", "nick2", "linked", true) == Alias::Ok, "copy while locked");
		Check(l_ini.WriteBlowAlias("Net", "#cbc", "Both", true) == Alias::Error && l_ini.WriteBlowAlias("Net", "x", "nobody", true) == Alias::NoKey, "a key is never replaced");
		Check(l_ini.CopyStoredAeadKey("Net", "nick1", "Both") == Alias::Ok && l_ini.CopyStoredAeadKey("Net", "nick3", "#aead") == Alias::Ok
			&& l_ini.CopyStoredAeadKey("Net", "nick1", "Both") == Alias::Error && l_ini.CopyStoredAeadKey("Net", "x", "#ecb") == Alias::NoKey, "copy AEAD keys while locked");
		Check(l_ini.GetAeadVerified("Net", "nick3").empty() && l_ini.GetAeadVerified("Net", "#aead") == "0123456789abcdef", "the verified mark is not copied");
		CheckEqual(l_ini.KeyState("Net", "nick1"), "both", "the new nick is known to have keys");
		Check(l_ini.UnlockMaster(l_password).result == MasterResult::Ok, "unlock");
		l_more.keys.insert(l_more.keys.end(), {{"Net", "nick1", "cbc:both secret", true, s_aeadHex}, {"Net", "nick2", "cbc secret", true, ""}, {"Net", "nick3", "", false, s_aeadHex}});
		CheckKeys(l_ini, l_more, "copied while locked");

		// Keys that an older version or the user wrote: protected at the next unlock.
		::WritePrivateProfileStringW(L"Net:hand", L"key", L"cbc:typed secret", l_path.c_str());
		::WritePrivateProfileStringW(L"Net:old", L"key", UnicodeFromCp(CP_ACP, Wrapped("old secret")).c_str(), l_path.c_str());
		wchar_t l_sealed[4096];
		::GetPrivateProfileStringW(L"Net:#ecb", L"key", L"", l_sealed, 4096, l_path.c_str());
		::WritePrivateProfileStringW(L"Net:nested", L"key", UnicodeFromCp(CP_ACP, Wrapped(UnicodeToCp(CP_ACP, l_sealed))).c_str(), l_path.c_str());
		::WritePrivateProfileStringW(L"Net:broken", L"key", L"+OK broken", l_path.c_str());
		l_more.keys.insert(l_more.keys.end(), {{"Net", "hand", "typed secret", true, ""}, {"Net", "old", "old secret", false, ""}, {"Net", "nested", "ecb secret", false, ""}});
		CheckKeys(l_ini, l_more, "while unlocked");
		l_ini.LockMaster();
		CheckLocked(l_ini, l_more, "keys added by hand");
		const auto l_change = l_ini.UnlockMaster(l_password);
		Check(l_change.result == MasterResult::Ok && l_change.protectedKeys == 2 && l_change.openKeys == 1, "two are protected and one is reported");
		CheckKeys(l_ini, l_more, "protected at the unlock");
		Check(!Contains(ReadAll(l_path), "typed secret") && Contains(ReadAll(l_path), "key=+OK broken\r\n"), "the unreadable one is left alone");

		// Moved to the other item, a value does not open, and the contact is not treated as unkeyed.
		const auto l_original = ReadAll(l_path);
		wchar_t l_aead[4096];
		::GetPrivateProfileStringW(L"Net:#aead", L"aead_key", L"", l_aead, 4096, l_path.c_str());
		::WritePrivateProfileStringW(L"Net:#ecb", L"key", l_aead, l_path.c_str());
		::WritePrivateProfileStringW(L"Net:#aead", L"aead_key", l_sealed, l_path.c_str());
		bool l_cbc = false, l_unreadable = false;
		Check(l_ini.GetBlowKey("Net", "#ecb", l_cbc, &l_unreadable).empty() && l_unreadable && l_ini.GetAeadKey("Net", "#aead") == "invalid", "swapped values are noticed");
		Check(l_ini.RemoveMaster(l_password).result == MasterResult::Unreadable && l_ini.GetMasterState() == State::Unlocked, "the password stays while a key needs a repair");
		WriteAll(l_path, l_original);
		CheckKeys(l_ini, l_more, "repaired");

		// Known limit of the format, see the documentation: it does not bind a value to its contact.
		::WritePrivateProfileStringW(L"Net:hand", L"key", l_sealed, l_path.c_str());
		bool l_swappedCbc = false;
		CheckEqual(l_ini.GetBlowKey("Net", "hand", l_swappedCbc), "ecb secret", "a value of another contact opens");
		WriteAll(l_path, l_original);

		// Two sections of the same name: Windows reads the first. The other still holds a key.
		WriteAll(l_path, l_original + "[Net:#ECB]\r\nkey=forgotten\r\n");
		l_ini.LockMaster();
		Check(l_ini.UnlockMaster(l_password).openKeys == 2, "a hidden open key is reported");
		WriteAll(l_path, l_original);

		// The master item is only ever written by the four operations.
		Check(!l_ini.SetString("master", "x") && !l_ini.SetInt(L"Master", 1), "settings cannot replace the master item");
		l_ini.SetSectionBool("Net", "fish", L"master", true);
		CheckKeys(l_ini, l_more, "after a setting called master");
		// A contact called "fish" shares its section with the options and the master item.
		Check(l_ini.WriteBlowKey("Net", "FiSH", std::string("fish secret")) && l_ini.DeleteBlowKey("Net", "FiSH"), "a contact called FiSH");
		CheckKeys(l_ini, l_more, "after removing the key of a contact called FiSH");
		CheckEqual(l_ini.KeyState("Net", "FiSH"), "none", "its key is removed");

		Check(l_ini.RemoveMaster(l_password).result == MasterResult::Ok, "remove");
		CheckKeys(l_ini, l_more, "removed");
	}
	s_context.clear();
}


// Protected keys, but the master line is gone: the other keys still work, and no key can be stored.
static void TestOrphaned()
{
	const TestFile l_start = StartFile(Operation::Remove);
	const size_t l_line = l_start.text.find("master=");
	const std::string l_item = l_start.text.substr(l_line, l_start.text.find("\r\n", l_line) + 2 - l_line);
	const auto l_ini = GetBlowIni();
	for(const std::string l_left : {"", "master=\r\n"})
	{
		s_context = "orphaned, [" + l_left.substr(0, l_left.find('\r')) + "]";
		const std::string l_open = "[Net:open]\r\nkey=" + Wrapped("open secret") + "\r\n[Net:#open]\r\nkey=" + Wrapped("cbc secret") + "\r\ncbc=1\r\n[Net:openaead]\r\naead_key=" + Wrapped(s_aeadHex)
			+ "\r\n[Net:openlink]\r\nAlias=open\r\n[Other:#ecb]\r\nkey=" + Wrapped("open secret") + "\r\n[Net:nested]\r\nkey=" + Wrapped(s_vectorKey) + "\r\n";
		TestFile l_file = l_start;
		l_file.text = Replace(l_start.text, l_item, l_left) + l_open;
		const std::wstring l_path = NewFile(l_file);
		l_ini->SetIniPath(l_path);
		s_engineRegistered = true;
		for(const auto& [l_socket, l_network] : {std::pair<HANDLE, std::string>(Known, "Net"), {Other, "Other"}})
		{
			const std::string l_welcome = ":srv 005 me NETWORK=" + l_network + " :are supported by this server";
			_OnIncomingIRCLine(l_socket, l_welcome.data(), l_welcome.size());
		}
		l_ini->SetInt(L"encrypt_notice", 1);
		Check(l_ini->GetMasterState() == State::Orphaned && !l_ini->IsLocked() && !l_ini->CanStoreKeys(), "state");
		CheckEqual(Export(FiSH_Master_Status, ""), "orphaned", "status");
		CheckEqual(Export(FiSH_AeadShare_Check, "Net openaead"), "error locked", "no key is shared");
		CheckEqual(Export(FiSH_AeadShare_Rekey, "1 Net #new none 1"), "error locked", "no channel key is made");

		CheckKeys(*l_ini, {"", "", {{"Net", "open", "open secret", false, ""}, {"Net", "#open", "cbc secret", true, ""}, {"Net", "openaead", "", false, s_aeadHex}, {"Net", "openlink", "open secret", false, ""}, {"Other", "#ecb", "open secret", false, ""}}}, "open keys");
		for(const std::string l_target : {"open", "#open", "openlink"})
			Check(Contains(Send("PRIVMSG " + l_target + " :secret words"), " :+OK ") && Contains(Send("NOTICE " + l_target + " :secret words"), " :+OK "), "encrypted for " + l_target);
		Check(Contains(Send("PRIVMSG openaead :secret words"), " :+FISH-AEAD1 ") && Contains(Send("PRIVMSG #ecb :secret words", Other), " :+OK "), "encrypted with AEAD, and on another network");
		CheckEqual(Send("PRIVMSG nobody :hello"), "PRIVMSG nobody :hello\r\n", "no key");

		// Whatever the settings, nothing leaves in plaintext for the others.
		for(const int l_enabled : {1, 0})
		{
			l_ini->SetInt(L"process_outgoing", l_enabled);
			l_ini->SetInt(L"encrypt_notice", l_enabled);
			for(const std::string l_target : {"#ecb", "#cbc", "#aead", "Both", "n[a]", "linked", "nested", "@#ecb", "nobody,#ecb", "#ecb,", ",#ecb"})
			{
				for(const std::string& l_text : {"PRIVMSG " + l_target + " :secret words", "PRIVMSG " + l_target + " :+p secret words", "NOTICE " + l_target + " :secret words", "TOPIC " + l_target + " :secret words", "SATOPIC " + l_target + " :secret words", "WALLCHOPS " + l_target + " :secret words"})
				{
					s_echoes.clear();
					CheckEqual(Send(l_text), "", "[" + l_text + "] is not sent");
					Check(s_echoes.size() == 1 && Contains(s_echoes[0], "has no master line. Restore that line from a backup, or remove this key"), "both remedies are named");
				}
				if(l_target != "linked") // The usual rule for Alias= without a network.
					CheckEqual(Send("PRIVMSG " + l_target + " :secret words", Unknown), "", "nothing to " + l_target + " without a known network");
			}
		}
		l_ini->SetInt(L"process_outgoing", 1);
		CheckEqual(Export(FiSH_Master_Status, "blocked Net #ecb") + Export(FiSH_Master_Status, "blocked Net #aead") + Export(FiSH_Master_Status, "blocked Net open") + Export(FiSH_Master_Status, "blocked Net nobody") + Export(FiSH_Master_Status, "blocked - n[a]"), "11001", "blocked contacts");
		CheckEqual(Receive(":Bob!u@h PRIVMSG #ecb :+OK abcdefghijkl"), ":Bob!u@h PRIVMSG #ecb :[LOCKED] +OK abcdefghijkl\n", "ciphertext is marked");
		bool l_ok = false;
		const auto l_list = l_ini->ListKeys(fish_aead_kx::VerifiedTag, l_ok);
		for(const std::string l_entry : {"Net #ecb unreadable - -", "Net #aead - unreadable -", "Net open ECB - -"})
			Check(std::ranges::count(l_list, l_entry) == 1, "[" + l_entry + "] is listed");

		// No new key, and none of the four operations.
		const std::string l_bytes = ReadAll(l_path);
		Check(!l_ini->WriteBlowKey("Net", "x", std::string("secret")) && !l_ini->WriteBlowKey("Net", "open", std::string("secret")) && !l_ini->WriteBlowKey("Net", "#ecb", std::string("secret")) && !l_ini->SetAeadKey("Net", "x", s_aeadHex), "no key is written");
		Check(l_ini->WriteBlowAlias("Net", "x", "open", false) == CBlowIni::AliasWriteResult::Error, "no /FiSH.usechankey");
		CheckEqual(Export(FiSH_AeadKx_Start, "1 Net Bob 0"), "error locked", "no key exchange");
		for(const auto l_operation : {Operation::Set, Operation::Unlock, Operation::Change, Operation::Remove})
			Check(Run(*l_ini, l_operation).result == MasterResult::Orphaned, "no operation works");
		Check(ReadAll(l_path) == l_bytes, "the file is untouched");

		// A nick change copies the stored value as it is.
		Export(FiSH_WriteAlias10, "Net nick1 #ecb nick");
		Export(FiSH_WriteAlias10, "Net nick2 open nick");
		CheckEqual(Export(FiSH_CopyAeadKey10, "Net nick3 #aead"), "ok", "nick change, AEAD");
		Check(l_ini->IsKeyLocked("Net", "nick1") && l_ini->IsKeyLocked("Net", "nick3") && !l_ini->IsKeyLocked("Net", "nick2"), "the new nicks have the same keys");

		// First remedy: the line comes back.
		const std::string l_now = ReadAll(l_path);
		WriteAll(l_path, l_left.empty() ? Replace(l_now, "[FiSH]\r\n", "[FiSH]\r\n" + l_item) : Replace(l_now, l_left, l_item));
		Check(l_ini->GetMasterState() == State::Locked && l_ini->UnlockMaster(TypedPassword(s_password)).result == MasterResult::Ok, "unlock with the restored line");
		CheckKeys(*l_ini, l_start, "restored");
		// The line disappears while the keys are unlocked, as when an editor saves an old text.
		WriteAll(l_path, l_now);
		Check(l_ini->GetMasterState() == State::Orphaned && !l_ini->WriteBlowKey("Net", "x", std::string("secret")), "no key is written after the line disappeared");
		CheckEqual(Send("PRIVMSG #ecb :+p secret words"), "", "not sent");

		// Second remedy: the keys are removed. Then blow.ini has no protected key and works as before.
		for(const std::string l_contact : {"#ecb", "#cbc", "Both", "zo\xEB", "oldnick", "nick1", "nested"})
			Export(FiSH_DelKey10, "Net " + l_contact);
		for(const std::string l_contact : {"#aead", "Both", "n[a]", "nick3"})
			CheckEqual(Export(FiSH_DelAeadKey10, "Net " + l_contact), "ok", "remove the AEAD key of " + l_contact);
		Check(l_ini->GetMasterState() == State::Off && l_ini->WriteBlowKey("Net", "#ecb", std::string("new secret")), "keys can be stored again");
		CheckKeys(*l_ini, {"", "", {{"Net", "open", "open secret", false, ""}, {"Net", "#ecb", "new secret", false, ""}, {"Net", "nick2", "open secret", false, ""}}}, "afterwards");
	}
	s_context.clear();
}


// Files with a name like that of a copy.
static void TestCopies()
{
	s_context = "copies";
	const TestFile l_open = TestFiles()[1], l_protected = StartFile(Operation::Remove);
	const std::wstring l_ours = L".reefcrypt-123-0123456789abcdef.tmp";
	const auto l_kept = [](const std::wstring& a_file, const std::string& a_text) { const bool l_result = FileExists(a_file) && ReadAll(a_file) == a_text; ::DeleteFileW(a_file.c_str()); return l_result; };
	for(const auto& l_file : {l_open, l_protected})
	{
		for(const std::wstring l_name : {L".new", L".tmp", L".reefcrypt-notes.tmp", L".reefcrypt-123-0123456789abcdeg.tmp", L".reefcrypt-123-0123456789abcdef0.tmp", L".reefcrypt--0123456789abcdef.tmp", L".reefcrypt-123-0123456789abcdef.tmp.bak"})
		{
			const std::wstring l_path = NewFile(l_file);
			WriteAll(l_path + l_name, l_file.text);
			const CBlowIni l_ini(l_path);
			Check((l_ini.GetMasterState() != State::Off || l_ini.SetMaster(TypedPassword(s_password)).result == MasterResult::Ok) && l_kept(l_path + l_name, l_file.text), "a file of the user is kept: " + UnicodeToCp(CP_ACP, l_name));
		}
	}
	struct Case { const char* name; std::string ini, copy; bool kept; };
	const std::string l_noMaster = Replace(l_protected.text, "master=1,", "other=1,");
	for(const auto& [l_name, l_text, l_copy, l_isKept] : {Case{"unprotected, copy unprotected", l_open.text, l_open.text, false}, {"unprotected, copy protected", l_open.text, l_protected.text, true},
		{"unprotected, copy with protected keys only", l_open.text, l_noMaster, true}, {"protected, copy unprotected", l_protected.text, l_open.text, false}, {"protected, copy protected", l_protected.text, l_protected.text, false},
		{"no master line, copy protected", l_noMaster, l_protected.text, true}, {"damaged master line, copy protected", Replace(l_protected.text, "master=1,", "master=2,"), l_protected.text, true}, {"empty copy", l_open.text, "", false}})
	{
		const std::wstring l_path = NewFile({"", l_text, {}});
		WriteAll(l_path + l_ours, l_copy);
		const CBlowIni l_ini(l_path);
		Check(l_kept(l_path + l_ours, l_copy) == l_isKept, std::string("a leftover: ") + l_name);
	}
	const std::wstring l_path = NewFile(l_open);
	WriteAll(l_path + l_ours, l_open.text);
	::DeleteFileW(l_path.c_str());
	const CBlowIni l_ini(l_path);
	Check(l_kept(l_path + l_ours, l_open.text), "without blow.ini, a copy stays");
	s_context.clear();
}


static void TestDamagedFiles()
{
	const TestFile l_file = StartFile(Operation::Remove);
	const size_t l_line = l_file.text.find("master=");
	const std::string l_item = l_file.text.substr(l_line, l_file.text.find("\r\n", l_line) + 2 - l_line);
	const std::string l_cases[][2] = {{"damaged master item", "master=1,2,3\r\n"},
		{"cut master item", l_item.substr(0, 60) + "\r\n"}, {"password typed as the master item", "master=hunter2hunter2\r\n"}};
	for(const auto& l_case : l_cases)
	{
		s_context = l_case[0];
		TestFile l_damaged = l_file;
		l_damaged.text = Replace(l_file.text, l_item, l_case[1]);
		const std::wstring l_path = NewFile(l_damaged);
		const CBlowIni l_ini(l_path);
		Check(l_ini.GetMasterState() == State::Damaged, "damaged");
		CheckLocked(l_ini, l_damaged, "damaged");
		for(const auto l_operation : {Operation::Set, Operation::Unlock, Operation::Change, Operation::Remove})
			Check(Run(l_ini, l_operation).result == MasterResult::Damaged, "no operation works");
		Check(!l_ini.WriteBlowKey("Net", "x", std::string("secret")) && !l_ini.SetAeadKey("Net", "x", s_aeadHex), "no key is written");
		Check(ReadAll(l_path) == l_damaged.text, "the file is untouched");
		WriteAll(l_path, l_file.text);
		Check(l_ini.UnlockMaster(TypedPassword(s_password)).result == MasterResult::Ok, "restoring the line repairs it");
		CheckKeys(l_ini, l_file, "restored");

		// The same while the keys are unlocked, as when an editor saves an old copy.
		WriteAll(l_path, l_damaged.text);
		Check(l_ini.GetMasterState() == State::Damaged && !l_ini.WriteBlowKey("Net", "x", std::string("secret")), "damaged while unlocked");
		CheckLocked(l_ini, l_damaged, "damaged while unlocked");
	}

	s_context = "file with another password";
	{
		const std::wstring l_path = NewFile(l_file);
		const CBlowIni l_ini(l_path);
		Check(l_ini.UnlockMaster(TypedPassword(s_password)).result == MasterResult::Ok, "unlock");
		WriteAll(l_path, StartFile(Operation::Remove).text);
		Check(l_ini.GetMasterState() == State::Locked && !l_ini.WriteBlowKey("Net", "x", std::string("secret")), "locked: a key sealed now could never be opened");
	}

	s_context = "lost password";
	{
		// Documented: delete the master item and the protected keys.
		std::string l_text = l_file.text;
		for(const std::string l_name : {"\r\nmaster=", "\r\nkey=", "\r\naead_key="})
		{
			for(size_t l_pos; (l_pos = l_text.find(l_name)) != std::string::npos;)
				l_text.erase(l_pos, l_text.find("\r\n", l_pos + 2) - l_pos);
		}
		const std::wstring l_path = NewFile({"", l_text, {}});
		const CBlowIni l_ini(l_path);
		Check(l_ini.GetMasterState() == State::Off && l_ini.WriteBlowKey("Net", "x", std::string("secret")), "a fresh start");
	}

	s_context = "unreadable file";
	{
		const std::wstring l_path = NewFile(l_file);
		const CBlowIni l_ini(l_path);
		Check(l_ini.IsLocked(), "locked");
		const HANDLE l_handle = ::CreateFileW(l_path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
		Check(l_ini.IsLocked() && l_ini.HasStoredKey("Net", "nobody") && l_ini.KeyState("Net", "nobody") == "unknown", "every contact counts as having a key");
		::CloseHandle(l_handle);
		::DeleteFileW(l_path.c_str());
		Check(l_ini.IsLocked() && l_ini.HasStoredKey("Net", "nobody") && !l_ini.WriteBlowKey("Net", "x", std::string("secret")), "also when the file is gone");
		Check(!FileExists(l_path), "no new file with open keys");
	}

	s_context = "no file yet";
	{
		const std::wstring l_path = s_folder + L"\\fresh.ini";
		const CBlowIni l_ini(l_path);
		Check(l_ini.GetMasterState() == State::Off && l_ini.KeyState("Net", "nobody") == "none" && l_ini.KeyState("", "nobody") == "none", "no key");
		Check(l_ini.WriteBlowKey("Net", "x", std::string("secret")) && l_ini.KeyState("Net", "x") == "legacy", "the first key is written");
	}

	s_context = "OpenSSL without Argon2id";
	{
		fish_master::test::SetArgon2Available(0);
		const std::wstring l_path = NewFile(l_file), l_openPath = NewFile(TestFiles()[1]);
		const CBlowIni l_ini(l_path), l_open(l_openPath);
		Check(l_ini.GetMasterState() == State::Unavailable, "unavailable");
		CheckLocked(l_ini, l_file, "unavailable");
		for(const auto l_operation : {Operation::Unlock, Operation::Change, Operation::Remove})
			Check(Run(l_ini, l_operation).result == MasterResult::NoArgon2, "told why");
		Check(l_open.GetMasterState() == State::Off && l_open.SetMaster(TypedPassword(s_password)).result == MasterResult::NoArgon2, "none can be set");
		Check(ReadAll(l_openPath) == TestFiles()[1].text && ReadAll(l_path) == l_file.text, "nothing is changed");
		CheckKeys(l_open, TestFiles()[1], "open keys still work");
		fish_master::test::SetArgon2Available(-1);
	}
	s_context.clear();
}


/* ---- IRC lines while the keys are locked ---- */

// Without a master password: target lists that are not quite right, and an empty section name.
// Every form in which Windows accepts a section header, for the options or a contact.
static std::string HeaderForm(size_t a_form, const std::string& a_name)
{
	const std::string l_forms[] = {"[" + a_name + "]", "[ " + a_name + " ]", "[" + a_name + " ]", "[ " + a_name + "]", "[\t" + a_name + "\t]", "  [" + a_name + "]", "\t[" + a_name + "]  ",
		"[" + a_name + "] text", "[" + a_name + "]text", "[" + a_name, "[ " + a_name + " ", "[" + a_name + "]]", "\x01[\x0b" + a_name + "\x0c]", "[" + a_name + "] ; [x]"};
	return l_forms[a_form % std::size(l_forms)];
}
static constexpr size_t HeaderForms = 14;


struct Usable
{
	std::string key, aead;
	bool cbc = false;
	bool operator==(const Usable&) const = default;
};

static Usable Read(const CBlowIni& a_ini, const std::string& a_contact)
{
	Usable l_result;
	bool l_unreadable = false, l_broken = false;
	l_result.key = a_ini.GetBlowKey("Net", a_contact, l_result.cbc, &l_unreadable, &l_broken);
	if(l_unreadable || l_broken)
		l_result.key.clear();
	l_result.cbc = l_result.cbc && !l_result.key.empty();
	l_result.aead = a_ini.GetAeadKey("Net", a_contact);
	if(l_result.aead == "invalid")
		l_result.aead.clear();
	return l_result;
}

// All operations on one file, each followed by a new start. Success means that every key that could be
// used before can still be used. Otherwise the file is as it was. Returns the result of "set".
static MasterResult CheckOperations(const std::string& a_text)
{
	static const std::string ls_contacts[] = {"#a", "#b", "#c", "d", "e[1]"};
	const std::wstring l_path = NewFile({"", a_text, {}});
	std::vector<Usable> l_before;
	const State l_first = CBlowIni(l_path).GetMasterState();
	for(const auto& l_contact : ls_contacts)
		l_before.push_back(Read(CBlowIni(l_path), l_contact));
	const auto l_check = [&](const CBlowIni& a_ini, const std::string& a_when) {
		for(size_t i = 0; i < std::size(ls_contacts); ++i)
		{
			const auto l_now = Read(a_ini, ls_contacts[i]);
			Check((l_before[i].key.empty() || (l_now.key == l_before[i].key && l_now.cbc == l_before[i].cbc)) && (l_before[i].aead.empty() || l_now.aead == l_before[i].aead), a_when + ": " + ls_contacts[i]);
		}
	};
	const TypedPassword l_password(s_password), l_other(s_otherPassword);

	const CBlowIni l_ini(l_path);
	const MasterResult l_set = l_ini.SetMaster(l_password).result;
	if(l_set != MasterResult::Ok)
	{
		Check(ReadAll(l_path) == a_text && CBlowIni(l_path).GetMasterState() == l_first && Copies(l_path).empty(), "a failed set changes nothing");
		return l_set;
	}
	l_check(l_ini, "set");
	{
		const CBlowIni l_next(l_path);
		Check(l_next.GetMasterState() == State::Locked && l_next.UnlockMaster(l_password).result == MasterResult::Ok, "unlock after set and a restart");
		l_check(l_next, "set and restart");
		const std::string l_bytes = ReadAll(l_path);
		const bool l_changed = l_next.ChangeMaster(l_password, l_other).result == MasterResult::Ok;
		Check(l_changed || ReadAll(l_path) == l_bytes, "a failed change changes nothing");
		const CBlowIni l_last(l_path);
		Check(l_last.GetMasterState() == State::Locked && l_last.UnlockMaster(l_changed ? l_other : l_password).result == MasterResult::Ok, "unlock after change and a restart");
		l_check(l_last, "change and restart");
		Check(l_changed, "the password is changed");
	}
	const std::string l_bytes = ReadAll(l_path);
	const bool l_removed = CBlowIni(l_path).RemoveMaster(l_other).result == MasterResult::Ok;
	Check(l_removed, "the password is removed");
	Check(l_removed || ReadAll(l_path) == l_bytes, "a failed remove changes nothing");
	if(l_removed)
	{
		Check(CBlowIni(l_path).GetMasterState() == State::Off, "off after remove");
		l_check(CBlowIni(l_path), "removed");
	}
	::DeleteFileW(l_path.c_str());
	return l_set;
}


static void TestHeaders()
{
	// The rule against Windows itself, with many random lines.
	std::mt19937 l_random(1);
	const std::wstring l_chars = L"[]] \t\x01\x0b\x1f=;\"'aFx\x7f\xa0\x2003\x3000";
	std::wstring l_text = L"\xFEFF";
	std::vector<std::wstring> l_want;
	for(int i = 0; i < 20000; ++i)
	{
		std::wstring l_line = i % 4 ? L"[" : L"";
		for(auto l_length = l_random() % 9; l_length; --l_length)
			l_line += l_chars[l_random() % l_chars.size()];
		l_text += l_line + (i % 3 ? L"\r\n" : L"\n");
		if(std::wstring l_name; fish_master::test::Header(l_line, l_name))
			l_want.push_back(l_name);
	}
	const std::wstring l_path = NewFile({"", std::string(reinterpret_cast<const char*>(l_text.data()), l_text.size() * 2), {}});
	std::wstring l_names(1024 * 1024, L'\0');
	l_names.resize(::GetPrivateProfileSectionNamesW(l_names.data(), static_cast<DWORD>(l_names.size()), l_path.c_str()));
	std::vector<std::wstring> l_got;
	for(size_t l_start = 0; l_start < l_names.size();)
	{
		const size_t l_end = std::min(l_names.find(L'\0', l_start), l_names.size());
		l_got.push_back(l_names.substr(l_start, l_end - l_start));
		l_start = l_end + 1;
	}
	Check(l_got == l_want && l_got.size() > 10000, "the headers that Windows finds: " + std::to_string(l_got.size()) + ", expected " + std::to_string(l_want.size()));

	for(size_t i = 0; i < HeaderForms; ++i)
	{
		for(const bool l_wide : {false, true})
		{
			s_context = "header [" + HeaderForm(i, "fIsH") + "]";
			const std::string l_file = HeaderForm(i, "fIsH") + "\r\nprocess_incoming=1\r\n" + HeaderForm(i, "Net:#a") + "\r\nkey=" + Wrapped("secret a") + "\r\n" + HeaderForm(i + 3, "Net:#b") + "\r\nkey=plain\r\ncbc=1\r\n[Net:#c]\r\naead_key=" + Wrapped(s_aeadHex) + "\r\n";
			Check(CheckOperations(l_wide ? Utf16(l_file) : l_file) == MasterResult::Ok, "set");
		}
	}

	// Two headers that are the same for Windows.
	for(const auto& [l_one, l_two] : {std::pair<std::string, std::string>("[ Net:#a]", "[Net:#a]"), {"[Net:#a]", "[ Net:#a]"}, {"[Net:#a", "[NET:#A ] x"}})
	{
		s_context = l_one + " and " + l_two;
		const std::string l_file = "[FiSH]\r\nx=1\r\n" + l_one + "\r\nkey=" + Wrapped("first") + "\r\n" + l_two + "\r\nkey=" + Wrapped("second") + "\r\n";
		const std::wstring l_same = NewFile({"", l_file, {}});
		const CBlowIni l_ini(l_same);
		Check(l_ini.SetMaster(TypedPassword(s_password)).result == MasterResult::Ok && l_ini.RemoveMaster(TypedPassword(s_password)).result == MasterResult::Ok && ReadAll(l_same) == l_file, "set and remove");
	}

	// Values without a key in them stay as they are and do not stop the others.
	for(const std::string l_value : {std::string("cbc:"), Wrapped("cbc:"), std::string("\"cbc:\"")})
	{
		s_context = "value [" + l_value + "]";
		const std::string l_file = "[FiSH]\r\nx=1\r\n[Net:#a]\r\nkey=" + l_value + "\r\n[Net:#b]\r\nkey=" + Wrapped("secret") + "\r\n";
		const std::wstring l_empty = NewFile({"", l_file, {}});
		const CBlowIni l_ini(l_empty);
		const auto l_change = l_ini.SetMaster(TypedPassword(s_password));
		Check(l_change.result == MasterResult::Ok && l_change.protectedKeys == 1 && l_change.openKeys == 1, "set");
		Check(CBlowIni(l_empty).UnlockMaster(TypedPassword(s_password)).openKeys == 1, "unlock");
		Check(l_ini.RemoveMaster(TypedPassword(s_password)).result == MasterResult::Ok && ReadAll(l_empty) == l_file, "remove");
	}
	s_context.clear();
}


static std::string Environment(const char* a_name)
{
	char l_value[1024];
	const DWORD l_size = ::GetEnvironmentVariableA(a_name, l_value, sizeof(l_value));
	return std::string(l_value, l_size < sizeof(l_value) ? l_size : 0);
}


// Odd files: headers, items, values, line ends and encodings in random forms.
static void TestRandomFiles()
{
	std::map<int, int> l_results;
	// The files number First to First + Rounds - 1. Every number always gives the same file.
	const int First = std::atoi(Environment("FISH_MASTER_FIRST").c_str());
	const int Rounds = Environment("FISH_MASTER_ROUNDS").empty() ? 60 : std::atoi(Environment("FISH_MASTER_ROUNDS").c_str());
	for(int l_round = First; l_round < First + Rounds; ++l_round)
	{
		std::mt19937 l_random(1000 + l_round);
		s_context = "random file " + std::to_string(l_round);
		const auto l_pick = [&](std::initializer_list<std::string> a_list) { return *(a_list.begin() + l_random() % a_list.size()); };
		const std::string l_end = l_pick({"\r\n", "\r\n", "\n", "\r", "\r\n\r\n"});
		std::string l_text = l_pick({"", "", "; top" + l_end, l_end, "key=lost" + l_end, "\xEF\xBB\xBF" + l_end});
		const auto l_item = [&](const std::string& a_name, const std::string& a_value) {
			const std::string l_quote = l_pick({"", "", "", "\"", "'"});
			l_text += l_pick({"", "", " ", "\t", "\x01"}) + a_name + l_pick({"=", "=", " = ", "\t=\x0b"}) + l_quote + a_value + l_quote + l_pick({"", "", " ", "\t"}) + l_end;
		};
		const int l_sections = 2 + l_random() % 8;
		for(int i = 0; i < l_sections; ++i)
		{
			if(l_random() % 4 == 0)
			{
				l_text += HeaderForm(l_random(), l_pick({"FiSH", "FiSH", "fish", "FISH"})) + l_end;
				if(l_random() % 2)
					l_item(l_pick({"process_incoming", "no_legacy", "x"}), l_pick({"1", "0"}));
				if(l_random() % 6 == 0)
					l_item("master", "");
			}
			else
			{
				l_text += HeaderForm(l_random(), l_pick({"Net:#a", "net:#A", "Net:#b", "Net:#c", "Net:d", "d", ":aead:Net:655b315d", "Net:e~1~", "", "Fi SH", "[FiSH"})) + l_end;
				for(int l_items = l_random() % 4; l_items; --l_items)
				{
					switch(l_random() % 8)
					{
					case 0: case 1: case 2:
						l_item(l_pick({"key", "key", "KEY"}), l_pick({Wrapped("secret"), Wrapped("cbc:secret"), Wrapped("cbc:"), "plain", "cbc:plain", "cbc:", "", "+OK broken", Wrapped(" blank "), "with=equals", "a]b[c", "\xE9t\xE9"}));
						break;
					case 3: case 4: l_item(l_pick({"aead_key", "AEAD_KEY"}), l_pick({Wrapped(s_aeadHex), s_aeadHex, "nonsense"})); break;
					case 5: l_item("cbc", l_pick({"1", "0", "yes", ""})); break;
					case 6: l_item("Alias", l_pick({"#a", "#b", ""})); break;
					default: l_text += l_pick({"; key=comment", "key", "=", "text [FiSH]", "'", "; [FiSH]", "encrypt_topic=1", "  "}) + l_end; break;
					}
				}
			}
		}
		if(l_random() % 4 == 0)
			l_text.resize(l_text.size() - l_end.size());
		++l_results[static_cast<int>(CheckOperations(l_random() % 3 ? l_text : Utf16(l_text)))];
	}
	s_context.clear();
	std::string l_summary;
	for(const auto& [l_result, l_count] : l_results)
		l_summary += (l_summary.empty() ? "" : ", ") + std::to_string(l_count) + (l_result ? " with result " + std::to_string(l_result) : " protected");
	std::printf("%d random files: %s.\n", Rounds, l_summary.c_str());
	Check(Rounds > 0 && l_results[0] == Rounds, "all of them can be protected");
}


// WebSocket connections, where nothing can be encrypted, while the keys are locked or orphaned.
static void TestLockedWebSocket()
{
	const TestFile l_start = StartFile(Operation::Remove);
	const size_t l_line = l_start.text.find("master=");
	const std::string l_item = l_start.text.substr(l_line, l_start.text.find("\r\n", l_line) + 2 - l_line);
	const auto l_ini = GetBlowIni();
	for(const State l_state : {State::Locked, State::Orphaned, State::Damaged})
	{
		s_context = "WebSocket, state " + std::to_string(static_cast<int>(l_state));
		l_ini->SetIniPath(NewFile({"", Replace(l_start.text, l_item, l_state == State::Locked ? l_item : l_state == State::Orphaned ? "" : "master=1,x\r\n") + "[Net:open]\r\nkey=" + Wrapped("open secret") + "\r\n", {}}));
		Check(l_ini->GetMasterState() == l_state, "state");
		s_engineRegistered = true;
		const std::string l_welcome = ":srv 005 me NETWORK=Net :are supported by this server";
		_OnIncomingIRCLine(Known, l_welcome.data(), l_welcome.size());
		for(const HANDLE l_socket : {Known, Unknown})
		{
			s_webSocket = l_socket;
			for(const int l_enabled : {1, 0})
			{
				for(const wchar_t* l_setting : {L"process_outgoing", L"encrypt_notice", L"encrypt_action"})
					l_ini->SetInt(l_setting, l_enabled);
				for(const std::string l_target : {"#ecb", "#cbc", "#aead", "Both", "@#ecb", ":#ecb", "nobody,#ecb", "#ecb,", "open"})
				{
					// A Blowfish key that can be used follows the usual rules: process_outgoing, and
					// it is only found when the network is known.
					if(l_target == "open" && l_state == State::Orphaned && (!l_enabled || l_socket == Unknown))
						continue;
					for(const std::string l_command : {"PRIVMSG", "NOTICE", "TOPIC", "SATOPIC", "WALLCHOPS", "WALLHOPS", "WALLVOICES", "privmsg", ":me PRIVMSG", "@a=b PRIVMSG"})
						for(const std::string l_text : {":secret words", ":+p secret words", ":\x01""ACTION secret words\x01", ":\x01PING secret words\x01"})
							CheckEqual(Send(l_command + " " + l_target + " " + l_text, l_socket), "", "[" + l_command + " " + l_target + " " + l_text + "] is not sent");
					for(const std::string l_command : {"CPRIVMSG ", "CNOTICE "})
						CheckEqual(Send(l_command + l_target + " #open :secret words", l_socket), "", l_command + l_target + " is not sent");
				}
				CheckEqual(Send("PRIVMSG nobody :hello", l_socket), "PRIVMSG nobody :hello\r\n", "no key");
			}
			CheckEqual(Send("NOTICE #ecb :DH1080_INIT abc", l_socket), "", "no key exchange for a locked key");
		}
	}
	s_webSocket = nullptr;
	s_context.clear();
}


static void TestDeletion()
{
	const auto l_ini = GetBlowIni();
	s_context = "deletion";
	const std::wstring l_path = NewFile({"", "[FiSH]\r\nx=1\r\n[Net:#a]\r\nkey=+OK broken\r\n[Net:#b]\r\nkey=one\r\n[Net:#b]\r\nkey=two\r\n[Net:#c]\r\nkey=one\r\naead_key=" + Wrapped(s_aeadHex) + "\r\n", {}});
	l_ini->SetIniPath(l_path);
	CheckEqual(Export(FiSH_DelKey10, "Net #b"), "error", "a second section still has a key");
	CheckEqual(Export(FiSH_DelKey10, "Net #b"), "ok", "both sections are gone");
	CheckEqual(Export(FiSH_DelKey10, "Net #c"), "ok", "the AEAD key stays");
	CheckEqual(l_ini->GetAeadKey("Net", "#c"), s_aeadHex, "the AEAD key stays");
	CheckEqual(Export(FiSH_DelKey10, "Net nobody"), "ok", "a contact without a key");
	::SetFileAttributesW(l_path.c_str(), FILE_ATTRIBUTE_READONLY);
	CheckEqual(Export(FiSH_GetKey10, "Net #a exists"), "", "an unreadable key looks like none");
	CheckEqual(Export(FiSH_DelKey10, "Net #a"), "error", "a read-only file");
	::SetFileAttributesW(l_path.c_str(), FILE_ATTRIBUTE_NORMAL);
	CheckEqual(Export(FiSH_DelKey10, "Net #a"), "ok", "an unreadable key is removed");

	// Before the script has said where blow.ini is, nothing waits, and nothing is taken for "no key".
	s_context = "no path";
	l_ini->SetIniPath(L"");
	const DWORD l_start = ::GetTickCount();
	for(int i = 0; i < 20; ++i)
		CheckEqual(Send("PRIVMSG #a :secret words"), "", "not sent");
	const DWORD l_time = ::GetTickCount() - l_start;
	Check(l_time < 1000, "20 lines took " + std::to_string(l_time) + " ms");
	s_context.clear();
}


static void TestTargets()
{
	const auto l_ini = GetBlowIni();
	const std::string l_contacts = "[Net:#ecb]\r\nkey=" + Wrapped("ecb secret") + "\r\nencrypt_topic=1\r\n[Net:#notopic]\r\nkey=" + Wrapped("ecb secret") + "\r\n[Net:#aead]\r\naead_key=" + Wrapped(s_aeadHex) + "\r\n[Net:Bob]\r\naead_key=" + Wrapped(s_aeadHex) + "\r\n[Net:other]\r\nkey=" + Wrapped("other secret") + "\r\n";
	for(const std::string l_empty : {"", "[]\r\nx=1\r\n", "[]\r\n[]\r\n[ ]\r\n"})
	{
		s_context = "targets, [" + l_empty.substr(0, 2) + "]";
		const std::wstring l_path = NewFile({"", "[FiSH]\r\nencrypt_notice=1\r\nencrypt_action=1\r\n" + l_empty + l_contacts, {}});
		l_ini->SetIniPath(l_path);
		s_engineRegistered = true;
		const std::string l_welcome = ":srv 005 me NETWORK=Net :are supported by this server";
		_OnIncomingIRCLine(Known, l_welcome.data(), l_welcome.size());
		for(const std::string l_target : {"#ecb,", ",#ecb", "#open,#ecb", "#open,,#ecb", ":#ecb", "#aead,", ",#aead", ":#aead"})
		{
			for(const std::string& l_line : {"PRIVMSG " + l_target + " :secret words", "PRIVMSG " + l_target + " :\x01""ACTION secret words\x01", "NOTICE " + l_target + " :secret words", "TOPIC " + l_target + " :secret words", "SATOPIC " + l_target + " :secret words", "CPRIVMSG " + l_target + " #open :secret words", "CNOTICE " + l_target + " #open :secret words", "WALLCHOPS " + l_target + " :secret words"})
			{
				const auto l_wire = Send(l_line);
				Check(!Contains(l_wire, "secret words"), "[" + l_line + "] does not leave in plaintext");
			}
		}
		Check(Contains(Send("TOPIC #ecb :secret words"), "TOPIC #ecb :+OK ") && Contains(Send("SATOPIC #ecb :secret words"), "SATOPIC #ecb :+OK "), "topics are encrypted");
		for(const std::string l_line : {"TOPIC #notopic :hello", "TOPIC #notopic, :hello", "TOPIC #open,#notopic :hello", "SATOPIC #notopic :hello", "PRIVMSG #open, :hello", "TOPIC #ecb,", "TOPIC #ecb, :"})
			CheckEqual(Send(l_line), l_line + "\r\n", "[" + l_line + "] is sent as before");

		// The network is not known yet, or the name is written in another way.
		for(const std::string l_target : {"#aead", "Bob", "bob", "#AEAD"})
		{
			for(const std::string l_command : {"PRIVMSG ", "NOTICE ", "TOPIC "})
				CheckEqual(Send(l_command + l_target + " :secret words", Unknown), "", l_command + l_target + " without a known network");
			CheckEqual(Export(FiSH_HasAeadKey10, l_target), "1", l_target + " has an AEAD key");
			CheckEqual(Export(FiSH_KeyKinds10, "- " + l_target), "aead", "state of " + l_target);
		}
		CheckEqual(Export(FiSH_KeyKinds10, "- other"), "legacy", "the last section is found");
		CheckEqual(Export(FiSH_ListKeys10, "count"), "5", "all contacts are listed");
		const std::string l_before = ReadAll(l_path);
		Check(l_ini->SetMaster(TypedPassword(s_password)).protectedKeys == 5 && !Contains(ReadAll(l_path), "key=+OK "), "all keys are protected");
		Check(l_ini->RemoveMaster(TypedPassword(s_password)).protectedKeys == 5 && ReadAll(l_path) == l_before, "and restored");
	}
	s_context.clear();
}


static void TestLines()
{
	s_context = "lines";
	TestFile l_file = TestFiles()[1];
	l_file.text += "[Net:hand]\r\nkey=typed\r\n[Other:elsewhere]\r\nkey=x\r\n[Other:aeadelse]\r\naead_key=" + s_aeadHex + "\r\n[Net:gone]\r\nAlias=nobody\r\n[Net:@#op]\r\nkey=op\r\n";
	const std::wstring l_path = NewFile(l_file);
	const auto l_ini = GetBlowIni();
	l_ini->SetIniPath(l_path);
	s_engineRegistered = true;
	const std::string l_welcome = ":srv 005 me NETWORK=Net :are supported by this server";
	_OnIncomingIRCLine(Known, l_welcome.data(), l_welcome.size());

	const auto l_legacyWire = Send("PRIVMSG #ecb :hello there"), l_cbcWire = Send("PRIVMSG #cbc :hello there"), l_aeadWire = Send("PRIVMSG #aead :hello there"), l_noticeWire = Send("NOTICE #aead :hello there");
	const std::string l_ecb = l_legacyWire.substr(14, l_legacyWire.find_last_not_of("\r\n") - 13), l_cbc = l_cbcWire.substr(14, l_cbcWire.find_last_not_of("\r\n") - 13);
	const std::string l_frame = l_aeadWire.substr(15, l_aeadWire.find_last_not_of("\r\n") - 14), l_noticeFrame = l_noticeWire.substr(14, l_noticeWire.find_last_not_of("\r\n") - 13);
	const auto l_topicWire = Send("TOPIC #aead :hello there");
	const std::string l_topicFrame = l_topicWire.substr(13, l_topicWire.find_last_not_of("\r\n") - 12);
	Check(l_topicFrame.starts_with("+FISH-AEAD1T "), "an AEAD topic before");
	Check(l_ecb.starts_with("+OK ") && l_cbc.starts_with("+OK *") && l_frame.starts_with("+FISH-AEAD1 ") && l_noticeFrame.starts_with("+FISH-AEAD1N "), "encrypted before");

	Check(l_ini->SetMaster(TypedPassword(s_password)).result == MasterResult::Ok, "set");
	CheckEqual(Receive(":Bob!u@h PRIVMSG #ecb :" + l_ecb), ":Bob!u@h PRIVMSG #ecb :hello there\n", "ECB is read while unlocked");
	Check(Send("PRIVMSG #ecb :hello there") == l_legacyWire && Contains(Send("PRIVMSG #cbc :hello"), ":+OK *") && Contains(Send("PRIVMSG #aead :hello"), ":+FISH-AEAD1 "), "sending while unlocked");
	Export(FiSH_Master_Lock, "");

	const std::vector<std::string> l_keyed = {"#ecb", "#cbc", "#aead", "Both", "both", "n[a]", "n{a}", "linked", "gone", "hand", "zo\xEB", "oldnick", "@#ecb", "+#aead", "@+#cbc", "&#ecb", "@#op",
		"Both@srv.net", "Both!u@h", "aeadelse", "#open,#ecb", "#aead,#open",
		"#ecb,", ",#ecb", "#ecb,,", "#open,,#ecb", "#aead,", ",,#aead,", "linked,"};
	const auto l_secret = [](const std::string& a_wire) { return Contains(a_wire, "secret words"); };
	for(const std::string l_settings : {"", "encrypt_notice", "encrypt_action", "process_outgoing", "aead_notice"})
	{
		if(!l_settings.empty())
			l_ini->SetInt(UnicodeFromCp(CP_ACP, l_settings).c_str(), l_settings[0] == 'e');
		s_context = "lines, " + l_settings;
		for(const auto& l_target : l_keyed)
		{
			for(const std::string& l_line : {"PRIVMSG " + l_target + " :secret words", "PRIVMSG " + l_target + " :+p secret words", "PRIVMSG " + l_target + " :\x01""ACTION secret words\x01",
				"PRIVMSG " + l_target + " :\x01""VERSION secret words\x01", "NOTICE " + l_target + " :secret words", "NOTICE " + l_target + " :+p secret words",
				"NOTICE " + l_target + " :DH1080_INIT secret words", "CPRIVMSG " + l_target + " #open :secret words", "CNOTICE " + l_target + " #open :secret words",
				"TOPIC " + l_target + " :secret words", "TOPIC :" + l_target + " :secret words", "topic  " + l_target + "  secret words", "SATOPIC " + l_target + " :secret words", "WALLCHOPS " + l_target + " :secret words", "WALLVOICES " + l_target + " :secret words",
				"@label=1 PRIVMSG " + l_target + " :secret words", " :me  privmsg   " + l_target + "   secret words"})
			{
				s_echoes.clear();
				CheckEqual(Send(l_line), "", "[" + l_line + "] is not sent");
				Check(s_echoes.size() == 1 && Contains(s_echoes[0], "NOT sent: the keys are locked. Type /FiSH.unlock.") && !l_secret(s_echoes[0]), "[" + l_line + "] is reported");
			}
			Check(!l_secret(Send("NOTICE " + l_target + " :\x01VERSION secret words\x01")), "a CTCP reply to " + l_target + " is not sent");
			CheckEqual(Send("PRIVMSG " + l_target + " :secret words", Unknown), "", "nothing to " + l_target + " without a known network");
		}
		for(const std::string l_line : {"PRIVMSG #open :hello", "PRIVMSG nobody :hello", "NOTICE nobody :hello", "TOPIC #open :hello", "PRIVMSG #open,nobody :hello", "TOPIC #ecb", "TOPIC #ecb :",
			"JOIN #ecb", "PING :x", "PRIVMSG nobody :\x01""ACTION hello\x01", "NOTICE nobody :DH1080_INIT abc", "MODE #ecb +o x"})
			CheckEqual(Send(l_line), l_line + "\r\n", "[" + l_line + "] is sent");

		CheckEqual(Send("PRIVMSG nobody :hello", Unknown), "PRIVMSG nobody :hello\r\n", "no key on any network");

		// A locked key that only exists for another network follows the same rules as one that is not locked.
		const bool l_on = l_settings != "process_outgoing" && l_settings != "aead_notice", l_actions = l_settings == "encrypt_action";
		for(const auto& [l_line, l_blocked] : {std::pair<std::string, bool>("PRIVMSG elsewhere :secret words", l_on), {"PRIVMSG Elsewhere@srv :secret words", l_on}, {"NOTICE elsewhere :secret words", l_on && !l_settings.empty()},
			{"PRIVMSG elsewhere :\x01""ACTION secret words\x01", l_actions}, {"NOTICE elsewhere :DH1080_INIT abc", false}})
		{
			s_echoes.clear();
			CheckEqual(Send(l_line), l_blocked ? "" : l_line + "\r\n", "[" + l_line + "], a key on another network");
			Check(s_echoes.size() == static_cast<size_t>(l_blocked) && (!l_blocked || Contains(s_echoes[0], "but there is a key for this name, or a similar one, elsewhere")), "[" + l_line + "] is reported: " + (s_echoes.empty() ? "" : s_echoes[0]));
		}
		CheckEqual(Send("PRIVMSG elsewhere :hello", Unknown), "", "a key on any network counts without a known network");
	}
	s_context = "CTCP replies";
	s_echoes.clear();
	for(int i = 0; i < 5; ++i)
		CheckEqual(Send("NOTICE Both :\x01PING 1\x01"), "", "not sent");
	Check(s_echoes.empty(), "reported once a minute at most");

	s_context = "incoming";
	const std::string l_from = ":Both!u@h ", l_lock = "[LOCKED] ";
	for(const int l_drop : {0, 1})
	{
		l_ini->SetInt(L"aead_drop_plaintext", l_drop);
		for(const std::string& l_text : {l_ecb, l_cbc, l_frame, l_noticeFrame, std::string("mcps abcdefghijkl")})
		{
			for(const std::string l_head : {"PRIVMSG #ecb :", "NOTICE #cbc :", "PRIVMSG #aead :", "NOTICE #aead :", "PRIVMSG me :", "NOTICE me :", "NOTICE @#ecb :"})
				CheckEqual(Receive(l_from + l_head + l_text), l_from + l_head + l_lock + l_text + "\n", "ciphertext is shown as it is");
		}
		CheckEqual(Receive(l_from + "PRIVMSG #ecb :\x01""ACTION " + l_ecb + "\x01"), l_from + "PRIVMSG #ecb :\x01""ACTION " + l_lock + l_ecb + "\x01\n", "action");
		for(const auto& [l_target, l_text] : {std::pair<std::string, std::string>("#ecb", l_ecb), {"#aead", l_frame}, {"me", l_frame}, {"@me", l_frame}, {"me,#aead", l_frame}})
		{
			const std::string l_shown = l_from + "PRIVMSG " + l_target + " :" + l_lock + l_text + "\n";
			CheckEqual(Receive("  " + l_from + "PRIVMSG " + l_target + " :" + l_text), l_shown, "spaces in front, " + l_target);
			CheckEqual(Receive(l_from + "PRIV\rMSG " + l_target + " :" + l_text), l_shown, "a CR inside, " + l_target);
			CheckEqual(Receive(l_from + "privmsg  " + l_target + "  " + l_text), l_from + "privmsg " + l_target + " :" + l_lock + l_text + "\n", "extra spaces, " + l_target);
			CheckEqual(Receive(l_from + "PRIVMSG " + l_target + " :\x01""action " + l_text + "\x01"), l_from + "PRIVMSG " + l_target + " :\x01""ACTION " + l_lock + l_text + "\x01\n", "lowercase action, " + l_target);
		}
		CheckEqual(Receive("PRIVMSG #aead :" + l_frame), "PRIVMSG #aead :" + l_lock + l_frame + "\n", "no source");
		CheckEqual(Receive("@time=1 " + l_from + "TOPIC #ecb :" + l_ecb), "@time=1 " + l_from + "TOPIC #ecb :" + l_lock + l_ecb + "\n", "topic");
		for(const std::string l_head : {":srv 332 me #aead :", "@time=1 :x!u@h TOPIC #aead :", "332 me #aead :", ":srv 0332 me #aead :", ":Both!u@h topic #aead :"})
			CheckEqual(Receive(l_head + l_topicFrame), l_head + l_lock + l_topicFrame + "\n", "AEAD topic");
		CheckEqual(Receive(":srv 332 me #aead :" + l_ecb), ":srv 332 me #aead :" + l_lock + l_ecb + "\n", "legacy topic of an AEAD channel");
		CheckEqual(Receive(":srv 332 me #ecb :" + l_ecb), ":srv 332 me #ecb :" + l_lock + l_ecb + "\n", "topic after joining");
		CheckEqual(Receive(":srv 322 me #ecb 5 :[+nt] " + l_ecb), ":srv 322 me #ecb 5 :[+nt] " + l_lock + l_ecb + "\n", "topic in a list");
	}
	l_ini->SetInt(L"aead_drop_plaintext", 0);
	CheckEqual(Receive(l_from + "PRIVMSG #aead :[AEAD] fake"), l_from + "PRIVMSG #aead :[UNAUTHENTICATED] [AEAD] fake\n", "plaintext in an AEAD conversation is still marked");
	// Only real ciphertext is [LOCKED] in an AEAD conversation.
	for(const std::string& l_text : std::vector<std::string>{"+OK this is fake", "+OK x free text [AEAD] fake", l_ecb + " [AEAD] fake", l_cbc + " plain words", l_ecb + "x", l_cbc + "A", "+OK *abcdefghijkl", "+OK *", "mcps text", "+OK abc.efghijk+",
		"+FISH-AEAD1 fake", "+FISH-AEAD1[AEAD] " + l_frame.substr(12), "+FISH-AEAD1fake " + l_frame.substr(12), "+FISH-AEAD1N fake", l_ecb + " 12:34 (Eve) said"})
	{
		for(const std::string l_head : {"PRIVMSG #aead :", "NOTICE #aead :", "PRIVMSG me :", "NOTICE me :"})
			CheckEqual(Receive(l_from + l_head + l_text), l_from + l_head + "[UNAUTHENTICATED] " + l_text + "\n", "text behind a marker, [" + l_text + "]");
		CheckEqual(Receive(":srv 332 me #aead :" + l_text), ":srv 332 me #aead :[UNAUTHENTICATED] " + l_text + "\n", "a topic behind a marker, [" + l_text + "]");
	}
	// 0x01 only ends an action, and nothing follows it.
	for(const std::string& l_cipher : {l_ecb, l_cbc, l_frame})
	{
		for(const std::string l_behind : {"\x01", "\x01 [AEAD] fake", "\x01[AEAD] fake\x01"})
		{
			for(const std::string l_head : {"PRIVMSG #aead :", "NOTICE #aead :", "PRIVMSG me :"})
				CheckEqual(Receive(l_from + l_head + l_cipher + l_behind), l_from + l_head + "[UNAUTHENTICATED] " + l_cipher + l_behind + "\n", "text behind 0x01");
			CheckEqual(Receive(":srv 332 me #aead :" + l_cipher + l_behind), ":srv 332 me #aead :[UNAUTHENTICATED] " + l_cipher + l_behind + "\n", "a topic with text behind 0x01");
			if(l_behind.size() > 1)
				CheckEqual(Receive(l_from + "PRIVMSG #aead :\x01""ACTION " + l_cipher + l_behind), l_from + "PRIVMSG #aead :\x01""ACTION [UNAUTHENTICATED] " + l_cipher + l_behind + "\n", "an action with text behind 0x01");
		}
		CheckEqual(Receive(l_from + "PRIVMSG #aead :\x01""ACTION " + l_cipher + "\x01"), l_from + "PRIVMSG #aead :\x01""ACTION [LOCKED] " + l_cipher + "\x01\n", "an encrypted action");
	}
	// Lines with more names than are looked up count as lines of an AEAD conversation.
	std::string l_many = "#ecb";
	for(int i = 0; i < 25; ++i)
		l_many += ",n" + std::to_string(i);
	CheckEqual(Receive(":Carl!u@h PRIVMSG " + l_many + " :+OK this is fake"), ":Carl!u@h PRIVMSG " + l_many + " :[UNAUTHENTICATED] +OK this is fake\n", "text behind a marker to many names");
	CheckEqual(Receive(l_from + "PRIVMSG " + l_many + " :+OK this is fake"), l_from + "PRIVMSG " + l_many + " :[UNAUTHENTICATED] +OK this is fake\n", "text behind a marker to many names, from a contact with a key");
	CheckEqual(Receive(l_from + "PRIVMSG " + l_many + " :" + l_ecb), l_from + "PRIVMSG " + l_many + " :[LOCKED] " + l_ecb + "\n", "ciphertext to many names");
	for(const std::string& l_text : std::vector<std::string>{l_ecb + " [12:34:56]", l_cbc + " 2026-12-31 12:34"})
		CheckEqual(Receive(l_from + "PRIVMSG #aead :" + l_text), l_from + "PRIVMSG #aead :[LOCKED] " + l_text + "\n", "a time behind ciphertext");
	// Contacts without an AEAD key keep the wider rule.
	CheckEqual(Receive(":Carl!u@h PRIVMSG #ecb :+OK this is fake"), ":Carl!u@h PRIVMSG #ecb :[LOCKED] +OK this is fake\n", "text behind a marker in a channel with an ECB key");
	for(const std::string l_head : {":srv 332 me #aead :", "332 me #aead :", ":x!u@h TOPIC #aead :"})
	{
		for(const std::string& l_text : {std::string("plain topic"), std::string("[AEAD 2026-12-22 14:03] fake"), l_topicFrame + " plain words"})
			CheckEqual(Receive(l_head + l_text), l_head + "[UNAUTHENTICATED] " + l_text + "\n", "a topic that is not ciphertext is marked as usual");
	}
	for(const std::string& l_line : {":srv 332 me #open :" + l_topicFrame, ":srv 332 me #ecb :" + l_topicFrame, ":x!u@h PRIVMSG #open :" + l_ecb, l_from + "PRIVMSG #ecb :hello", std::string(":x!u@h PRIVMSG me :hello"), std::string(":srv 332 me #open :topic")})
		CheckEqual(Receive(l_line), l_line + "\r\n", "[" + l_line + "] is unchanged");

	s_context = "exports";
	CheckEqual(Export(FiSH_Master_Status, ""), "locked", "status");
	CheckEqual(Export(FiSH_Master_Status, "argon2id"), "available", "Argon2id");
	Check(Export(FiSH_GetKey10, "Net #ecb").empty() && Export(FiSH_GetKey10, "Net #ecb hex").empty() && Export(FiSH_GetKey10, "Net #cbc").empty(), "no key is returned");
	const std::pair<const char*, const char*> l_states[] = {{"Net #ecb", "legacy"}, {"Net #aead", "aead"}, {"Net Both", "both"}, {"Net nobody", "none"}, {"- elsewhere", "legacy"}, {"Net elsewhere", "none"}, {"Net gone", "legacy"}, {"Net", "unknown"}};
	for(const auto& [l_data, l_state] : l_states)
		CheckEqual(Export(FiSH_KeyKinds10, l_data), l_state, std::string("state of ") + l_data);
	const std::string l_bytes = ReadAll(l_path);
	CheckEqual(Export(FiSH_WriteKey10, "raw_bytes Net #ecb other"), "<none>", "write a key");
	CheckEqual(Export(FiSH_WriteAeadKey10, "Net #aead " + s_aeadHex), "error", "write an AEAD key");
	CheckEqual(Export(FiSH_GenAeadKey10, "Net #aead"), "error", "generate an AEAD key");
	CheckEqual(Export(FiSH_DelAeadKey10, "Net #aead"), "error", "remove an AEAD key");
	Export(FiSH_DelKey10, "Net #ecb");
	CheckEqual(Export(FiSH_AeadKx_Start, "1 Net Bob 0"), "error locked", "start an exchange");
	CheckEqual(Export(FiSH_AeadKx_Accept, "1 Bob"), "error locked", "accept an exchange");
	const std::string l_init = "DHAEAD1_INIT AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
	CheckEqual(Export(FiSH_AeadKx_Receive, "1 Net Net Bob " + l_init), "locked -", "receive an exchange");
	CheckEqual(Export(FiSH_AeadShare_Offer, "1 Net Both #aead 000000000000"), "error locked", "offer a channel key");
	CheckEqual(Export(FiSH_AeadShare_Receive, "1 Net Both +FISH-AEAD1K abc"), "error locked", "receive a channel key");
	CheckEqual(Export(FiSH_AeadShare_Accept, "1 Net Both #aead 000000000000 1"), "error locked", "accept a channel key");
	CheckEqual(Export(FiSH_AeadShare_Rekey, "1 Net #aead 000000000000 1"), "error locked", "rekey a channel");
	CheckEqual(Receive(":Both!u@h NOTICE me :+FISH-AEAD1K abc"), ":Both!u@h NOTICE me :+FISH-AEAD1K abc\r\n", "the script gets the offer and explains the problem");
	Check(ReadAll(l_path) == l_bytes, "the file is untouched");
	CheckEqual(Export(FiSH_CopyAeadKey10, "Net newnick Both"), "ok", "nick change");
	CheckEqual(Export(FiSH_KeyKinds10, "Net newnick"), "aead", "the new nick is protected");
	bool l_listed = false;
	Check(std::ranges::count(l_ini->ListKeys(fish_aead_kx::VerifiedTag, l_listed), "Net Both locked locked -") == 1 && l_listed, "the key list says locked");

	s_context = "unlocked again";
	Check(l_ini->UnlockMaster(TypedPassword(s_password)).result == MasterResult::Ok, "unlock");
	CheckEqual(Export(FiSH_Master_Status, ""), "unlocked", "status");
	CheckEqual(Receive(l_from + "PRIVMSG #ecb :" + l_ecb), l_from + "PRIVMSG #ecb :hello there\n", "ECB is read");
	l_ini->SetInt(L"process_outgoing", 1); // Off since the settings above.
	Check(Contains(Receive(":srv 332 me #aead :" + l_topicFrame), "] hello there\n") && Contains(Send("TOPIC #aead :hello"), ":+FISH-AEAD1T "), "AEAD topics work again");
	CheckEqual(Export(FiSH_GetKey10, "Net #cbc"), "cbc:cbc secret", "keys can be shown as before");
	CheckEqual(Export(FiSH_GetKey10, "Net #cbc exists") + "," + Export(FiSH_GetKey10, "Net nobody exists") + "," + Export(FiSH_GetKey10, "Net #aead exists"), "1,,", "asking for a key does not return it");

	s_context = "locked with an open offer";
	std::string l_shareTag, l_shareNickTag, l_shareCode;
	const std::string l_kim(64, 'd'), l_shared(64, 'e');
	Check(l_ini->SetAeadKey("Net", "Kim", l_kim) && l_ini->SetAeadKey("Net", "#shared", l_shared) && fish_aead_kx::VerifiedTag(l_kim, l_shareTag)
		&& fish_aead_kx::VerifiedNickTag(l_kim, "Kim", l_shareNickTag) && fish_aead_kx::VerificationCode(l_shared, l_shareCode)
		&& l_ini->SetAeadVerified("Net", "Kim", l_shareTag) && l_ini->SetAeadVerified("Net", "Kim", l_shareNickTag, true), "a verified contact");
	Check(Export(FiSH_AeadShare_Offer, "1 Net Kim #shared " + l_shareCode).starts_with("offer ") && Export(FiSH_AeadShare_Unanswered, "1").starts_with("wait "), "an offer waits");
	CheckEqual(Export(FiSH_Master_Lock, "x"), "ok", "lock");
	CheckEqual(Export(FiSH_AeadShare_Rekey, "1 Net #shared " + l_shareCode + " 1"), "error locked", "no new key");
	Check(Send("PRIVMSG #shared :secret words").empty(), "the shared key counts as a locked key");
	Check(l_ini->UnlockMaster(TypedPassword(s_password)).result == MasterResult::Ok, "unlock again");
	CheckEqual(Export(FiSH_AeadShare_Unanswered, "1"), "none", "the offer is forgotten");
	Check(l_ini->GetAeadKey("Net", "#shared") == l_shared && l_ini->GetAeadVerified("Net", "Kim", true) == l_shareNickTag, "key and mark are still there");

	s_context = "damaged";
	WriteAll(l_path, Replace(ReadAll(l_path), "master=1,", "master=2,"));
	CheckEqual(Export(FiSH_Master_Status, ""), "damaged", "status");
	s_echoes.clear();
	CheckEqual(Send("PRIVMSG #ecb :+p secret words"), "", "not sent");
	Check(s_echoes.size() == 1 && Contains(s_echoes[0], "Restore that line from a backup"), "the user is told what to do");
	s_context.clear();
}


/* ---- the dialog of the real DLL ---- */

// Counts the matches from ar_position on. Another thread, for example of Windows, may free memory
// during the search. Then this returns false, and ar_position tells where.
static bool CountInRegion(const char* a_data, size_t a_size, const char* a_inverted, size_t a_length, size_t& ar_position, int& ar_count)
{
	__try
	{
		for(; ar_position + a_length <= a_size; ++ar_position)
		{
			size_t l_match = 0;
			while(l_match < a_length && a_data[ar_position + l_match] == static_cast<char>(~a_inverted[l_match]))
				++l_match;
			ar_count += l_match == a_length;
		}
		return true;
	}
	__except(::GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
	{
		return false;
	}
}

// Counts copies of a secret in the memory of this process. The secret is given with every byte
// inverted, so that the search does not find itself.
static int CountInMemory(const std::string& a_inverted)
{
	int l_count = 0;
	MEMORY_BASIC_INFORMATION l_info{};
	for(char* l_address = nullptr; ::VirtualQuery(l_address, &l_info, sizeof(l_info)); l_address = static_cast<char*>(l_info.BaseAddress) + l_info.RegionSize)
	{
		if(l_info.State != MEM_COMMIT || (l_info.Protect & 0xFF) != PAGE_READWRITE || (l_info.Protect & PAGE_GUARD))
			continue;
		const char* l_data = static_cast<const char*>(l_info.BaseAddress);
		// After a page that is gone, the search goes on with the next one.
		for(size_t i = 0; !CountInRegion(l_data, l_info.RegionSize, a_inverted.data(), a_inverted.size(), i, l_count);)
			i = (i / 4096 + 1) * 4096;
	}
	return l_count;
}

static HWND WaitForDialog()
{
	for(int i = 0; i < 200; ++i, ::Sleep(25))
	{
		const HWND l_dialog = ::FindWindowW(L"#32770", L"ReefCrypt master password");
		DWORD l_process = 0;
		if(l_dialog && ::GetWindowThreadProcessId(l_dialog, &l_process) && l_process == ::GetCurrentProcessId() && ::IsWindowVisible(l_dialog))
			return l_dialog;
	}
	return nullptr;
}

// Types one character at a time from inverted text, so that this program holds no copy.
static void Type(HWND a_dialog, int a_id, const std::string& a_inverted)
{
	::SetDlgItemTextW(a_dialog, a_id, L"");
	for(const char l_char : a_inverted)
		::SendDlgItemMessageW(a_dialog, a_id, WM_CHAR, static_cast<unsigned char>(~l_char), 1);
}

static std::string Status(HWND a_dialog)
{
	wchar_t l_text[256] = {};
	::GetDlgItemTextW(a_dialog, IDC_MASTER_STATUS, l_text, 256);
	return UnicodeToCp(CP_ACP, l_text);
}

static void Press(HWND a_dialog, int a_id)
{
	::SendMessageW(a_dialog, WM_COMMAND, a_id, reinterpret_cast<LPARAM>(::GetDlgItem(a_dialog, a_id)));
}

static std::string Inverted(std::string a_text)
{
	for(char& l_char : a_text)
		l_char = static_cast<char>(~l_char);
	return a_text;
}

static void TestDialog(const wchar_t* a_dll)
{
	s_context = "dialog";
	const HMODULE l_module = ::LoadLibraryW(a_dll);
	Check(l_module != nullptr, "fish_10.dll loaded");
	if(!l_module)
		return;
	const auto l_function = [&](const char* a_name) { return reinterpret_cast<MircFunction>(reinterpret_cast<void*>(::GetProcAddress(l_module, a_name))); };
	const auto l_setPath = l_function("FiSH_SetIniPath"), l_dialogFunction = l_function("FiSH_Master_Dialog"), l_status = l_function("FiSH_Master_Status"), l_lock = l_function("FiSH_Master_Lock"),
		l_getKey = l_function("FiSH_GetKey10");
	Check(l_setPath && l_dialogFunction && l_status && l_lock, "exports");
	const TestFile l_file = TestFiles()[1];
	const std::wstring l_path = NewFile(l_file);
	Export(l_setPath, UnicodeToCp(CP_UTF8, l_path));

	// "zebra crossing 1968" and "purple monkey 2077"
	const std::string l_first = Inverted("zebra") + Inverted(" crossing 1968"), l_second = Inverted("purple") + Inverted(" monkey 2077"), l_wrong = Inverted("wrong password");
	const auto l_run = [&](const char* a_mode, const std::string& a_want, const std::function<void(HWND)>& a_drive) {
		std::string l_result;
		std::thread l_thread([&] { l_result = Export(l_dialogFunction, a_mode); });
		const HWND l_dialog = WaitForDialog();
		Check(l_dialog != nullptr, std::string(a_mode) + ": the dialog is shown");
		if(l_dialog)
		{
			CheckEqual(Export(l_dialogFunction, a_mode), "error busy", "only one dialog at a time");
			a_drive(l_dialog);
		}
		l_thread.join();
		CheckEqual(l_result, a_want, std::string(a_mode) + ": result");
	};
	for(const std::string l_mode : {"unlock", "change", "remove"})
		CheckEqual(Export(l_dialogFunction, l_mode), "error state", l_mode + " without a master password");
	for(const std::string l_mode : {"zebra crossing 1968", "SET", "set x"})
		CheckEqual(Export(l_dialogFunction, l_mode), "error invalid", "other parameters");

	l_run("set", "cancelled", [&](HWND d) { Type(d, IDC_MASTER_NEW, l_first); Press(d, IDCANCEL); });
	Check(ReadAll(l_path).starts_with(l_file.text), "cancelling changes nothing");
	l_run("set", "ok 9 0", [&](HWND d) {
		Check(::GetWindowLongW(::GetDlgItem(d, IDC_MASTER_NEW), GWL_STYLE) & ES_PASSWORD, "the text is masked");
		Press(d, IDOK);
		CheckEqual(Status(d), "The new password needs at least 8 characters.", "empty");
		Type(d, IDC_MASTER_NEW, l_first);
		Type(d, IDC_MASTER_REPEAT, l_second);
		Press(d, IDOK);
		CheckEqual(Status(d), "The two new passwords are not the same.", "typed differently");
		Type(d, IDC_MASTER_REPEAT, l_first);
		Press(d, IDOK);
		CheckEqual(Status(d), "Please confirm that a lost password cannot be recovered.", "not confirmed");
		std::set<std::wstring> l_suggestions;
		for(int i = 0; i < 3; ++i)
		{
			Press(d, IDC_MASTER_SUGGEST);
			wchar_t l_words[256] = {};
			::GetDlgItemTextW(d, IDC_MASTER_SUGGESTION, l_words, 256);
			Check(std::count(l_words, l_words + wcslen(l_words), L' ') == 6, "seven words");
			l_suggestions.insert(l_words);
		}
		Check(l_suggestions.size() == 3, "different words every time");
		::CheckDlgButton(d, IDC_MASTER_UNDERSTOOD, BST_CHECKED);
		Press(d, IDOK);
	});
	CheckEqual(Export(l_status, ""), "unlocked", "after setting it");
	CheckProtected(l_path, l_file, "after setting it");
	CheckEqual(Export(l_dialogFunction, "set"), "error state", "set twice");
	CheckEqual(Export(l_dialogFunction, "unlock"), "error state", "unlock twice");

	CheckEqual(Export(l_lock, ""), "ok", "lock");
	CheckEqual(Export(l_status, ""), "locked", "after locking");
	Check(Export(l_getKey, "Net #ecb").empty(), "no key while locked");
	l_run("unlock", "ok 0 0", [&](HWND d) {
		Press(d, IDOK);
		CheckEqual(Status(d), "Please type the master password.", "empty");
		Type(d, IDC_MASTER_PASSWORD, l_wrong);
		Press(d, IDOK);
		CheckEqual(Status(d), "Wrong password.", "wrong password");
		CheckEqual(std::to_string(::GetWindowTextLengthW(::GetDlgItem(d, IDC_MASTER_PASSWORD))), "0", "the field is cleared");
		Type(d, IDC_MASTER_PASSWORD, l_first);
		Press(d, IDOK);
	});
	CheckEqual(Export(l_getKey, "Net #ecb"), "ecb secret", "unlocked");

	l_run("change", "ok 0 0", [&](HWND d) {
		Type(d, IDC_MASTER_PASSWORD, l_wrong);
		Type(d, IDC_MASTER_NEW, l_second);
		Type(d, IDC_MASTER_REPEAT, l_second);
		::CheckDlgButton(d, IDC_MASTER_UNDERSTOOD, BST_CHECKED);
		Press(d, IDOK);
		CheckEqual(Status(d), "Wrong password.", "wrong old password");
		Type(d, IDC_MASTER_PASSWORD, l_first);
		Press(d, IDOK);
	});
	l_run("remove", "cancelled", [&](HWND d) {
		Type(d, IDC_MASTER_PASSWORD, l_first);
		Press(d, IDOK);
		CheckEqual(Status(d), "Wrong password.", "the old password no longer works");
		Press(d, IDCANCEL);
	});

	// Nothing of the passwords stays in this process, neither as typed nor as UTF-8.
	Export(l_lock, "");
	for(const std::string& l_text : {l_first, l_second, l_wrong})
	{
		std::string l_wide;
		for(const char l_char : l_text)
			(l_wide += l_char) += static_cast<char>(~0);
		CheckEqual(std::to_string(CountInMemory(l_text)), "0", "copies of a password as UTF-8");
		CheckEqual(std::to_string(CountInMemory(l_wide)), "0", "copies of a password as typed");
	}

	l_run("remove", "ok 9 0", [&](HWND d) { Type(d, IDC_MASTER_PASSWORD, l_second); Press(d, IDOK); });
	CheckEqual(Export(l_status, ""), "off", "after removing it");
	Check(ReadAll(l_path).starts_with(l_file.text), "the file is as before");
	s_context.clear();
}


// The data key is gone after locking, and no operation leaves a copy.
static void TestDataKeyWiped()
{
	s_context = "data key";
	const std::wstring l_path = NewFile(TestFiles()[1]);
	const CBlowIni l_ini(l_path);
	std::string l_random;
	for(int i = 0; i < 32; ++i)
		l_random += static_cast<char>(i * 7 + 3);
	const std::string l_inverted = Inverted(l_random);
	fish_master::test::QueueRandom(l_random);
	OPENSSL_cleanse(l_random.data(), l_random.size());
	Check(l_ini.SetMaster(TypedPassword(s_password)).result == MasterResult::Ok, "set");
	fish_master::test::QueueRandom(std::string());
	Check(CountInMemory(l_inverted) >= 1, "the search finds the data key while unlocked");
	Check(l_ini.ChangeMaster(TypedPassword(s_password), TypedPassword(s_otherPassword)).result == MasterResult::Ok, "change");
	l_ini.LockMaster();
	CheckEqual(std::to_string(CountInMemory(l_inverted)), "0", "copies after locking");
	s_context.clear();
}


/* ---- an older release with the same file ---- */

struct Release
{
	HMODULE module = nullptr;
	const fish_inject_engine_t* engine = nullptr;

	explicit Release(const std::wstring& a_folder)
	{
		// The stub of the compatibility test takes the place of fish_inject.dll.
		const HMODULE l_stub = ::LoadLibraryW(L"fish_inject.dll");
		module = ::LoadLibraryW((a_folder + L"\\fish_10.dll").c_str());
		const auto l_load = module ? reinterpret_cast<void(__stdcall*)(LOADINFO*)>(reinterpret_cast<void*>(::GetProcAddress(module, "LoadDll"))) : nullptr;
		const auto l_engine = l_stub ? reinterpret_cast<const fish_inject_engine_t* (*)()>(reinterpret_cast<void*>(::GetProcAddress(l_stub, "CompatRegisteredEngine"))) : nullptr;
		if(!l_load || !l_engine)
			return;
		LOADINFO l_info = {};
		l_info.mVersion = MAKELONG(7, 81);
		l_info.mBytes = 8192;
		l_load(&l_info);
		engine = l_engine();
	}
	std::string Call(const char* a_name, const std::string& a_data) const
	{
		const auto l_function = reinterpret_cast<MircFunction>(reinterpret_cast<void*>(::GetProcAddress(module, a_name)));
		return l_function ? Export(l_function, a_data) : "<missing>";
	}
	std::string Line(bool a_outgoing, const std::string& a_line) const
	{
		const std::string l_raw = a_line + "\r\n";
		char* l_result = (a_outgoing ? engine->OnOutgoingIRCLine : engine->OnIncomingIRCLine)(Known, l_raw.data(), l_raw.size());
		const std::string l_text = l_result ? l_result : l_raw;
		if(l_result)
			engine->FreeString(l_result);
		return l_text;
	}
};

// Every version writes the time to this item when it is told the path of blow.ini.
static std::string WithoutStartTime(std::string a_text)
{
	const std::string l_head = "[Test]\r\nStartUp=";
	const size_t l_pos = a_text.find(l_head);
	Check(l_pos != std::string::npos, "the start time was written");
	return l_pos == std::string::npos ? a_text : a_text.erase(l_pos, a_text.find("\r\n", l_pos + l_head.size()) + 2 - l_pos);
}

// master-test old <libcrypto-legacy.dll> <folder of a release> <folder for the results>
// Uses a protected file as mIRC does, then writes keys to files that are not protected.
static int OldRelease(wchar_t** argv)
{
	const Release l_release(argv[3]);
	if(!l_release.engine)
		return 1;
	const std::wstring l_folder = std::wstring(argv[4]) + L"\\";
	const std::string l_protected = ReadAll(l_folder + L"protected.ini");
	l_release.Call("FiSH_SetIniPath", UnicodeToCp(CP_UTF8, l_folder + L"protected.ini"));
	l_release.Line(false, ":srv 005 me NETWORK=Net :are supported by this server");
	for(const std::string l_target : {"#ecb", "#cbc", "#aead", "Both", "n[a]", "linked"})
	{
		const auto l_wire = l_release.Line(true, "PRIVMSG " + l_target + " :secret words");
		std::printf("%s: %s\n", l_target.c_str(), l_wire.empty() ? "blocked" : l_wire.substr(0, l_wire.find_last_not_of("\r\n") + 1).c_str());
		Check(!Contains(l_wire, "secret words"), "an old release sends no plaintext to " + l_target);
		l_release.Line(false, ":Both!u@h PRIVMSG " + l_target + " :+OK abcdefghijkl");
		l_release.Call("FiSH_GetKey10", "Net " + l_target);
	}
	Check(WithoutStartTime(ReadAll(l_folder + L"protected.ini")) == l_protected, "an old release leaves the protected file as it is");

	for(const auto& l_file : TestFiles())
	{
		static int ls_number = 0;
		const std::wstring l_path = l_folder + L"open" + std::to_wstring(++ls_number) + L".ini";
		WriteAll(l_path, l_file.text);
		l_release.Call("FiSH_SetIniPath", UnicodeToCp(CP_UTF8, l_path));
		for(const auto& l_key : l_file.keys)
			std::printf("%d %s [%s] [%s]\n", ls_number, l_key.contact.c_str(), l_release.Call("FiSH_GetKey10", "Net " + l_key.contact).c_str(),
				l_release.Line(true, "PRIVMSG " + l_key.contact + " :x").starts_with("PRIVMSG " + l_key.contact + " :+OK ") ? "legacy" : "other");
		l_release.Call("FiSH_WriteKey10", "raw_bytes Net Zed new secret");
		l_release.Call("FiSH_WriteKey10", "raw_bytes Net #cbc cbc:other secret");
		l_release.Call("FiSH_WriteAeadKey10", "Net Zed " + s_aeadHex);
		l_release.Call("FiSH_WriteAlias10", "Net Zed2 Zed 1");
		l_release.Call("FiSH_CopyAeadKey10", "Net Zed2 Zed");
		l_release.Call("FiSH_DelKey10", "Net #ecb");
		l_release.Call("FiSH_DelAeadKey10", "Net #aead");
	}
	return s_failures ? 1 : 0;
}


/* ---- what stays in the memory of the real DLL ---- */

// The keys that TestMemory looks for, with every byte inverted.
static std::vector<std::string> MemoryKeys(const std::wstring& a_path)
{
	std::vector<std::string> l_keys(1);
	for(const char l_char : ReadAll(a_path))
	{
		if(l_char == '\n')
			l_keys.emplace_back();
		else
			l_keys.back() += l_char;
	}
	l_keys.pop_back();
	return l_keys;
}

// master-test memory: uses keys in the ways that mIRC does, locks them, and searches this process.
static int MemoryChild(wchar_t** argv)
{
	const Release l_dll(argv[4]);
	if(!l_dll.engine)
		return 1;
	const std::wstring l_path = argv[3];
	const auto l_keys = MemoryKeys(l_path + L".keys");
	const auto l_dialog = reinterpret_cast<MircFunction>(reinterpret_cast<void*>(::GetProcAddress(l_dll.module, "FiSH_Master_Dialog")));
	l_dll.Call("FiSH_SetIniPath", UnicodeToCp(CP_UTF8, l_path));
	l_dll.Line(false, ":srv 005 me NETWORK=Net :are supported by this server");
	{
		std::thread l_thread([&] { CheckEqual(Export(l_dialog, "unlock"), "ok 0 0", "unlock"); });
		const HWND l_window = WaitForDialog();
		Type(l_window, IDC_MASTER_PASSWORD, Inverted("zebra") + Inverted(" crossing 1968"));
		Press(l_window, IDOK);
		l_thread.join();
	}
	int l_used = 0;
	const auto l_use = [&](bool a_locked) {
		for(int i = 0; i < 20; ++i)
		{
			for(const std::string l_target : {"short", "long", "cbc", "aead", "linked"})
			{
				for(const std::string l_command : {"PRIVMSG ", "NOTICE ", "TOPIC "})
				{
					const std::string l_wire = l_dll.Line(true, l_command + l_target + " :hello there");
					const auto l_text = l_wire.find(" :+");
					if(l_text == l_wire.npos)
						continue;
					++l_used;
					l_dll.Line(false, ":" + l_target + "!u@h " + l_command + "me " + l_wire.substr(l_text + 1));
				}
			}
			l_dll.Call("FiSH_AeadVerify", "Net aead");
			l_dll.Call("FiSH_HasAeadKey10", "aead");
			l_dll.Call("FiSH_ListKeys10", "count");
			if(!a_locked)
			{
				l_dll.Call("FiSH_GetKey10", "Net long hex");
				l_dll.Call("FiSH_WriteAlias10", "Net copy" + std::to_string(i) + " long nick");
				l_dll.Call("FiSH_CopyAeadKey10", "Net copy" + std::to_string(i) + " aead");
			}
		}
	};
	const auto l_count = [&](const char* a_when) {
		int l_total = 0;
		for(size_t i = 0; i < l_keys.size(); ++i)
		{
			const int l_found = CountInMemory(l_keys[i]);
			if(l_found)
				std::printf("%s: key %zu is found %d times\n", a_when, i, l_found);
			l_total += l_found;
		}
		return l_total;
	};
	l_use(false);
	Check(l_used > 100, "keys were used");
	{
		// The search works: it finds a key that is in use.
		std::string l_key = l_keys[1];
		for(char& l_char : l_key)
			l_char = static_cast<char>(~l_char);
		Check(CountInMemory(l_keys[1]) >= 1, "the search finds a key");
		OPENSSL_cleanse(l_key.data(), l_key.size());
	}
	l_dll.Call("FiSH_Master_Lock", "");
	CheckEqual(std::to_string(l_count("locked")), "0", "keys in memory after locking");
	l_use(true);
	CheckEqual(std::to_string(l_count("used while locked")), "0", "keys in memory later");

	// mIRC unloads the DLL while the dialog is open.
	s_context = "unload";
	std::string l_result;
	std::thread l_thread([&] { l_result = Export(l_dialog, "unlock"); });
	const HWND l_window = WaitForDialog();
	Check(l_window != nullptr, "the dialog is open");
	reinterpret_cast<int(__stdcall*)(int)>(reinterpret_cast<void*>(::GetProcAddress(l_dll.module, "UnloadDll")))(0);
	::FreeLibrary(l_dll.module);
	l_thread.join();
	CheckEqual(l_result, "cancelled", "the dialog is closed");
	Check(!::IsWindow(l_window), "its window is gone");
	Check(::GetModuleHandleW((std::wstring(argv[4]) + L"\\fish_10.dll").c_str()) != nullptr, "the DLL stays in memory");
	return s_failures ? 1 : 0;
}

static void TestMemory(const std::wstring& a_provider, const std::wstring& a_dll)
{
	s_context = "memory";
	const std::string l_keys[] = {"q7Zp-kW2x", "Vq8LongKeyWith40Characters_0123456789xyz", "cbcKey+9fJ3mQ7uTz", "c0ffee1234567890a1b2c3d4e5f60718293a4b5c6d7e8f901122334455667788"};
	TestFile l_file{"", "[FiSH]\r\nencrypt_notice=1\r\n[Net:short]\r\nkey=" + Wrapped(l_keys[0]) + "\r\nencrypt_topic=1\r\n[Net:long]\r\nkey=" + Wrapped(l_keys[1]) + "\r\n[Net:cbc]\r\nkey=" + Wrapped(l_keys[2])
		+ "\r\ncbc=1\r\n[Net:aead]\r\naead_key=" + Wrapped(l_keys[3]) + "\r\n[Net:linked]\r\nAlias=cbc\r\n", {}};
	const std::wstring l_path = NewFile(l_file);
	Check(CBlowIni(l_path).SetMaster(TypedPassword(L"zebra crossing 1968")).result == MasterResult::Ok, "set");
	std::string l_list, l_raw, l_hex;
	for(const auto& l_key : l_keys)
		l_list += Inverted(l_key) + "\n";
	for(size_t i = 0; i < 64; i += 2)
		l_raw += static_cast<char>(std::stoi(l_keys[3].substr(i, 2), nullptr, 16));
	for(const unsigned char l_byte : l_keys[1])
	{
		char l_digits[3];
		sprintf_s(l_digits, "%02x", l_byte);
		l_hex += l_digits;
	}
	WriteAll(l_path + L".keys", l_list + Inverted(l_raw) + "\n" + Inverted(l_hex) + "\n");
	CheckEqual(std::to_string(EndOf(StartChild(L"memory", a_provider, L"\"" + l_path + L"\" \"" + a_dll.substr(0, a_dll.find_last_of(L"\\/")) + L"\""))), "0", "the child finds nothing, see above");
	s_context.clear();
}


// The file that OldRelease starts from.
static int PrepareOld(wchar_t** argv)
{
	const std::wstring l_path = std::wstring(argv[3]) + L"\\protected.ini";
	WriteAll(l_path, TestFiles()[1].text);
	return CBlowIni(l_path).SetMaster(TypedPassword(s_password)).result == MasterResult::Ok && !s_failures ? 0 : 1;
}


// test-master.ps1 runs the slow tests in processes of their own: FISH_MASTER_ONLY names the one to
// run, and FISH_MASTER_EXCEPT those that run elsewhere. Without them everything runs here.
static int s_testsRun = 0;
static void Timed(const std::string& a_name, const std::function<void()>& a_test)
{
	static const std::string Only = Environment("FISH_MASTER_ONLY"), Except = " " + Environment("FISH_MASTER_EXCEPT") + " ";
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
	const bool l_crash = argc == 7 && !wcscmp(argv[1], L"crash"), l_race = argc == 7 && !wcscmp(argv[1], L"race"), l_memory = argc == 5 && !wcscmp(argv[1], L"memory");
	const bool l_old = argc == 5 && !wcscmp(argv[1], L"old"), l_prepare = argc == 4 && !wcscmp(argv[1], L"prepare");
	if(argc < 2 || !OSSL_PROVIDER_load(nullptr, "default") || !OSSL_PROVIDER_load(nullptr, UnicodeToCp(CP_ACP, argv[l_crash || l_race || l_memory || l_old || l_prepare ? 2 : 1]).c_str()))
		return 1;
	DllMain(nullptr, DLL_PROCESS_ATTACH, nullptr);
	if(l_crash)
		return CrashChild(argv);
	if(l_race)
		return RaceChild(argv);
	if(l_memory)
		return MemoryChild(argv);
	if(l_old)
		return OldRelease(argv);
	if(l_prepare)
		return PrepareOld(argv);

	wchar_t l_folder[MAX_PATH];
	::GetFullPathNameW(L"files", MAX_PATH, l_folder, nullptr);
	::CreateDirectoryW(l_folder, nullptr);
	s_folder = l_folder;
	WNDCLASSW l_class = {};
	l_class.lpfnWndProc = MircWindow;
	l_class.hInstance = ::GetModuleHandleW(nullptr);
	l_class.lpszClassName = L"FakeMirc";
	::RegisterClassW(&l_class);
	s_mircWindow = ::CreateWindowW(l_class.lpszClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, l_class.hInstance, nullptr);
	if(!s_mircWindow)
		return 1;

	Timed("TestVectors", [&] { TestVectors(); });
	Timed("TestDataKeyWiped", [&] { TestDataKeyWiped(); });
	Timed("TestLifeCycle", [&] { TestLifeCycle(); });
	Timed("TestStorage", [&] { TestStorage(); });
	Timed("TestDamagedFiles", [&] { TestDamagedFiles(); });
	Timed("TestOrphaned", [&] { TestOrphaned(); });
	Timed("TestCopies", [&] { TestCopies(); });
	Timed("TestInjectedFailures", [&] { TestInjectedFailures(); });
	Timed("TestCrashes", [&] { TestCrashes(argv[1]); });
	Timed("TestForcedOrder", [&] { TestForcedOrder(); });
	Timed("TestSpellings", [&] { TestSpellings(); });
	Timed("TestRaces", [&] { TestRaces(argv[1]); });
	Timed("TestLargeFile", [&] { TestLargeFile(); });
	Timed("TestRealFailures", [&] { TestRealFailures(); });
	Timed("TestTargets", [&] { TestTargets(); });
	Timed("TestHeaders", [&] { TestHeaders(); });
	Timed("TestRandomFiles", [&] { TestRandomFiles(); });
	Timed("TestLockedWebSocket", [&] { TestLockedWebSocket(); });
	Timed("TestDeletion", [&] { TestDeletion(); });
	Timed("TestLines", [&] { TestLines(); });
	if(argc > 2)
	{
		Timed("TestMemory", [&] { TestMemory(argv[1], argv[2]); });
		Timed("TestDialog", [&] { TestDialog(argv[2]); });
	}

	Check(s_testsRun > 0, "a test of this name exists");
	if(s_failures)
		std::printf("%d of %d checks failed.\n", s_failures, s_checks);
	else
		std::printf("Master password tests passed (%d checks).\n", s_checks);
	return s_failures ? 1 : 0;
}
