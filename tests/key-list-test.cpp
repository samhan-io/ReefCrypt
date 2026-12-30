// The key list behind /FiSH.listkeys: CBlowIni::ListKeys and, with a built fish_10.dll, the
// FiSH_ListKeys10 export. Built by tests/test-key-list.ps1.
#include "fish-internal.h"
#include "aead_keyx.h"
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <openssl/provider.h>

typedef int (__stdcall* MircFunction)(HWND, HWND, char*, char*, BOOL, BOOL);

static int s_failures = 0;

static void Check(bool a_condition, const char* a_what)
{
	if(!a_condition)
	{
		std::fprintf(stderr, "FAILED: %s\n", a_what);
		++s_failures;
	}
}

static std::string ReadFileBytes(const wchar_t* a_path)
{
	std::ifstream file(a_path, std::ios::binary);
	return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

static bool Has(const std::vector<std::string>& a_list, const std::string& a_line)
{
	return std::count(a_list.begin(), a_list.end(), a_line) == 1;
}

static std::vector<std::string> List(const CBlowIni& a_ini)
{
	bool ok = false;
	const auto list = a_ini.ListKeys(fish_aead_kx::VerifiedTag, ok);
	Check(ok, "blow.ini was read");
	return list;
}

static void Put(const wchar_t* a_path, const wchar_t* a_section, const wchar_t* a_key, const wchar_t* a_value)
{
	Check(WritePrivateProfileStringW(a_section, a_key, a_value, a_path) != 0, "test entry written");
}

static const std::string AeadHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

static void Fill(CBlowIni& a_ini, const wchar_t* a_path)
{
	Put(a_path, L"FiSH", L"process_incoming", L"1");
	Put(a_path, L"Test", L"StartUp", L"1");
	Check(a_ini.WriteBlowKey("TestNet", "#ecb", std::string("secret-ecb-key")), "ECB key written");
	Check(a_ini.WriteBlowKey("TestNet", "#cbc", std::string("cbc:secret-cbc-key")), "CBC key written");
	Put(a_path, L"oldnick", L"key", L"plain-global-key");
	Put(a_path, L"oldcbc", L"key", L"cbc:plain-global-cbc");
	Put(a_path, L"TestNet:broken", L"key", L"+OK broken");
	Put(a_path, L"TestNet:linked", L"Alias", L"#cbc");
	Put(a_path, L"TestNet:dangling", L"Alias", L"nobody");
	Put(a_path, L"TestNet:empty", L"date", L"1/1/2020");
	Put(a_path, L"OtherNet:a~b~", L"key", L"tilde-section-key");
	Check(a_ini.SetAeadKey("TestNet", "#ecb", AeadHex), "AEAD key beside an ECB key");
	Check(a_ini.SetAeadKey("TestNet", "verified", AeadHex), "AEAD key");
	std::string tag;
	Check(fish_aead_kx::VerifiedTag(AeadHex, tag) && a_ini.SetAeadVerified("TestNet", "verified", tag), "verified mark");
	Check(a_ini.SetAeadKey("TestNet", "stale", AeadHex) && a_ini.SetAeadVerified("TestNet", "stale", "0123"), "stale mark");
	Check(a_ini.SetAeadKey("OtherNet", "A[b]", AeadHex), "AEAD key for a bracket nick");
	Check(a_ini.SetAeadKey("OtherNet", "x~y", AeadHex), "AEAD key for a tilde nick");
	Put(a_path, L"TestNet:garbage", L"aead_key", L"+OK broken");
	Put(a_path, L"TestNet:short", L"aead_key", L"abcdef");
}

static void CheckList(const std::vector<std::string>& a_list, bool a_noLegacy)
{
	Check(Has(a_list, "TestNet #ecb ECB unverified -"), "ECB and AEAD on one line");
	Check(Has(a_list, "TestNet #cbc CBC - -"), "CBC");
	Check(Has(a_list, "* oldnick ECB - -"), "section without a network");
	Check(Has(a_list, "* oldcbc CBC - -"), "section without a network, CBC");
	Check(Has(a_list, "TestNet broken unreadable - -"), "unreadable key");
	Check(Has(a_list, "TestNet linked CBC - #cbc"), "alias");
	Check(Has(a_list, "TestNet dangling broken - nobody"), "alias without a key");
	Check(Has(a_list, "TestNet verified - verified -"), "verified AEAD key");
	Check(Has(a_list, "TestNet stale - unverified -"), "a mark for another key does not count");
	// The legacy section a~b~ belongs to the bracket nick.
	Check(Has(a_list, "OtherNet a[b] ECB unverified -"), "encoded AEAD section merged with its legacy section");
	Check(Has(a_list, "OtherNet x~y - unverified -"), "encoded tilde nick");
	Check(Has(a_list, "TestNet garbage - unreadable -"), "AEAD key that does not unwrap");
	Check(Has(a_list, "TestNet short - unreadable -"), "AEAD key of the wrong size");
	for(const auto& line : a_list)
	{
		Check(line.find(" FiSH ") == std::string::npos && line.find(" Test ") == std::string::npos
			&& line.find(" empty ") == std::string::npos && line.find("a~b~") == std::string::npos
			|| line.starts_with("* "), "only sections with a key are listed, once");
		Check(line.find("secret") == std::string::npos && line.find("-global-") == std::string::npos
			&& line.find("tilde-section") == std::string::npos && line.find("+OK") == std::string::npos
			&& line.find(AeadHex.substr(0, 16)) == std::string::npos, "no key material");
	}
	// Legacy mode also writes [contact] beside [network:contact].
	Check(Has(a_list, "* #ecb ECB - -") == !a_noLegacy, "legacy copy of a key");
}

int main(int argc, char** argv)
{
	// Same call the injector makes, so the "+OK " values below really go through Blowfish.
	if(argc < 2 || !OSSL_PROVIDER_load(nullptr, argv[1]) || !OSSL_PROVIDER_load(nullptr, "default"))
	{
		std::fputs("Could not load the OpenSSL legacy provider.\n", stderr);
		return 1;
	}
	wchar_t path[MAX_PATH];
	if(!GetFullPathNameW(L"key-list.ini", MAX_PATH, path, nullptr))
		return 1;

	CBlowIni ini(path);
	Check(List(ini).empty(), "a missing blow.ini has no keys");
	Check(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "listing does not create blow.ini");

	Fill(ini, path);
	const std::string before = ReadFileBytes(path);
	const auto list = List(ini);
	CheckList(list, false);
	Check(ReadFileBytes(path) == before, "listing does not modify blow.ini");

	// no_legacy=1 reads names as UTF-8 and never falls back to sections without a network.
	wchar_t noLegacyPath[MAX_PATH];
	if(!GetFullPathNameW(L"key-list-nolegacy.ini", MAX_PATH, noLegacyPath, nullptr))
		return 1;
	Put(noLegacyPath, L"FiSH", L"no_legacy", L"1");
	CBlowIni modern(noLegacyPath);
	Fill(modern, noLegacyPath);
	const std::string utf8Nick = "zo\xc3\xab";
	Check(modern.WriteBlowKey("TestNet", utf8Nick, std::string("secret-utf8")), "non-ASCII nick written");
	const auto modernList = List(modern);
	CheckList(modernList, true);
	Check(Has(modernList, "TestNet " + utf8Nick + " ECB - -"), "non-ASCII nick is returned as UTF-8");

	// Windows stores a fullwidth r as a plain one in an ANSI file, which is the key of another channel.
	const std::string wideName = "#\xef\xbd\x92op";
	if(GetACP() != CP_UTF8)
	{
		Check(modern.SetAeadKey("TestNet", "#rop", AeadHex) && modern.GetAeadKey("TestNet", wideName) == AeadHex, "an ANSI file mixes up two names");
		Check(!modern.KeepsName("TestNet", wideName) && !modern.KeepsName("TestNet", "#\xe6\x97\xa5"), "names that an ANSI file cannot hold");
	}
	Check(modern.KeepsName("TestNet", "#rop") && modern.KeepsName("TestNet", "[b]{o}|^b"), "names that an ANSI file holds");
	Check(!modern.KeepsName("TestNet", "#a\xff") && !modern.KeepsName("TestNet", "#a:b\xe2\x82"), "names that are not UTF-8");
	Check(ini.KeepsName("TestNet", wideName) && ini.KeepsName("TestNet", utf8Nick), "without no_legacy, an ANSI file holds the bytes");
	wchar_t widePath[MAX_PATH];
	if(!GetFullPathNameW(L"key-list-wide.ini", MAX_PATH, widePath, nullptr))
		return 1;
	HANDLE wideFile = CreateFileW(widePath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
	DWORD wideWritten = 0;
	const wchar_t wideText[] = L"\xFEFF[FiSH]\r\nno_legacy=1\r\n";
	Check(WriteFile(wideFile, wideText, sizeof(wideText) - sizeof(wchar_t), &wideWritten, nullptr) != FALSE, "a UTF-16 file");
	CloseHandle(wideFile);
	CBlowIni wide(widePath);
	Check(wide.NoLegacy() && wide.KeepsName("TestNet", wideName) && wide.SetAeadKey("TestNet", wideName, AeadHex)
		&& wide.GetAeadKey("TestNet", wideName) == AeadHex && wide.GetAeadKey("TestNet", "#rop").empty(), "a UTF-16 file holds every name");

	// Hundreds of entries, more than one section name buffer.
	for(int i = 0; i < 600; ++i)
	{
		const std::wstring section = L"BigNet:contact" + std::to_wstring(1000 + i);
		Put(path, section.c_str(), L"key", L"bulk-key");
	}
	const auto big = List(ini);
	Check(big.size() == list.size() + 600, "hundreds of entries");
	Check(Has(big, "BigNet contact1599 ECB - -"), "last bulk entry");

	// The export of a built DLL.
	if(argc > 2)
	{
		const HMODULE dll = LoadLibraryExA(argv[2], nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
		const auto setPath = dll ? reinterpret_cast<MircFunction>(GetProcAddress(dll, "FiSH_SetIniPath")) : nullptr;
		const auto listKeys = dll ? reinterpret_cast<MircFunction>(GetProcAddress(dll, "FiSH_ListKeys10")) : nullptr;
		if(!setPath || !listKeys)
		{
			std::fputs("fish_10.dll lacks FiSH_ListKeys10.\n", stderr);
			return 1;
		}
		const auto call = [](MircFunction a_function, const std::string& a_input) {
			char data[4096] = {}, parms[4096] = {};
			strcpy_s(data, a_input.c_str());
			a_function(nullptr, nullptr, data, parms, TRUE, FALSE);
			return std::string(data);
		};
		int size = WideCharToMultiByte(CP_UTF8, 0, path, -1, nullptr, 0, nullptr, nullptr);
		std::string utf8Path(size, '\0');
		WideCharToMultiByte(CP_UTF8, 0, path, -1, utf8Path.data(), size, nullptr, nullptr);
		call(setPath, utf8Path.c_str());
		const std::string unchanged = ReadFileBytes(path);

		Check(call(listKeys, "count") == std::to_string(big.size()), "export: count");
		std::vector<std::string> entries;
		for(size_t i = 1; i <= big.size(); ++i)
			entries.push_back(call(listKeys, std::to_string(i)));
		Check(entries == big, "export: every entry, same as ListKeys");
		Check(call(listKeys, "0").empty() && call(listKeys, std::to_string(big.size() + 1)).empty(), "export: out of range");
		Check(call(listKeys, "nonsense") == "error", "export: bad argument");
		Check(ReadFileBytes(path) == unchanged, "export: blow.ini is not modified");

		// Entries come from the reading that "count" took, until the next one.
		Put(path, L"AaaNet:first", L"key", L"later-key");
		Check(call(listKeys, "1") == big.front(), "export: consistent view");
		Check(call(listKeys, "count") == std::to_string(big.size() + 1), "export: count reads again");
		std::puts("Checked the FiSH_ListKeys10 export.");
	}

	if(s_failures)
		return 1;
	std::puts("Key list tests passed.");
	return 0;
}
