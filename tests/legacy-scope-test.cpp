#include "fish-internal.h"
#include <cstdio>
#include <openssl/provider.h>

// The runner supplies an isolated working directory and an empty profile.
int main(int argc, char** argv)
{
	// Same call the injector makes, so the "+OK " values below really go through Blowfish.
	if(argc < 2 || !OSSL_PROVIDER_load(nullptr, argv[1]))
	{
		std::fputs("Could not load the OpenSSL legacy provider.\n", stderr);
		return 1;
	}
	wchar_t path[MAX_PATH];
	if(!GetFullPathNameW(L"legacy-scope.ini", MAX_PATH, path, nullptr))
		return 1;
	CBlowIni ini(path);
	bool cbc = false;
	bool unreadable = false;
	if(!WritePrivateProfileStringW(L"nick", L"key", L"global-key", path))
		return 1;
	if(ini.GetBlowKey("network", "nick", cbc, &unreadable) != "global-key" || unreadable)
		return 1;

	if(!WritePrivateProfileStringW(L"network:nick", L"key", L"+OK broken", path))
		return 1;
	if(!ini.GetBlowKey("network", "nick", cbc, &unreadable).empty() || !unreadable)
	{
		std::fputs("Unreadable network key did not block global fallback.\n", stderr);
		return 1;
	}
	// A well-formed "+OK " value whose last block is truncated is also unreadable (runs real crypto).
	std::string encrypted;
	if(!blowfish_encrypt("network-key", encrypted, "blowinikey"))
		return 1;
	const std::wstring truncated = L"+OK " + std::wstring(encrypted.begin(), encrypted.end()) + L"abc";
	if(!WritePrivateProfileStringW(L"network:nick", L"key", truncated.c_str(), path))
		return 1;
	if(!ini.GetBlowKey("network", "nick", cbc, &unreadable).empty() || !unreadable)
	{
		std::fputs("Truncated encrypted key was accepted.\n", stderr);
		return 1;
	}
	if(!WritePrivateProfileStringW(L"network:alias", L"Alias", L"nick", path))
		return 1;
	if(!ini.GetBlowKey("network", "alias", cbc, &unreadable).empty() || !unreadable)
		return 1;
	// A real, decryptable "+OK " value must be read back as the plaintext key.
	const std::wstring valid = L"+OK " + std::wstring(encrypted.begin(), encrypted.end());
	if(!WritePrivateProfileStringW(L"network:nick", L"key", valid.c_str(), path))
		return 1;
	if(ini.GetBlowKey("network", "nick", cbc, &unreadable) != "network-key" || unreadable)
	{
		std::fputs("Encrypted key was not decrypted.\n", stderr);
		return 1;
	}
	if(ini.GetBlowKey("network", "alias", cbc, &unreadable) != "network-key" || unreadable)
		return 1;

	// Older versions accepted CBC keys of any length (the cipher uses the first 56 bytes).
	const std::string longKey(64, 'k');
	if(!ini.WriteBlowKey("network", "longcbc", "cbc:" + longKey)
		|| ini.GetBlowKey("network", "longcbc", cbc, &unreadable) != longKey || !cbc || unreadable)
	{
		std::fputs("A CBC key longer than 56 bytes was refused.\n", stderr);
		return 1;
	}
	// ECB keeps its 56-byte limit while enforce_max_key_length is on (the default).
	if(ini.WriteBlowKey("network", "longecb", longKey))
	{
		std::fputs("An ECB key longer than 56 bytes was accepted.\n", stderr);
		return 1;
	}

	// A contact called "fish" can share the section [FiSH] with the settings, which must survive.
	for(const wchar_t* noLegacy : {L"0", L"1"})
	{
		const std::pair<const wchar_t*, const wchar_t*> settings[] = {{L"no_legacy", noLegacy}, {L"mark_position", L"2"}, {L"plain_prefix", L"\"+q \""}, {L"encrypt_notice", L"1"}};
		for(const auto& [name, value] : settings)
			WritePrivateProfileStringW(L"FiSH", name, value, path);
		CBlowIni options(path);
		const auto intact = [&](const char* step, const std::string& contact) {
			for(const auto& [name, value] : settings)
			{
				wchar_t stored[20] = {};
				GetPrivateProfileStringW(L"FiSH", name, L"", stored, 20, path);
				if(std::wstring(stored) != (value[0] == L'"' ? L"+q " : value))
				{
					std::fprintf(stderr, "%s [%s] changed the setting %ls.\n", step, contact.c_str(), name);
					return false;
				}
			}
			return true;
		};
		for(const std::string contact : {"fish", "FiSH", "FISH", "fish ", " fish"})
		{
			for(const std::string key : {"key", "cbc:key"})
			{
				if(!options.WriteBlowKey("network", contact, key) || options.GetBlowKey("network", contact, cbc) != "key" || !intact("Setting the key of", contact)
					|| !options.DeleteBlowKey("network", contact) || !options.GetBlowKey("network", contact, cbc).empty() || !intact("Removing the key of", contact)
					|| !options.DeleteBlowKey("network", contact) || !intact("Removing no key of", contact))
				{
					std::fprintf(stderr, "The contact [%s] with no_legacy=%ls.\n", contact.c_str(), noLegacy);
					return 1;
				}
			}
		}
		// Nick changes copy a key to the new nick.
		if(!options.WriteBlowKey("network", "before", std::string("key")) || options.WriteBlowAlias("network", "fish", "before", true) != CBlowIni::AliasWriteResult::Ok
			|| !intact("Copying a key to", "fish") || !options.DeleteBlowKey("network", "fish") || !intact("Removing the copied key of", "fish"))
			return 1;
	}
	return 0;
}
