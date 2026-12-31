#include "fish-internal.h"
#include "master.h"
#include <algorithm>
#include <cwchar>
#include <string_view>
#include <time.h>
#include <openssl/crypto.h>

#define INI_SECTION L"FiSH"

static constexpr wchar_t ALIAS_ITEM[] = L"Alias";
// Older versions ignore this one.
static constexpr wchar_t PLAIN_SERVER_ITEM[] = L"allow_plain";
static constexpr wchar_t AEAD_KEY_ITEM[] = L"aead_key";
// Fingerprint of the AEAD key whose verification code the user confirmed. Older versions
// ignore it, and it stops matching as soon as the key changes.
static constexpr wchar_t AEAD_VERIFIED_ITEM[] = L"aead_verified";
// The same for the key and the nick together. Up to 1.2, a nick change copied aead_verified.
static constexpr wchar_t AEAD_VERIFIED_NICK_ITEM[] = L"aead_verified_nick";
static constexpr wchar_t MASTER_ITEM[] = L"master";

template <typename String>
static void WipeString(String& a_value)
{
	if(!a_value.empty())
		OPENSSL_cleanse(a_value.data(), a_value.size() * sizeof(a_value[0]));
	a_value.clear();
}

static constexpr int MAX_ALIAS_HOPS = 8;

static bool IsAliasContact(const std::string& a_contact)
{
	return !a_contact.empty() && a_contact.find_first_of(": \t\r\n") == std::string::npos;
}


static bool IsAeadName(const std::string& a_name)
{
	if(a_name.empty())
		return false;
	for(unsigned char l_char : a_name)
	{
		if(l_char <= ' ' || l_char == ':' || l_char == 127)
			return false;
	}
	return true;
}


// The socket and mIRC script supply the normalized NETWORK token. Reject
// other input at the storage boundary so profile escaping cannot alias it.
static bool IsAeadNetwork(const std::string& network)
{
	return !network.empty() && network.find_first_not_of(
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == std::string::npos;
}


// Older profiles replace both square brackets with a tilde in section names.
// Use a reserved section namespace for those three characters. All other
// contacts keep their existing directly editable network:contact sections.
static constexpr std::wstring_view AeadSectionPrefix = L":aead:";

static std::string AeadSection(const std::string& network, const std::string& contact)
{
	if(contact.find_first_of("[]~") == std::string::npos)
		return network + ":" + contact;
	constexpr char digits[] = "0123456789abcdef";
	std::string section = ":aead:" + network + ":";
	for(unsigned char byte : contact)
	{
		if(byte >= 'A' && byte <= 'Z')
			byte += 'a' - 'A';
		section += digits[byte >> 4];
		section += digits[byte & 15];
	}
	return section;
}


static std::wstring AeadSectionContact(std::wstring_view section, UINT codePage)
{
	const bool encoded = section.starts_with(AeadSectionPrefix);
	if(encoded)
		section.remove_prefix(AeadSectionPrefix.size());
	const auto separator = section.find(L':');
	if(separator == 0 || separator == std::wstring_view::npos)
		return {};
	const auto contact = section.substr(separator + 1);
	if(!encoded)
		return std::wstring(contact);

	constexpr std::wstring_view digits = L"0123456789abcdef";
	if(contact.size() % 2)
		return {};
	std::string bytes;
	for(size_t i = 0; i < contact.size(); i += 2)
	{
		const auto high = digits.find(contact[i]);
		const auto low = digits.find(contact[i + 1]);
		if(high == digits.npos || low == digits.npos)
			return {};
		bytes += static_cast<char>((high << 4) | low);
	}
	return UnicodeFromCp(codePage, bytes);
}


static std::wstring FoldTargetName(std::wstring a_target)
{
	// For fail-closed detection, cover the legacy INI aliases as well as
	// RFC 1459 equivalences. A match here never selects a key for encryption.
	for(wchar_t& l_char : a_target)
	{
		if(l_char == L'[' || l_char == L']' || l_char == L'{' || l_char == L'}' || l_char == L'^')
			l_char = L'~';
		else if(l_char == L'\\')
			l_char = L'|';
	}
	return a_target;
}


// The master item is written by blowini_master.cpp only: a setting of that name would lock the
// user out of all keys.
static bool IsMasterItem(const std::wstring& a_section, const wchar_t* a_key)
{
	return a_key && !_wcsicmp(a_section.c_str(), INI_SECTION) && !_wcsicmp(a_key, MASTER_ITEM);
}


CBlowIni::CBlowIni(std::wstring a_iniPath)
{
	SetIniPath(a_iniPath);

	m_iniBlowKey = "blowinikey\0ADDITIONAL SPACE FOR CUSTOM BLOW.INI PASSWORD";
	// well, it's open source now, but hex editing the DLL might still
	// be easier in some cases.
}


void CBlowIni::SetIniPath(std::wstring a_iniPath)
{
	if(!m_master || a_iniPath != m_iniPath)
	{
		m_iniPath = a_iniPath;
		ResetMaster();
	}
	RemoveLeftoverCopies();
	// allow no_legay setting to be read in GetBool call... *hack*:
	m_noLegacy = false;
	m_noLegacy = GetBool(L"no_legacy", false);
}


bool CBlowIni::IsWritable() const
{
	wchar_t l_buf[20] = {0};
	swprintf_s(l_buf, 19, L"%lld", time(nullptr));
	WriteLock l_write;
	LockForWriting(l_write, WriteTimeout, false);
	if(!l_write)
		return ::GetFileAttributesW(m_iniPath.c_str()) != INVALID_FILE_ATTRIBUTES; // Another copy of mIRC is writing to it.

	return (::WritePrivateProfileStringW(L"Test", L"StartUp", l_buf, m_iniPath.c_str()) != 0);
}


std::wstring CBlowIni::GetStringW(const wchar_t* a_key, const wchar_t* a_default) const
{
	// Windows removes trailing spaces from the default, so "+p " would become "+p".
	// Ask for a value that no profile contains, and return the default as it is.
	static constexpr wchar_t NotFound[] = L"\x01";
	wchar_t l_buf[4096] = {0};

	::GetPrivateProfileStringW(INI_SECTION, a_key, NotFound, l_buf, 4095, m_iniPath.c_str());

	if(!std::wcscmp(l_buf, NotFound))
		return a_default ? a_default : L"";
	return l_buf;
}


std::string CBlowIni::GetString(const wchar_t* a_key, const wchar_t* a_default) const
{
	return UnicodeToCp(CP_UTF8, GetStringW(a_key, a_default));
}


bool CBlowIni::GetBool(const wchar_t* a_key, bool a_default) const
{
	const std::wstring l_val = GetStringW(a_key, (a_default ? L"1" : L"0"));

	return (l_val.empty() ? a_default : (l_val[0] != L'0' && l_val[0] != L'n' && l_val[0] != L'N'));
}


size_t CBlowIni::MaxKeyLength(bool a_cbc) const
{
	// Older versions accepted any CBC key, and any ECB key once enforce_max_key_length
	// was off: the ciphers use the first 56 (CBC) or 72 (ECB) bytes. Keep accepting such
	// keys so a long key still shared with other clients can be set again. The upper
	// bound only keeps the wrapped value well inside the 4096-character INI read buffer.
	if(!a_cbc && GetBool(L"enforce_max_key_length", true))
		return 56;
	return 1024;
}


int CBlowIni::GetInt(const wchar_t* a_key, int a_default) const
{
	return ::GetPrivateProfileIntW(INI_SECTION, a_key, a_default, m_iniPath.c_str());
}


bool CBlowIni::SetInt(const wchar_t* a_key, int a_value) const
{
	wchar_t l_buf[20] = {0};
	swprintf_s(l_buf, 19, L"%d", a_value);
	if(IsMasterItem(INI_SECTION, a_key))
		return false;
	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;

	return (::WritePrivateProfileStringW(INI_SECTION, a_key, l_buf, m_iniPath.c_str()) != FALSE);
}


bool CBlowIni::SetString(const std::string& a_key, const std::string& a_value) const
{
	if(a_key.empty() || a_key.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos
		|| a_value.find_first_of("\r\n") != std::string::npos || !Utf8Validate(a_value.c_str())
		|| IsMasterItem(INI_SECTION, UnicodeFromCp(CP_UTF8, a_key).c_str()))
		return false;

	std::wstring l_value = UnicodeFromCp(CP_UTF8, a_value);
	if(a_key == "mark_encrypted")
	{
		// The $chr(N) form reads back the same from an ANSI and from a UTF-8 file.
		std::wstring l_escaped;
		for(const wchar_t l_char : l_value)
		{
			if(l_char >= 0xD800 && l_char <= 0xDFFF)
				return false; // $chr(N) stops at 65535.
			if(l_char < 0x7F)
				l_escaped += l_char;
			else
				l_escaped += L"$chr(" + std::to_wstring(static_cast<unsigned>(l_char)) + L")";
		}
		l_value.swap(l_escaped);
	}
	else if(UnicodeFromCp(CP_ACP, UnicodeToCp(CP_ACP, l_value)) != l_value)
		return false;

	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;
	// This API changes one entry and keeps the encoding of the file, unlike mIRC's /writeini.
	return (::WritePrivateProfileStringW(INI_SECTION, UnicodeFromCp(CP_UTF8, a_key).c_str(), l_value.c_str(), m_iniPath.c_str()) != FALSE);
}


std::string CBlowIni::FixContactName(const std::string& a_name)
{
	std::string l_result;

	l_result.reserve(a_name.size());

	for(size_t p = 0; p < a_name.size(); p++)
	{
		l_result += (a_name[p] == '[' || a_name[p] == ']' ? '~' : a_name[p]);
	}

	return l_result;
}


std::string CBlowIni::GetBlowKey(const std::string& a_name, bool& ar_cbc, bool& ar_keyUnreadable) const
{
	const std::string l_iniSection = FixContactName(a_name);
	std::string l_blowKey;

	if(m_noLegacy)
	{
		std::wstring l_value;
		if(!ReadSectionValue(a_name, L"key", l_value))
			ar_keyUnreadable = true;
		l_blowKey = UnicodeToCp(CP_UTF8, l_value);
		WipeString(l_value);
	}
	else
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath);
		char l_buf[4096] = {0};

		// use ANSI to maintain backwards compatibility to old blow.ini / fish.dlls.
		::GetPrivateProfileStringA(l_iniSection.c_str(), "key", "", l_buf, 4095, l_ansiFileName.c_str());

		if(*l_buf == 0)
		{
			// fallback for INI filenames with non-ANSI characters:
			std::wstring l_value;
			if(!ReadSectionValue(a_name, L"key", l_value))
				ar_keyUnreadable = true;
			l_blowKey = UnicodeToCp(CP_ACP, l_value);
			WipeString(l_value);
		}
		else
		{
			l_blowKey = l_buf;
		}
		OPENSSL_cleanse(l_buf, sizeof(l_buf));
	}

	bool l_obfuscated = false;
	if(!l_blowKey.empty() && !ReadStoredKey(fish_master::Item::Key, l_blowKey, l_obfuscated))
		ar_keyUnreadable = true;

	ar_cbc = GetSectionBool(a_name, L"cbc", false);
	// An obfuscated CBC key with a separate mode flag can itself start with "cbc:".
	if(!ar_cbc || !l_obfuscated)
		ar_cbc = HasCBCPrefix(l_blowKey, true) || ar_cbc;

	return l_blowKey;
}


std::string CBlowIni::FindBlowKey(const std::string& a_network, const std::string& a_contact,
	bool& ar_cbc, std::string& ar_alias, bool& ar_keyUnreadable) const
{
	const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
	const std::string l_networkSection = a_network + ":" + a_contact;
	std::wstring l_alias;
	ar_cbc = false;
	ar_alias.clear();
	if(!ReadSectionValue(l_networkSection, ALIAS_ITEM, l_alias))
	{
		ar_keyUnreadable = true; // Not the same as no key: nothing may be sent then.
		return {};
	}
	ar_alias = UnicodeToCp(l_codePage, l_alias);
	if(!ar_alias.empty())
		return {};

	std::string l_result = GetBlowKey(l_networkSection, ar_cbc, ar_keyUnreadable);
	// Only an absent network key permits fallback to the global contact.
	if(!m_noLegacy && l_result.empty() && !ar_keyUnreadable)
	{
		if(!ReadSectionValue(a_contact, ALIAS_ITEM, l_alias))
		{
			ar_keyUnreadable = true;
			return {};
		}
		ar_alias = UnicodeToCp(l_codePage, l_alias);
		if(!ar_alias.empty())
		{
			ar_cbc = false;
			return {};
		}
		l_result = GetBlowKey(a_contact, ar_cbc, ar_keyUnreadable);
	}

	return l_result;
}


std::string CBlowIni::ResolveBlowKey(const std::string& a_network, const std::string& a_contact,
	bool& ar_cbc, bool& ar_aliasBroken, bool& ar_keyUnreadable) const
{
	// Alias= entries are no longer written, but older blow.ini files may still contain them.
	// Follow them a bounded number of hops; a chain that ends without a key is reported as
	// broken so callers can refuse to send plaintext instead of treating it as "no key".
	// A key that exists but cannot be read is reported through ar_keyUnreadable instead.
	std::string l_contact = a_contact, l_alias;
	ar_aliasBroken = false;

	for(int l_hop = 0; l_hop <= MAX_ALIAS_HOPS; l_hop++)
	{
		std::string l_key = FindBlowKey(a_network, l_contact, ar_cbc, l_alias, ar_keyUnreadable);
		if(l_alias.empty())
		{
			if(l_hop > 0 && l_key.empty() && !ar_keyUnreadable)
				break;
			return l_key;
		}
		if(!IsAliasContact(l_alias))
			break;
		l_contact = l_alias;
	}

	ar_cbc = false;
	ar_aliasBroken = true;
	return {};
}


std::string CBlowIni::GetBlowKey(const std::string& a_network, const std::string& a_contact,
	bool& ar_cbc, bool* ar_keyUnreadable, bool* ar_aliasBroken) const
{
	bool l_aliasBroken = false, l_keyUnreadable = false;
	std::string l_key = ResolveBlowKey(a_network, a_contact, ar_cbc, l_aliasBroken, l_keyUnreadable);
	if(ar_keyUnreadable)
		*ar_keyUnreadable = l_key.empty() && l_keyUnreadable;
	if(ar_aliasBroken)
		*ar_aliasBroken = l_aliasBroken;
	return l_key;
}


CBlowIni::AliasWriteResult CBlowIni::WriteBlowAlias(const std::string& a_network,
	const std::string& a_target, const std::string& a_source, bool a_trackNick) const
{
	if(!IsAliasContact(a_target) || !IsAliasContact(a_source))
		return AliasWriteResult::Error;
	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return AliasWriteResult::Error;
	if(!CanStoreKeys())
		return a_trackNick ? CopyStoredBlowKey(a_network, a_target, a_source) : AliasWriteResult::Error;

	bool l_cbc, l_aliasBroken, l_keyUnreadable = false;
	const std::string l_key = ResolveBlowKey(a_network, a_source, l_cbc, l_aliasBroken, l_keyUnreadable);
	if(l_key.empty())
		return AliasWriteResult::NoKey;

	const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
	const std::wstring l_targetSection = UnicodeFromCp(l_codePage, FixContactName(a_target));
	const std::wstring l_sourceSection = UnicodeFromCp(l_codePage, FixContactName(a_source));
	if(::CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE,
		l_targetSection.c_str(), -1, l_sourceSection.c_str(), -1) == CSTR_EQUAL)
		return AliasWriteResult::Ok; // The target already owns the selected key.

	std::wstring l_dhMode;
	if(a_trackNick)
	{
		l_dhMode = GetSectionValue(a_network + ":" + a_source, L"dh1080_cbc");
		if(l_dhMode.empty() && !m_noLegacy)
			l_dhMode = GetSectionValue(a_source, L"dh1080_cbc");
	}

	// Copy the key (and its mode) so the target does not depend on the source section,
	// which may later be deleted, re-keyed or reused by somebody else.
	// The key was accepted when it was first stored, so do not re-apply the length limit.
	const std::string l_value = (l_cbc ? "cbc:" : "") + l_key;
	const auto l_store = [&](const std::string& a_section) {
		if(!WriteBlowKey(a_section, l_value, false))
			return false;
		if(a_trackNick)
			SetSectionValue(a_section, L"dh1080_cbc", l_dhMode.empty() ? nullptr : l_dhMode.c_str());
		return true;
	};
	bool l_success = l_store(a_network + ":" + a_target);
	if(!m_noLegacy)
		l_success = l_store(a_target) || l_success;
	return l_success ? AliasWriteResult::Ok : AliasWriteResult::Error;
}


CBlowIni::AliasWriteResult CBlowIni::CopyStoredBlowKey(const std::string& a_network, const std::string& a_target,
	const std::string& a_source) const
{
	// The same search as ResolveBlowKey, which cannot tell locked keys apart from broken ones.
	const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
	std::string l_contact = a_source, l_section;
	for(int l_hop = 0; ; l_hop++)
	{
		std::string l_alias;
		l_section.clear();
		for(const std::string& l_name : m_noLegacy ? string_vector{a_network + ":" + l_contact} : string_vector{a_network + ":" + l_contact, l_contact})
		{
			l_alias = UnicodeToCp(l_codePage, GetSectionValue(l_name, ALIAS_ITEM));
			if(!l_alias.empty())
				break;
			if(!GetSectionValue(l_name, L"key").empty())
			{
				l_section = l_name;
				break;
			}
		}
		if(l_alias.empty())
			break;
		if(l_hop == MAX_ALIAS_HOPS || !IsAliasContact(l_alias))
			return AliasWriteResult::NoKey;
		l_contact = l_alias;
	}
	if(l_section.empty())
		return AliasWriteResult::NoKey;
	if(SectionHasKey(a_network + ":" + a_target) || (!m_noLegacy && SectionHasKey(a_target)))
		return AliasWriteResult::Error; // Never replace a key the new nick already has.

	const std::string l_value = UnicodeToCp(l_codePage, GetSectionValue(l_section, L"key"));
	const bool l_cbc = GetSectionBool(l_section, L"cbc", false);
	std::wstring l_dhMode = GetSectionValue(a_network + ":" + a_source, L"dh1080_cbc");
	if(l_dhMode.empty() && !m_noLegacy)
		l_dhMode = GetSectionValue(a_source, L"dh1080_cbc");
	const auto l_store = [&](const std::string& a_section) {
		if(!StoreBlowKeyValue(a_section, l_value, l_cbc))
			return false;
		SetSectionValue(a_section, L"dh1080_cbc", l_dhMode.empty() ? nullptr : l_dhMode.c_str());
		return true;
	};
	bool l_success = l_store(a_network + ":" + a_target);
	if(!m_noLegacy)
		l_success = l_store(a_target) || l_success;
	return l_success ? AliasWriteResult::Ok : AliasWriteResult::Error;
}


bool CBlowIni::DeleteBlowKey(const std::string& a_name) const
{
	const std::string l_iniSection = FixContactName(a_name);
	bool l_success = true;
	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;

	// Windows ignores spaces around the name of a section.
	const size_t l_first = std::min(l_iniSection.find_first_not_of(" \t"), l_iniSection.size());
	if(!_stricmp(l_iniSection.substr(l_first, l_iniSection.find_last_not_of(" \t") + 1 - l_first).c_str(), "FiSH"))
	{
		// A contact called "fish" shares its section with the options. Removing that section
		// would remove all settings, and with the master item every key.
		for(const wchar_t* l_item : {L"key", L"cbc", L"date", ALIAS_ITEM, PLAIN_SERVER_ITEM})
			l_success = SetSectionValue(a_name, l_item, nullptr) && l_success;
		return l_success;
	}

	if(m_noLegacy)
	{
		const std::wstring l_iniSectionW = UnicodeFromCp(CP_UTF8, l_iniSection);

		l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), nullptr, nullptr, m_iniPath.c_str()) != 0);
	}
	else
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath);

		if(::WritePrivateProfileStringA(l_iniSection.c_str(), nullptr, nullptr, l_ansiFileName.c_str()) == 0)
		{
			// compatibility fallback, read above...
			const std::wstring l_iniSectionW = UnicodeFromCp(CP_ACP, l_iniSection);

			l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), nullptr, nullptr, m_iniPath.c_str()) != 0);
		}
	}

	return l_success;
}


bool CBlowIni::DeleteBlowKey(const std::string& a_network, const std::string& a_contact) const
{
	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;
	if(IsLocked())
		return false;
	const std::string l_section = a_network + ":" + a_contact;
	bool l_result;
	if(GetSectionValue(l_section, AEAD_KEY_ITEM).empty())
	{
		l_result = DeleteBlowKey(l_section);
	}
	else
	{
		// Legacy removal must preserve the independently provisioned AEAD key.
		l_result = true;
		for(const wchar_t* l_item : {L"key", L"cbc", L"date", ALIAS_ITEM, PLAIN_SERVER_ITEM})
			l_result = SetSectionValue(l_section, l_item, nullptr) && l_result;
	}

	if(!m_noLegacy)
	{
		l_result = DeleteBlowKey(a_contact) && l_result;
	}

	return l_result;
}


std::string CBlowIni::GetAeadKey(const std::string& a_network, const std::string& a_contact) const
{
	if(!IsAeadNetwork(a_network) || !IsAeadName(a_contact))
		return {};
	std::wstring l_stored = GetSectionValue(AeadSection(a_network, a_contact), AEAD_KEY_ITEM);
	std::string l_value = UnicodeToCp(CP_UTF8, l_stored);
	WipeString(l_stored);
	bool l_wrapped = false;
	// Raw hexadecimal entries from earlier versions remain readable. Leave invalid nonempty and
	// locked material to the caller so an explicit opt-in fails closed.
	if(!l_value.empty() && !ReadStoredKey(fish_master::Item::AeadKey, l_value, l_wrapped))
		return "invalid";
	return l_value;
}


void CBlowIni::RemoveMarks(const std::string& a_section) const
{
	SetSectionValue(a_section, AEAD_VERIFIED_ITEM, nullptr);
	SetSectionValue(a_section, AEAD_VERIFIED_NICK_ITEM, nullptr);
}


// Windows changes characters that an ANSI file cannot hold into similar ones, so another name would
// be read and written.
bool CBlowIni::KeepsName(const std::string& a_network, const std::string& a_contact) const
{
	const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
	const std::string l_section = AeadSection(a_network, a_contact);
	const std::wstring l_name = UnicodeFromCp(l_codePage, l_section);
	if(l_name.empty() || UnicodeToCp(l_codePage, l_name) != l_section)
		return false;

	unsigned char l_start[2] = {};
	DWORD l_read = 0;
	const HANDLE l_file = ::CreateFileW(m_iniPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
	if(l_file != INVALID_HANDLE_VALUE)
	{
		if(!::ReadFile(l_file, l_start, sizeof(l_start), &l_read, nullptr))
			l_read = 0;
		::CloseHandle(l_file);
	}
	if(l_read == 2 && l_start[0] == 0xFF && l_start[1] == 0xFE)
		return true;

	const bool l_utf8 = ::GetACP() == CP_UTF8; // It holds every character, and allows no flags.
	BOOL l_changed = FALSE;
	std::string l_bytes(l_name.size() * 4, '\0');
	const int l_size = ::WideCharToMultiByte(CP_ACP, l_utf8 ? 0 : WC_NO_BEST_FIT_CHARS, l_name.c_str(), static_cast<int>(l_name.size()),
		l_bytes.data(), static_cast<int>(l_bytes.size()), nullptr, l_utf8 ? nullptr : &l_changed);
	l_bytes.resize(l_size > 0 ? l_size : 0);
	return l_size > 0 && !l_changed && UnicodeFromCp(CP_ACP, l_bytes) == l_name;
}


CBlowIni::AliasWriteResult CBlowIni::CopyStoredAeadKey(const std::string& a_network, const std::string& a_target,
	const std::string& a_source) const
{
	if(!IsAeadNetwork(a_network) || !IsAeadName(a_target) || !IsAeadName(a_source))
		return AliasWriteResult::Error;
	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return AliasWriteResult::Error;
	const std::string l_target = AeadSection(a_network, a_target), l_source = AeadSection(a_network, a_source);
	if(!GetSectionValue(l_target, AEAD_KEY_ITEM).empty())
		return AliasWriteResult::Error;
	std::wstring l_value = GetSectionValue(l_source, AEAD_KEY_ITEM);
	if(l_value.empty())
		return AliasWriteResult::NoKey;
	const bool l_success = SetSectionValue(l_target, AEAD_KEY_ITEM, l_value.c_str());
	WipeString(l_value);
	// The user has compared the code with the old nick. The server may have invented the change.
	if(l_success)
		RemoveMarks(l_target);
	if(l_success)
		SetPlainTextServer(a_network, a_target, {});
	return l_success ? AliasWriteResult::Ok : AliasWriteResult::Error;
}


bool CBlowIni::HasItem(const wchar_t* a_section, const wchar_t* a_item) const
{
	wchar_t l_value[2] = {};
	::SetLastError(ERROR_SUCCESS);
	if(::GetPrivateProfileStringW(a_section, a_item, L"", l_value, _countof(l_value), m_iniPath.c_str()))
		return true;
	// Windows reports an item that does not exist as "file not found". After any other error,
	// the item may exist.
	const DWORD l_error = ::GetLastError();
	return l_error != ERROR_SUCCESS && l_error != ERROR_FILE_NOT_FOUND;
}


CBlowIni::NamesResult CBlowIni::ReadSectionNames(std::vector<std::wstring>& ar_names, DWORD a_maxSize) const
{
	ar_names.clear();
	std::vector<wchar_t> l_buffer(4096);
	for(;;)
	{
		const DWORD l_size = static_cast<DWORD>(l_buffer.size());
		const DWORD l_length = ::GetPrivateProfileSectionNamesW(l_buffer.data(), l_size, m_iniPath.c_str());
		if(l_length == 0 && !m_iniPath.empty())
		{
			// An empty list is only believable when the file can be opened.
			const HANDLE l_file = ::CreateFileW(m_iniPath.c_str(), GENERIC_READ,
				FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
				FILE_ATTRIBUTE_NORMAL, nullptr);
			if(l_file == INVALID_HANDLE_VALUE)
				return ::GetLastError() == ERROR_FILE_NOT_FOUND ? NamesResult::Missing : NamesResult::Unreadable;
			::CloseHandle(l_file);
		}
		if(l_length < l_size - 2)
		{
			// The section "[]" gives an empty name in the middle, so only the length tells the end.
			const std::wstring_view l_names(l_buffer.data(), l_length);
			for(size_t l_start = 0, l_end; l_start < l_names.size(); l_start = l_end + 1)
			{
				l_end = std::min(l_names.find(L'\0', l_start), l_names.size());
				ar_names.emplace_back(l_names.substr(l_start, l_end - l_start));
			}
			return NamesResult::Ok;
		}
		if(l_size >= a_maxSize)
			return NamesResult::Incomplete;
		l_buffer.resize(l_size * 2);
	}
}


// The names under which a contact can be in the list of sections. Windows stores them in the code page
// of the system, unless blow.ini is a UTF-16 file: missing characters become similar ones or "?".
std::vector<std::wstring> CBlowIni::StoredNames(const std::string& a_contact) const
{
	std::vector<std::wstring> l_names;
	// no_legacy=0 stores the bytes of the UTF-8 name. The user or another program can also have written
	// the name itself, or have changed no_legacy.
	for(const UINT l_codePage : {CP_UTF8, CP_ACP})
	{
		const std::wstring l_name = FoldTargetName(UnicodeFromCp(l_codePage, a_contact));
		l_names.push_back(l_name);
		std::wstring l_stored = UnicodeFromCp(CP_ACP, UnicodeToCp(CP_ACP, l_name));
		if(l_stored != l_name)
		{
			// A character that becomes "]" ends the name of the section, and spaces at its end are lost.
			l_stored.erase(std::min(l_stored.find(L']'), l_stored.size()));
			l_stored.erase(l_stored.find_last_not_of(L' ') + 1);
			l_names.push_back(FoldTargetName(l_stored));
		}
	}
	return l_names;
}


static bool IsTarget(const std::wstring& a_section, const std::vector<std::wstring>& a_names)
{
	const auto l_matches = [&](const std::wstring& a_text) {
		const std::wstring l_section = FoldTargetName(a_text);
		return std::any_of(a_names.begin(), a_names.end(), [&](const auto& a_name) {
			return ::CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE, l_section.c_str(), -1, a_name.c_str(), -1) == CSTR_EQUAL;
		});
	};
	if(l_matches(a_section))
		return true;
	// The bytes of a UTF-8 name: only the name itself tells that two spellings differ in case only.
	return std::any_of(a_section.begin(), a_section.end(), [](wchar_t a_char) { return a_char >= 0x80; })
		&& l_matches(UnicodeFromCp(CP_UTF8, UnicodeToCp(CP_ACP, a_section)));
}


bool CBlowIni::HasNetworkKey(const std::string& a_network, const std::string& a_contact) const
{
	return IsKeySection(a_network + ":" + a_contact);
}


// Like SectionHasKey, but waits a moment for another program that has the file open.
bool CBlowIni::IsKeySection(const std::string& a_name) const
{
	bool l_result = false;
	for(const wchar_t* l_item : {L"key", ALIAS_ITEM})
	{
		std::wstring l_value;
		l_result = l_result || !ReadSectionValue(a_name, l_item, l_value) || !l_value.empty();
		WipeString(l_value);
	}
	return l_result;
}


std::string CBlowIni::GetKeyState(const std::string& a_network, const std::string& a_contact) const
{
	const auto l_lock = LockKeys();
	const bool l_network = HasNetworkKey(a_network, a_contact), l_global = !m_noLegacy && IsKeySection(a_contact);
	if(!l_network && !l_global)
		return HasBlowKeyForTarget(a_contact) ? "other" : "none";
	bool l_cbc = false;
	std::string l_key = GetBlowKey(a_network, a_contact, l_cbc);
	const char* const l_mode = !l_key.empty() ? (l_cbc ? "cbc" : "ecb") : IsKeyLocked(a_network, a_contact) ? "locked" : "unreadable";
	WipeString(l_key);
	return std::string(l_mode) + " " + FixContactName(a_contact) + (!l_network ? " global" : l_global ? " both" : " network");
}


bool CBlowIni::HasBlowKeyForTarget(const std::string& a_contact, bool a_topics) const
{
	if(a_contact.empty())
		return false;
	std::vector<std::wstring> l_names;
	if(ReadSectionNames(l_names, 1024 * 1024) != NamesResult::Ok)
		return true;
	const auto l_targets = StoredNames(a_contact);

	for(const std::wstring& l_section : l_names)
	{
		// [contact] or [network:contact]. Both parts can contain a colon.
		bool l_match = IsTarget(l_section, l_targets);
		for(size_t l_colon = l_section.find(L':'); !l_match && l_colon != std::wstring::npos; l_colon = l_section.find(L':', l_colon + 1))
			l_match = IsTarget(l_section.substr(l_colon + 1), l_targets);
		if(!l_match)
			continue;
		if(!HasItem(l_section.c_str(), L"key") && !HasItem(l_section.c_str(), ALIAS_ITEM))
			continue;
		wchar_t l_topic[2] = {};
		if(!a_topics || (::GetPrivateProfileStringW(l_section.c_str(), L"encrypt_topic", L"", l_topic, _countof(l_topic), m_iniPath.c_str())
			? !std::wcschr(L"0nN", l_topic[0]) : HasItem(l_section.c_str(), L"encrypt_topic")))
			return true;
	}
	return false;
}


std::string CBlowIni::GetPlainTextServer(const std::string& a_network, const std::string& a_contact) const
{
	return UnicodeToCp(CP_UTF8, GetSectionValue(a_network + ":" + a_contact, PLAIN_SERVER_ITEM));
}


bool CBlowIni::SetPlainTextServer(const std::string& a_network, const std::string& a_contact, const std::string& a_server) const
{
	const std::wstring l_server = UnicodeFromCp(CP_UTF8, a_server);
	return SetSectionValue(a_network + ":" + a_contact, PLAIN_SERVER_ITEM, a_server.empty() ? nullptr : l_server.c_str());
}


bool CBlowIni::HasAeadKeyForTarget(const std::string& a_contact) const
{
	if(!IsAeadName(a_contact))
		return false;
	std::vector<std::wstring> l_names;
	if(ReadSectionNames(l_names, 1024 * 1024) != NamesResult::Ok)
		return true;
	const auto l_targets = StoredNames(a_contact);

	for(const std::wstring& l_section : l_names)
	{
		if(!IsTarget(AeadSectionContact(l_section, m_noLegacy ? CP_UTF8 : CP_ACP), l_targets))
			continue;
		if(HasItem(l_section.c_str(), AEAD_KEY_ITEM))
			return true;
	}
	return false;
}


bool CBlowIni::SetAeadKey(const std::string& a_network, const std::string& a_contact,
	const std::string& a_hex) const
{
	if(!IsAeadNetwork(a_network) || !IsAeadName(a_contact))
		return false;
	if(!a_hex.empty() && (a_hex.size() != 64 || a_hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos
		|| a_hex.find_first_not_of('0') == std::string::npos))
		return false;

	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;
	if(IsLocked())
		return false;
	const std::string l_section = AeadSection(a_network, a_contact);
	if(a_hex.empty())
	{
		const bool l_removed = SetSectionValue(l_section, AEAD_KEY_ITEM, nullptr);
		RemoveMarks(l_section);
		return l_removed;
	}

	std::string l_wrapped;
	if(!WrapKey(fish_master::Item::AeadKey, a_hex, l_wrapped))
		return false; // Never store an unwrapped or empty key.
	std::wstring l_value(l_wrapped.begin(), l_wrapped.end());
	WipeString(l_wrapped);
	const bool l_success = SetSectionValue(l_section, AEAD_KEY_ITEM, l_value.c_str());
	WipeString(l_value);
	// A new key is unverified until the users compare its verification code. It also ends the
	// permission for plain text.
	if(l_success)
	{
		RemoveMarks(l_section);
		SetPlainTextServer(a_network, a_contact, {});
	}
	return l_success;
}


std::string CBlowIni::GetAeadVerified(const std::string& a_network, const std::string& a_contact, bool a_forNick) const
{
	if(!IsAeadNetwork(a_network) || !IsAeadName(a_contact))
		return {};
	return UnicodeToCp(CP_UTF8, GetSectionValue(AeadSection(a_network, a_contact), a_forNick ? AEAD_VERIFIED_NICK_ITEM : AEAD_VERIFIED_ITEM));
}


bool CBlowIni::SetAeadVerified(const std::string& a_network, const std::string& a_contact, const std::string& a_tag, bool a_forNick) const
{
	if(!IsAeadNetwork(a_network) || !IsAeadName(a_contact)
		|| a_tag.size() > 64 || a_tag.find_first_not_of("0123456789abcdef") != std::string::npos)
		return false;
	const std::wstring l_value(a_tag.begin(), a_tag.end());
	return SetSectionValue(AeadSection(a_network, a_contact), a_forNick ? AEAD_VERIFIED_NICK_ITEM : AEAD_VERIFIED_ITEM, a_tag.empty() ? nullptr : l_value.c_str());
}


std::vector<std::string> CBlowIni::ListKeys(bool (*a_verifiedTag)(std::string_view, std::string&), bool& ar_ok) const
{
	const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
	ar_ok = true;

	std::vector<std::wstring> l_names;
	const NamesResult l_namesResult = ReadSectionNames(l_names, 4 * 1024 * 1024);
	if(l_namesResult != NamesResult::Ok)
	{
		ar_ok = l_namesResult == NamesResult::Missing; // A partial list would look complete.
		return {};
	}
	const bool l_locked = IsLocked();

	struct Entry
	{
		std::wstring network, contact;
		std::string mode = "-", aead = "-", alias = "-";
		bool encoded = false, merged = false;
	};
	const auto l_compare = [](const std::wstring& a_left, const std::wstring& a_right) {
		return ::CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE, a_left.c_str(), -1, a_right.c_str(), -1) - CSTR_EQUAL;
	};

	std::vector<Entry> l_entries;
	for(const auto& l_section : l_names)
	{
		const std::wstring_view l_view(l_section);
		Entry l_entry;
		l_entry.encoded = l_view.starts_with(AeadSectionPrefix);
		const auto l_start = l_entry.encoded ? AeadSectionPrefix.size() : 0;
		const auto l_separator = l_view.find(L':', l_start);
		if(l_entry.encoded)
		{
			l_entry.contact = AeadSectionContact(l_view, l_codePage);
			if(l_entry.contact.empty())
				continue;
			l_entry.network = l_view.substr(l_start, l_separator - l_start);
		}
		else if(l_separator == std::wstring_view::npos)
		{
			l_entry.network = L"*";
			l_entry.contact = l_view;
		}
		else
		{
			l_entry.network = l_separator ? std::wstring(l_view.substr(0, l_separator)) : std::wstring(L"?");
			l_entry.contact = l_view.substr(l_separator + 1);
		}
		if(l_entry.contact.empty())
			continue;

		// Only asks whether the item is set, without copying a key.
		const auto l_has = [&](const wchar_t* a_item) {
			wchar_t l_value[2] = {};
			return ::GetPrivateProfileStringW(l_section.c_str(), a_item, L"", l_value, _countof(l_value), m_iniPath.c_str()) != 0;
		};
		const std::string l_name = UnicodeToCp(l_codePage, l_section);
		const std::string l_contact = UnicodeToCp(l_codePage, l_entry.contact);
		const std::string l_network = l_entry.network == L"*" || l_entry.network == L"?"
			? std::string() : UnicodeToCp(l_codePage, l_entry.network);

		if(!l_entry.encoded)
		{
			const std::string l_alias = UnicodeToCp(l_codePage, GetSectionValue(l_name, ALIAS_ITEM));
			if(!l_alias.empty() || l_has(L"key"))
			{
				bool l_cbc = false, l_unreadable = false, l_broken = false;
				std::string l_key;
				if(l_alias.empty())
					l_key = GetBlowKey(l_name, l_cbc, l_unreadable);
				else
				{
					l_entry.alias = l_alias;
					l_key = ResolveBlowKey(l_network, l_contact, l_cbc, l_broken, l_unreadable);
				}
				if(!l_key.empty())
					l_entry.mode = l_cbc ? "CBC" : "ECB";
				else if(l_unreadable)
					l_entry.mode = l_locked ? "locked" : "unreadable";
				else if(!l_alias.empty())
					l_entry.mode = "broken";
				WipeString(l_key);
			}
		}

		if(l_has(AEAD_KEY_ITEM))
		{
			// The same lookup as for sending, so a section it never uses is not listed as AEAD.
			std::string l_key = GetAeadKey(l_network, l_contact);
			if(!l_key.empty())
			{
				std::string l_tag;
				if(l_locked)
					l_entry.aead = "locked";
				else if(l_key.size() != 64 || l_key.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos
					|| !a_verifiedTag(l_key, l_tag))
					l_entry.aead = "unreadable";
				else
					l_entry.aead = GetAeadVerified(l_network, l_contact) == l_tag ? "verified" : "unverified";
				WipeString(l_key);
			}
		}

		if(l_entry.mode != "-" || l_entry.aead != "-" || l_entry.alias != "-")
			l_entries.push_back(std::move(l_entry));
	}

	// A contact with [ ] or ~ keeps its AEAD key apart from its legacy section: show one line.
	for(auto& l_aead : l_entries)
	{
		if(!l_aead.encoded)
			continue;
		const std::wstring l_folded = UnicodeFromCp(l_codePage, FixContactName(UnicodeToCp(l_codePage, l_aead.contact)));
		for(auto& l_legacy : l_entries)
		{
			if(l_legacy.encoded || l_compare(l_legacy.network, l_aead.network) || l_compare(l_legacy.contact, l_folded))
				continue;
			l_aead.mode = l_legacy.mode;
			l_aead.alias = l_legacy.alias;
			l_legacy.merged = true;
		}
	}

	std::stable_sort(l_entries.begin(), l_entries.end(), [&](const Entry& a_left, const Entry& a_right) {
		const int l_order = l_compare(a_left.network, a_right.network);
		return l_order ? l_order < 0 : l_compare(a_left.contact, a_right.contact) < 0;
	});

	// Section names edited by hand could hold spaces, which separate the fields.
	const auto l_field = [](std::string a_value) {
		for(char& l_char : a_value)
		{
			if(static_cast<unsigned char>(l_char) <= ' ' || l_char == 127)
				l_char = '?';
		}
		return a_value;
	};
	std::vector<std::string> l_result;
	const Entry* l_previous = nullptr;
	for(const auto& l_entry : l_entries)
	{
		if(l_entry.merged)
			continue;
		// Windows only reads the first of two sections with the same name.
		if(l_previous && !l_compare(l_previous->network, l_entry.network) && !l_compare(l_previous->contact, l_entry.contact))
			continue;
		l_previous = &l_entry;
		l_result.push_back(l_field(UnicodeToCp(l_codePage, l_entry.network)) + " "
			+ l_field(UnicodeToCp(l_codePage, l_entry.contact)) + " " + l_entry.mode + " " + l_entry.aead + " "
			+ l_field(l_entry.alias));
	}
	return l_result;
}


bool CBlowIni::WriteBlowKey(const std::string& a_name, const std::string& a_value, bool a_enforceMaxLength) const
{
	std::string l_keyActual(a_value), l_keyValue;
	bool l_cbc = HasCBCPrefix(l_keyActual, true);

	if(l_keyActual.empty() || (a_enforceMaxLength && l_keyActual.size() > MaxKeyLength(l_cbc))
		|| l_keyActual.find_first_of("\r\n") != std::string::npos)
	{
		return false;
	}

	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;
	return WrapKey(fish_master::Item::Key, l_keyActual, l_keyValue) && StoreBlowKeyValue(a_name, l_keyValue, l_cbc);
}


bool CBlowIni::StoreBlowKeyValue(const std::string& a_name, const std::string& a_value, bool a_cbc) const
{
	const std::string l_iniSection = FixContactName(a_name);
	std::wstring l_iniSectionW;
	bool l_success = true;
	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;

	if(m_noLegacy)
	{
		l_iniSectionW = UnicodeFromCp(CP_UTF8, l_iniSection);
		const std::wstring l_keyValueW = UnicodeFromCp(CP_UTF8, a_value);
		l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"key", l_keyValueW.c_str(), m_iniPath.c_str()) != 0);
	}
	else
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath);
		l_iniSectionW = UnicodeFromCp(CP_ACP, l_iniSection);

		if(::WritePrivateProfileStringA(l_iniSection.c_str(), "key", a_value.c_str(), l_ansiFileName.c_str()) == 0)
		{
			const std::wstring l_keyValueW = UnicodeFromCp(CP_ACP, a_value);

			l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"key", l_keyValueW.c_str(), m_iniPath.c_str()) != 0);
		}
	}

	if(l_success)
	{
		wchar_t l_timeBuf[30] = {0};
		time_t l_time = time(nullptr);
		struct tm l_today;
		_localtime64_s(&l_today, &l_time);
		if(wcsftime(l_timeBuf, 29, L"%d/%m/%Y", &l_today) > 0)
		{
			::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"date", l_timeBuf, m_iniPath.c_str());
		}
	}

	if(l_success && a_cbc)
	{
		::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"cbc", L"1", m_iniPath.c_str());
	}
	else
	{
		// delete cbc entry
		::WritePrivateProfileStringW(l_iniSectionW.c_str(), L"cbc", nullptr, m_iniPath.c_str());
	}

	if(l_success && !GetSectionValue(a_name, ALIAS_ITEM).empty())
		l_success = SetSectionValue(a_name, ALIAS_ITEM, nullptr);

	return l_success;
}


bool CBlowIni::WriteBlowKey(const std::string& a_network, const std::string& a_contact, const std::string& a_value) const
{
	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;
	bool l_result = WriteBlowKey(a_network + ":" + a_contact, a_value);

	if(!m_noLegacy)
	{
		// (over)write key, legacy style:
		l_result = WriteBlowKey(a_contact, a_value) || l_result;
	}

	return l_result;
}


bool CBlowIni::GetSectionBool(const std::string& a_name, const wchar_t* a_key, bool a_default) const
{
	const std::string l_iniSection = FixContactName(a_name);
	int l_result = -1;

	if(!m_noLegacy)
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath);
		const std::string l_iniKey = UnicodeToCp(CP_ACP, a_key);
		char l_buf[10] = {0};

		::GetPrivateProfileStringA(l_iniSection.c_str(), l_iniKey.c_str(),
			(a_default ? "1" : "0"), l_buf, 9, l_ansiFileName.c_str());

		l_result = (l_buf[0] != L'0' && l_buf[0] != L'n' && l_buf[0] != L'N' ? 1 : 0);
	}

	if(m_noLegacy || l_result == -1)
	{
		const std::wstring l_iniSectionW = UnicodeFromCp((m_noLegacy ? CP_UTF8 : CP_ACP), l_iniSection);
		wchar_t l_bufW[10] = {0};

		::GetPrivateProfileStringW(l_iniSectionW.c_str(), a_key,
			(a_default ? L"1" : L"0"), l_bufW, 9, m_iniPath.c_str());

		return (!*l_bufW ? a_default : (l_bufW[0] != L'0' && l_bufW[0] != L'n' && l_bufW[0] != L'N'));
	}

	return (l_result != 0);
}


bool CBlowIni::GetSectionBool(const std::string& a_network, const std::string& a_contact, const wchar_t* a_key, bool a_default) const
{
	if(m_noLegacy)
	{
		return GetSectionBool(a_network + ":" + a_contact, a_key, a_default);
	}
	else
	{
		return GetSectionBool(a_network + ":" + a_contact, a_key, GetSectionBool(a_contact, a_key, a_default));
	}
}


std::wstring CBlowIni::GetSectionValue(const std::string& a_name, const wchar_t* a_key) const
{
	const std::wstring l_section = UnicodeFromCp(m_noLegacy ? CP_UTF8 : CP_ACP, FixContactName(a_name));
	wchar_t l_value[4096] = {0};
	::GetPrivateProfileStringW(l_section.c_str(), a_key, L"", l_value, _countof(l_value), m_iniPath.c_str());
	std::wstring l_result(l_value);
	OPENSSL_cleanse(l_value, sizeof(l_value));
	return l_result;
}


bool CBlowIni::ReadSectionValue(const std::string& a_name, const wchar_t* a_key, std::wstring& ar_value) const
{
	if(m_iniPath.empty())
	{
		ar_value.clear();
		return false; // Nobody has said yet where the keys are. Waiting does not help.
	}
	for(int l_try = 0; ; ++l_try)
	{
		::SetLastError(ERROR_SUCCESS);
		ar_value = GetSectionValue(a_name, a_key);
		const DWORD l_error = ar_value.empty() ? ::GetLastError() : ERROR_SUCCESS;
		// Windows reports an item that does not exist as "file not found".
		if(l_error == ERROR_SUCCESS || l_error == ERROR_FILE_NOT_FOUND || l_error == ERROR_PATH_NOT_FOUND)
			return true;
		if(l_try == 10)
			return false;
		::Sleep(10); // Another program has the file open for a moment.
	}
}


bool CBlowIni::SetSectionValue(const std::string& a_name, const wchar_t* a_key, const wchar_t* a_value) const
{
	const std::string l_iniSection = FixContactName(a_name);
	std::wstring l_iniSectionW;

	bool l_success = true;
	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;

	if(m_noLegacy)
	{
		l_iniSectionW = UnicodeFromCp(CP_UTF8, l_iniSection);
		if(IsMasterItem(l_iniSectionW, a_key))
			return false;
		l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), a_key, a_value, m_iniPath.c_str()) != 0);
	}
	else
	{
		const std::string l_ansiFileName = UnicodeToCp(CP_ACP, m_iniPath),
			l_ansiValue = a_value ? UnicodeToCp(CP_ACP, a_value) : std::string(),
			l_ansiKey = UnicodeToCp(CP_ACP, a_key);

		l_iniSectionW = UnicodeFromCp(CP_ACP, l_iniSection);
		if(IsMasterItem(l_iniSectionW, a_key))
			return false;

		if(::WritePrivateProfileStringA(l_iniSection.c_str(), l_ansiKey.c_str(), a_value ? l_ansiValue.c_str() : nullptr, l_ansiFileName.c_str()) == 0)
		{
			l_success = (::WritePrivateProfileStringW(l_iniSectionW.c_str(), a_key, a_value, m_iniPath.c_str()) != 0);
		}
	}

	return l_success;
}


bool CBlowIni::SetSectionBool(const std::string& a_network, const std::string& a_contact, const wchar_t* a_key, bool a_value) const
{
	wchar_t l_buf[3] = {0};
	swprintf_s(l_buf, 2, L"%d", (a_value ? 1 : 0));

	WriteLock l_write;
	LockForWriting(l_write);
	if(!l_write)
		return false;
	bool l_result = SetSectionValue(a_network + ":" + a_contact, a_key, l_buf);

	if(!m_noLegacy)
	{
		// (over)write, legacy style:
		l_result = SetSectionValue(a_contact, a_key, l_buf) || l_result;
	}

	return l_result;
}


bool CBlowIni::SectionHasKey(const std::string& a_name) const
{
	const std::wstring l_section = UnicodeFromCp(m_noLegacy ? CP_UTF8 : CP_ACP, FixContactName(a_name));
	return HasItem(l_section.c_str(), L"key") || HasItem(l_section.c_str(), ALIAS_ITEM);
}


bool CBlowIni::HasStoredKey(const std::string& a_network, const std::string& a_contact) const
{
	return KeyState(a_network, a_contact) != "none";
}


bool CBlowIni::IsKeyLocked(const std::string& a_network, const std::string& a_contact) const
{
	const auto l_lock = LockKeys();
	const MasterState l_state = GetMasterState();
	if(l_state == MasterState::Off || l_state == MasterState::Unlocked)
		return false;
	if(l_state != MasterState::Orphaned)
		return HasStoredKey(a_network, a_contact);

	// Keys without protection are still usable, also through Alias=.
	bool l_cbc = false, l_aliasBroken = false, l_unreadable = false;
	std::string l_key = ResolveBlowKey(a_network, a_contact, l_cbc, l_aliasBroken, l_unreadable);
	const bool l_hasKey = !l_key.empty();
	WipeString(l_key);
	if(l_unreadable && !l_hasKey)
		return true;
	const auto l_isSealed = [&](const std::string& a_section, const wchar_t* a_item, fish_master::Item a_kind) {
		std::string l_value = UnicodeToCp(CP_UTF8, GetSectionValue(a_section, a_item));
		bool l_wrapped = false;
		const bool l_sealed = !l_value.empty() && !ReadStoredKey(a_kind, l_value, l_wrapped);
		WipeString(l_value);
		return l_sealed;
	};
	if(!a_network.empty())
		return l_isSealed(AeadSection(a_network, a_contact), AEAD_KEY_ITEM, fish_master::Item::AeadKey);

	// Without the network, a key for the contact on any network counts.
	const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
	std::vector<std::wstring> l_names;
	if(ReadSectionNames(l_names, 1024 * 1024) != NamesResult::Ok)
		return true;
	const auto l_targets = StoredNames(a_contact);
	return std::any_of(l_names.begin(), l_names.end(), [&](const std::wstring& l_section) {
		if(!IsTarget(AeadSectionContact(l_section, l_codePage), l_targets))
			return false;
		const std::string l_name = UnicodeToCp(l_codePage, l_section);
		return l_isSealed(l_name, AEAD_KEY_ITEM, fish_master::Item::AeadKey)
			|| (!l_hasKey && l_isSealed(l_name, L"key", fish_master::Item::Key));
	});
}


std::string CBlowIni::KeyState(const std::string& a_network, const std::string& a_contact) const
{
	const auto l_lock = LockKeys();
	std::vector<std::wstring> l_names;
	const NamesResult l_result = ReadSectionNames(l_names, 1024 * 1024);
	if(l_result == NamesResult::Missing && GetMasterState() == MasterState::Off)
		return "none"; // There is no blow.ini before the first key.
	if(l_result != NamesResult::Ok)
		return "unknown";
	const bool l_aead = HasAeadKeyForTarget(a_contact);
	const bool l_legacy = a_network.empty() ? HasBlowKeyForTarget(a_contact)
		: SectionHasKey(a_network + ":" + a_contact) || (!m_noLegacy && SectionHasKey(a_contact));
	return l_legacy ? (l_aead ? "both" : "legacy") : (l_aead ? "aead" : "none");
}
