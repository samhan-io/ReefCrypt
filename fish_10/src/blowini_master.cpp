// The master password of blow.ini: the state of the file, and the rewrites that protect every key
// or remove the protection. See docs/design/reefcrypt-1.3.md.
#include "fish-internal.h"
#include "master.h"
#include <algorithm>
#include <cwchar>
#include <aclapi.h>
#include <openssl/crypto.h>

#pragma comment(lib, "advapi32.lib")

using fish_master::Item;
using fish_master::Password;
using fish_master::Secret;

static constexpr wchar_t MASTER_SECTION[] = L"FiSH";
static constexpr wchar_t MASTER_ITEM[] = L"master";
static constexpr std::string_view WRAP_PREFIX = "+OK ";
// Everything is read into buffers of this size. A longer value would be cut.
static constexpr DWORD MAX_VALUE = 4096;

struct KeyItem
{
	const wchar_t* name;
	Item item;
};
static constexpr KeyItem KEY_ITEMS[] = {{L"key", Item::Key}, {L"aead_key", Item::AeadKey}};

struct CBlowIni::Master
{
	std::recursive_mutex lock;
	Secret dataKey;
	bool unlocked = false;
	// The master item that holds the data key. After any change of it by somebody else the keys
	// count as locked, so that nothing is sealed that the password in the file cannot open.
	std::string item;

	// What the file holds, read again whenever its time or size changes.
	bool scanned = false;
	ULONGLONG time = 0, size = 0;
	bool hasMaster = false, hasSealed = false;
	// The file was protected when it was last read.
	bool isProtected = false;

	void Lock()
	{
		dataKey.Wipe();
		unlocked = false;
		item.clear();
	}
};


#ifdef FISH_MASTER_TEST
namespace fish_master::test
{
// Called at every step of a rewrite with the path of the copy. A result of false makes the step fail.
bool (*s_step)(const char* a_step, const std::wstring& a_copy) = nullptr;
}
static bool Step(const char* a_step, const std::wstring& a_copy)
{
	return !fish_master::test::s_step || fish_master::test::s_step(a_step, a_copy);
}
#else
static constexpr bool Step(const char*, const std::wstring&) { return true; }
#endif


static void WipeString(std::string& a_value)
{
	if(!a_value.empty())
		OPENSSL_cleanse(a_value.data(), a_value.size());
	a_value.clear();
}


/* ---- reading the file as text ---- */

static bool ReadBytes(const std::wstring& a_path, std::string& ar_bytes)
{
	const HANDLE l_file = ::CreateFileW(a_path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
	if(l_file == INVALID_HANDLE_VALUE)
		return false;
	LARGE_INTEGER l_size{};
	bool l_success = ::GetFileSizeEx(l_file, &l_size) && l_size.QuadPart <= 64 * 1024 * 1024;
	std::string l_bytes;
	if(l_success)
	{
		l_bytes.resize(static_cast<size_t>(l_size.QuadPart));
		DWORD l_read = 0;
		l_success = l_bytes.empty() || (::ReadFile(l_file, l_bytes.data(), static_cast<DWORD>(l_bytes.size()), &l_read, nullptr)
			&& l_read == l_bytes.size());
	}
	::CloseHandle(l_file);
	if(l_success)
		ar_bytes.swap(l_bytes);
	return l_success;
}


// Lines without their terminators. Bytes of an ANSI or UTF-8 file become one character each.
static std::vector<std::wstring> SplitLines(const std::string& a_bytes)
{
	std::wstring l_text;
	if(a_bytes.starts_with("\xFF\xFE"))
	{
		for(size_t i = 2; i + 1 < a_bytes.size(); i += 2)
			l_text += static_cast<wchar_t>(static_cast<unsigned char>(a_bytes[i]) | (static_cast<unsigned char>(a_bytes[i + 1]) << 8));
	}
	else
	{
		for(const unsigned char l_byte : a_bytes)
			l_text += static_cast<wchar_t>(l_byte);
	}
	std::vector<std::wstring> l_lines;
	for(size_t l_start = 0; l_start < l_text.size();)
	{
		const size_t l_end = std::min(l_text.find_first_of(L"\r\n", l_start), l_text.size());
		l_lines.push_back(l_text.substr(l_start, l_end - l_start));
		l_start = l_end + 1;
	}
	return l_lines;
}


static std::wstring_view Trim(std::wstring_view a_text)
{
	const size_t l_start = a_text.find_first_not_of(L" \t");
	return l_start == a_text.npos ? std::wstring_view() : a_text.substr(l_start, a_text.find_last_not_of(L" \t") - l_start + 1);
}


enum class LineKind { Other, Empty, FishSection, Section, Master, Key };

static LineKind Classify(std::wstring_view a_line, std::wstring_view* ar_value = nullptr)
{
	const auto l_line = Trim(a_line);
	if(l_line.empty())
		return LineKind::Empty;
	const auto l_is = [](std::wstring_view a_text, std::wstring_view a_name) {
		return a_text.size() == a_name.size() && !_wcsnicmp(a_text.data(), a_name.data(), a_name.size());
	};
	if(l_line.front() == L'[')
		return l_is(l_line.substr(0, 6), L"[FiSH]") ? LineKind::FishSection : LineKind::Section;
	const size_t l_equals = l_line.find(L'=');
	if(l_equals == l_line.npos)
		return LineKind::Other;
	const auto l_name = Trim(l_line.substr(0, l_equals));
	auto l_value = Trim(l_line.substr(l_equals + 1));
	if(l_value.size() >= 2 && (l_value.front() == L'"' || l_value.front() == L'\'') && l_value.back() == l_value.front())
		l_value = l_value.substr(1, l_value.size() - 2);
	if(ar_value)
		*ar_value = l_value;
	if(l_is(l_name, MASTER_ITEM))
		return LineKind::Master;
	return l_is(l_name, L"key") || l_is(l_name, L"aead_key") ? LineKind::Key : LineKind::Other;
}


struct FileScan
{
	bool master = false;
	int sealedKeys = 0, openKeys = 0;
};

// Also finds what the profile functions never return, such as a second section of the same name.
static FileScan Scan(const std::string& a_bytes)
{
	FileScan l_result;
	bool l_options = false;
	for(const auto& l_line : SplitLines(a_bytes))
	{
		std::wstring_view l_value;
		switch(Classify(l_line, &l_value))
		{
		case LineKind::FishSection:
			l_options = true;
			break;
		case LineKind::Section:
			l_options = false;
			break;
		case LineKind::Master:
			l_result.master = l_result.master || (l_options && !l_value.empty());
			break;
		case LineKind::Key:
			if(l_value.starts_with(L"+MP1 "))
				++l_result.sealedKeys;
			else if(!l_value.empty())
				++l_result.openKeys;
			break;
		default:
			break;
		}
	}
	return l_result;
}


// True if the two files differ in nothing but key and master items. Empty lines do not count.
static bool SameOtherLines(const std::string& a_original, const std::string& a_copy)
{
	if(a_original.starts_with("\xFF\xFE") != a_copy.starts_with("\xFF\xFE")
		|| a_original.starts_with("\xEF\xBB\xBF") != a_copy.starts_with("\xEF\xBB\xBF"))
		return false;
	const auto l_others = [](const std::string& a_bytes, bool& ar_options) {
		std::vector<std::wstring> l_lines = SplitLines(a_bytes);
		ar_options = std::any_of(l_lines.begin(), l_lines.end(), [](const auto& l) { return Classify(l) == LineKind::FishSection; });
		std::erase_if(l_lines, [](const auto& l) {
			const auto l_kind = Classify(l);
			return l_kind == LineKind::Empty || l_kind == LineKind::Master || l_kind == LineKind::Key;
		});
		return l_lines;
	};
	bool l_hadOptions = false, l_hasOptions = false;
	const auto l_original = l_others(a_original, l_hadOptions);
	auto l_copy = l_others(a_copy, l_hasOptions);
	if(!l_hadOptions && l_hasOptions)
	{
		// The section was added for the master item, at the end.
		if(l_copy.empty() || Classify(l_copy.back()) != LineKind::FishSection)
			return false;
		l_copy.pop_back();
	}
	return l_original == l_copy;
}


/* ---- state ---- */

void CBlowIni::ResetMaster()
{
	m_master = std::make_shared<Master>();
}


std::unique_lock<std::recursive_mutex> CBlowIni::LockKeys() const
{
	return std::unique_lock(m_master->lock);
}


CBlowIni::MasterState CBlowIni::GetMasterState() const
{
	const auto l_lock = LockKeys();
	Master& l_master = *m_master;
	if(m_iniPath.empty())
		return MasterState::Off;

	WIN32_FILE_ATTRIBUTE_DATA l_data{};
	if(!::GetFileAttributesExW(m_iniPath.c_str(), GetFileExInfoStandard, &l_data))
	{
		// Without a file there is nothing to protect, unless it was there a moment ago.
		const DWORD l_error = ::GetLastError();
		l_master.scanned = false;
		return !l_master.isProtected && (l_error == ERROR_FILE_NOT_FOUND || l_error == ERROR_PATH_NOT_FOUND) ? MasterState::Off : MasterState::Damaged;
	}
	const ULONGLONG l_time = (static_cast<ULONGLONG>(l_data.ftLastWriteTime.dwHighDateTime) << 32) | l_data.ftLastWriteTime.dwLowDateTime;
	const ULONGLONG l_size = (static_cast<ULONGLONG>(l_data.nFileSizeHigh) << 32) | l_data.nFileSizeLow;
	if(!l_master.scanned || l_master.time != l_time || l_master.size != l_size)
	{
		std::string l_bytes;
		if(!ReadBytes(m_iniPath, l_bytes))
		{
			l_master.scanned = false;
			return MasterState::Damaged;
		}
		const FileScan l_scan = Scan(l_bytes);
		WipeString(l_bytes);
		l_master.hasMaster = l_scan.master;
		l_master.hasSealed = l_scan.sealedKeys != 0;
		l_master.time = l_time;
		l_master.size = l_size;
		l_master.scanned = true;
	}
	l_master.isProtected = l_master.hasMaster || l_master.hasSealed;
	if(!l_master.isProtected)
	{
		l_master.Lock(); // The protection was removed in the file.
		return MasterState::Off;
	}

	const std::string l_item = GetString(MASTER_ITEM);
	if(!fish_master::ValidMasterItem(l_item))
		return MasterState::Damaged;
	if(l_master.unlocked && l_item == l_master.item)
		return MasterState::Unlocked;
	return fish_master::Argon2Available() ? MasterState::Locked : MasterState::Unavailable;
}


bool CBlowIni::IsLocked() const
{
	const MasterState l_state = GetMasterState();
	return l_state != MasterState::Off && l_state != MasterState::Unlocked;
}


void CBlowIni::LockMaster() const
{
	const auto l_lock = LockKeys();
	m_master->Lock();
}


/* ---- single keys ---- */

bool CBlowIni::DecodeStoredKey(const Secret* a_dataKey, Item a_item, std::string& ar_value, bool& ar_wrapped) const
{
	const auto l_unseal = [&] {
		std::string l_key;
		const bool l_opened = a_dataKey && fish_master::OpenValue(*a_dataKey, a_item, ar_value, l_key);
		WipeString(ar_value);
		ar_value.swap(l_key);
		return l_opened;
	};
	ar_wrapped = true;
	if(fish_master::IsSealed(ar_value))
		return l_unseal();
	if(!ar_value.starts_with(WRAP_PREFIX))
	{
		ar_wrapped = false;
		return true;
	}
	std::string l_key;
	const int l_result = blowfish_decrypt(ar_value.substr(WRAP_PREFIX.size()), l_key, m_iniBlowKey);
	WipeString(ar_value);
	if(l_result != 0 || l_key.empty())
	{
		WipeString(l_key);
		return false;
	}
	ar_value.swap(l_key);
	// Older versions wrap a sealed key once more when they copy it to a new nick.
	return !fish_master::HasSealedForm(ar_value) || l_unseal();
}


bool CBlowIni::ReadStoredKey(Item a_item, std::string& ar_value, bool& ar_wrapped) const
{
	const auto l_lock = LockKeys();
	const MasterState l_state = GetMasterState();
	if(l_state != MasterState::Off && l_state != MasterState::Unlocked)
	{
		WipeString(ar_value);
		ar_wrapped = true;
		return false;
	}
	return DecodeStoredKey(l_state == MasterState::Unlocked ? &m_master->dataKey : nullptr, a_item, ar_value, ar_wrapped);
}


bool CBlowIni::WrapKey(Item a_item, const std::string& a_key, std::string& ar_value) const
{
	m_master->scanned = false; // Never decide from an old reading which form to write.
	const MasterState l_state = GetMasterState();
	if(l_state == MasterState::Unlocked)
		return fish_master::SealValue(m_master->dataKey, a_item, a_key, ar_value);
	std::string l_wrapped;
	if(l_state != MasterState::Off || !blowfish_encrypt(a_key, l_wrapped, m_iniBlowKey) || l_wrapped.empty())
		return false;
	ar_value = std::string(WRAP_PREFIX) + l_wrapped;
	return true;
}


// The key and mode that a stored value gives, as in GetBlowKey.
bool CBlowIni::EffectiveKey(const Secret* a_dataKey, Item a_item, const std::string& a_section, std::string& ar_value, bool& ar_cbc) const
{
	bool l_wrapped = false;
	ar_cbc = false;
	if(!DecodeStoredKey(a_dataKey, a_item, ar_value, l_wrapped))
		return false;
	if(a_item == Item::Key)
	{
		ar_cbc = GetSectionBool(a_section, L"cbc", false);
		if(!ar_cbc || !l_wrapped)
			ar_cbc = HasCBCPrefix(ar_value, true) || ar_cbc;
	}
	return !ar_value.empty();
}


/* ---- replacing the file ---- */

// The file itself when blow.ini is a symbolic link: only the file is replaced, not the link.
std::wstring CBlowIni::RealPath() const
{
	const DWORD l_attributes = ::GetFileAttributesW(m_iniPath.c_str());
	if(l_attributes == INVALID_FILE_ATTRIBUTES || !(l_attributes & FILE_ATTRIBUTE_REPARSE_POINT))
		return m_iniPath;
	// The project targets older headers than the systems it supports.
	using GetFinalPath = DWORD(WINAPI*)(HANDLE, wchar_t*, DWORD, DWORD);
	const auto l_getFinalPath = reinterpret_cast<GetFinalPath>(reinterpret_cast<void*>(
		::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "GetFinalPathNameByHandleW")));
	if(!l_getFinalPath)
		return m_iniPath;
	const HANDLE l_file = ::CreateFileW(m_iniPath.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
	if(l_file == INVALID_HANDLE_VALUE)
		return m_iniPath;
	std::vector<wchar_t> l_buffer(32768);
	const DWORD l_length = l_getFinalPath(l_file, l_buffer.data(), static_cast<DWORD>(l_buffer.size()), 0);
	::CloseHandle(l_file);
	if(l_length == 0 || l_length >= l_buffer.size())
		return m_iniPath;
	std::wstring l_path(l_buffer.data(), l_length);
	if(l_path.starts_with(L"\\\\?\\UNC\\"))
		return L"\\\\" + l_path.substr(8);
	return l_path.starts_with(L"\\\\?\\") ? l_path.substr(4) : l_path;
}


static bool Exists(const std::wstring& a_path)
{
	return ::GetFileAttributesW(a_path.c_str()) != INVALID_FILE_ATTRIBUTES;
}


static void DeleteCopy(const std::wstring& a_copy)
{
	::SetFileAttributesW(a_copy.c_str(), FILE_ATTRIBUTE_NORMAL);
	::DeleteFileW(a_copy.c_str());
}


// A file of the same name that was not left by a rewrite belongs to the user.
bool CBlowIni::IsOwnCopy(const std::wstring& a_path, const std::wstring& a_copy) const
{
	std::string l_original, l_copy;
	if(!ReadBytes(a_path, l_original) || !ReadBytes(a_copy, l_copy))
		return false;
	const FileScan l_old = Scan(l_original), l_new = Scan(l_copy);
	const bool l_own = l_old.master || l_new.master || l_new.sealedKeys || l_original.starts_with(l_copy);
	WipeString(l_original);
	WipeString(l_copy);
	return l_own;
}


void CBlowIni::RemoveLeftoverCopy() const
{
	if(m_iniPath.empty())
		return;
	const std::wstring l_path = RealPath(), l_copy = l_path + L".new";
	// Without blow.ini, the copy may be all that is left.
	if(Exists(l_copy) && Exists(l_path) && IsOwnCopy(l_path, l_copy))
		DeleteCopy(l_copy);
}


// Gives the copy the same access rights as the original.
static bool CopyPermissions(const std::wstring& a_from, const std::wstring& a_to)
{
	wchar_t l_volume[MAX_PATH + 1] = {};
	DWORD l_flags = 0;
	if(::GetVolumePathNameW(a_from.c_str(), l_volume, MAX_PATH)
		&& ::GetVolumeInformationW(l_volume, nullptr, 0, nullptr, nullptr, &l_flags, nullptr, 0) && !(l_flags & FILE_PERSISTENT_ACLS))
		return true; // FAT has none.

	PACL l_dacl = nullptr;
	PSECURITY_DESCRIPTOR l_descriptor = nullptr;
	if(::GetNamedSecurityInfoW(a_from.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &l_dacl, nullptr, &l_descriptor) != ERROR_SUCCESS)
		return false;
	SECURITY_DESCRIPTOR_CONTROL l_control = 0;
	DWORD l_revision = 0;
	const bool l_success = ::GetSecurityDescriptorControl(l_descriptor, &l_control, &l_revision)
		&& ::SetNamedSecurityInfoW(const_cast<wchar_t*>(a_to.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION
			| (l_control & SE_DACL_PROTECTED ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION),
			nullptr, nullptr, l_dacl, nullptr) == ERROR_SUCCESS;
	::LocalFree(l_descriptor);
	return l_success;
}


static bool FlushToDisk(const std::wstring& a_path)
{
	const HANDLE l_file = ::CreateFileW(a_path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
	if(l_file == INVALID_HANDLE_VALUE)
		return false;
	const bool l_success = ::FlushFileBuffers(l_file) != 0;
	return ::CloseHandle(l_file) && l_success;
}


static void FlushProfileCache(const std::wstring& a_path)
{
	::WritePrivateProfileStringW(nullptr, nullptr, nullptr, a_path.c_str());
}


// Returns the length. A value that does not fit is reported as MAX_VALUE.
static DWORD ReadValue(const std::wstring& a_path, const wchar_t* a_section, const wchar_t* a_item, std::wstring& ar_value)
{
	wchar_t l_buffer[MAX_VALUE] = {};
	const DWORD l_length = ::GetPrivateProfileStringW(a_section, a_item, L"", l_buffer, MAX_VALUE, a_path.c_str());
	ar_value.assign(l_buffer, l_length);
	OPENSSL_cleanse(l_buffer, sizeof(l_buffer));
	return l_length >= MAX_VALUE - 1 ? MAX_VALUE : l_length;
}


CBlowIni::MasterChange CBlowIni::RewriteKeys(Rewrite a_kind, const Secret& a_dataKey, const std::string& a_masterItem, const Password* a_password) const
{
	const auto l_lock = LockKeys();
	const std::wstring l_path = RealPath(), l_copyPath = l_path + L".new";
	const bool l_removing = a_kind == Rewrite::Remove;
	MasterChange l_change;

	std::string l_original;
	FlushProfileCache(l_path);
	if(!ReadBytes(l_path, l_original))
		return { MasterResult::File };
	if(Exists(l_copyPath))
	{
		if(!IsOwnCopy(l_path, l_copyPath))
			return { MasterResult::Leftover };
		DeleteCopy(l_copyPath);
	}

	// Until the copy takes the place of the file, the file is only read.
	const auto l_build = [&]() -> MasterResult {
		std::string l_bytes;
		if(!::CopyFileW(l_path.c_str(), l_copyPath.c_str(), TRUE) || !Step("copy", l_copyPath)
			|| !ReadBytes(l_copyPath, l_bytes) || l_bytes != l_original)
			return MasterResult::File;
		if(!CopyPermissions(l_path, l_copyPath) || !Step("permissions", l_copyPath))
			return MasterResult::File;

		CBlowIni l_copy(l_copyPath);
		l_copy.m_noLegacy = m_noLegacy; // This setting only changes with a restart.
		const UINT l_codePage = m_noLegacy ? CP_UTF8 : CP_ACP;
		std::vector<wchar_t> l_names;
		if(l_copy.ReadSectionNames(l_names, 4 * 1024 * 1024) != NamesResult::Ok)
			return MasterResult::File;

		const Secret* const l_oldKey = a_kind == Rewrite::Set ? nullptr : &a_dataKey;
		const Secret* const l_newKey = l_removing ? nullptr : &a_dataKey;
		const auto l_text = [&](const KeyItem& a_item, const std::wstring& a_value) {
			return UnicodeToCp(a_item.item == Item::AeadKey ? CP_UTF8 : l_codePage, a_value);
		};

		int l_nested = 0;
		if(a_kind != Rewrite::Change)
		{
			for(const wchar_t* l_section = l_names.data(); *l_section; l_section += std::wcslen(l_section) + 1)
			{
				for(const KeyItem& l_item : KEY_ITEMS)
				{
					std::wstring l_stored;
					const DWORD l_length = ReadValue(l_copyPath, l_section, l_item.name, l_stored);
					if(l_length == 0 || l_length == MAX_VALUE)
						continue;
					std::string l_key = l_text(l_item, l_stored), l_value;
					if(fish_master::IsSealed(l_key) && !l_removing)
						continue;

					// Plain text, or wrapped with the built-in key as version 1.2 does.
					bool l_wrapped = false;
					std::string l_open = l_key;
					const bool l_isOpen = !fish_master::IsSealed(l_key) && DecodeStoredKey(nullptr, l_item.item, l_open, l_wrapped);
					bool l_converted = false, l_skip = false;
					if(l_removing)
					{
						// Keys that do not open are left alone. The check below then stops the removal.
						l_skip = l_isOpen || !DecodeStoredKey(l_oldKey, l_item.item, l_key, l_wrapped);
						if(!l_skip)
						{
							l_converted = blowfish_encrypt(l_key, l_value, m_iniBlowKey) && !l_value.empty();
							l_value.insert(0, WRAP_PREFIX);
						}
					}
					else if(!l_isOpen)
					{
						// Either unreadable, or a sealed key inside the old wrapping, which is protected.
						l_skip = true;
						if(DecodeStoredKey(l_oldKey, l_item.item, l_key, l_wrapped))
							++l_nested;
					}
					else
					{
						// "cbc:" in front of a plain-text key counts even with cbc=1, but it would be
						// a part of the sealed key then.
						if(!l_wrapped && l_item.item == Item::Key && l_copy.GetSectionBool(UnicodeToCp(l_codePage, l_section), L"cbc", false))
							HasCBCPrefix(l_open, true);
						l_skip = l_open.empty() || l_open.size() > fish_master::MaxSealedPlaintext;
						if(!l_skip)
							l_converted = fish_master::SealValue(a_dataKey, l_item.item, l_open, l_value);
					}
					WipeString(l_key);
					WipeString(l_open);
					if(l_skip)
						continue;
					if(!l_converted)
						return MasterResult::Failed;
					const std::wstring l_wide(l_value.begin(), l_value.end());
					if(!::WritePrivateProfileStringW(l_section, l_item.name, l_wide.c_str(), l_copyPath.c_str()) || !Step("entry", l_copyPath))
						return MasterResult::File;
					++l_change.protectedKeys;
				}
			}
		}
		if(a_kind != Rewrite::Protect)
		{
			const std::wstring l_wide(a_masterItem.begin(), a_masterItem.end());
			if(!::WritePrivateProfileStringW(MASTER_SECTION, MASTER_ITEM, l_removing ? nullptr : l_wide.c_str(), l_copyPath.c_str())
				|| !Step("master", l_copyPath))
				return MasterResult::File;
		}
		FlushProfileCache(l_copyPath);

		// Read everything back from the file and compare it with the original.
		if(!Step("verify", l_copyPath) || !ReadBytes(l_copyPath, l_bytes) || !SameOtherLines(l_original, l_bytes))
			return MasterResult::File;
		const FileScan l_scan = Scan(l_bytes);
		std::vector<wchar_t> l_oldNames;
		if(ReadSectionNames(l_oldNames, 4 * 1024 * 1024) != NamesResult::Ok)
			return MasterResult::File;
		for(const wchar_t* l_section = l_oldNames.data(); *l_section; l_section += std::wcslen(l_section) + 1)
		{
			const std::string l_name = UnicodeToCp(l_codePage, l_section);
			for(const KeyItem& l_item : KEY_ITEMS)
			{
				std::wstring l_before, l_after;
				const DWORD l_length = ReadValue(l_path, l_section, l_item.name, l_before);
				if(ReadValue(l_copyPath, l_section, l_item.name, l_after) != l_length && (l_length == 0 || l_length == MAX_VALUE))
					return MasterResult::File;
				if(l_before == l_after)
					continue; // Not changed, whether it can be read or not.
				std::string l_old = l_text(l_item, l_before), l_new = l_text(l_item, l_after);
				bool l_oldCbc = false, l_newCbc = false;
				const bool l_same = fish_master::IsSealed(l_new) != l_removing
					&& EffectiveKey(l_oldKey, l_item.item, l_name, l_old, l_oldCbc)
					&& l_copy.EffectiveKey(l_newKey, l_item.item, l_name, l_new, l_newCbc)
					&& l_old == l_new && l_oldCbc == l_newCbc;
				WipeString(l_old);
				WipeString(l_new);
				if(!l_same)
					return MasterResult::File;
			}
		}
		const std::string l_item = l_copy.GetString(MASTER_ITEM);
		if(l_removing)
		{
			// The data key goes away with the master item. A key that still needs it would be lost.
			if(l_scan.sealedKeys)
				return MasterResult::Unreadable;
			if(l_scan.master || !l_item.empty())
				return MasterResult::File;
			l_change.openKeys = 0;
		}
		else
		{
			if(l_item != a_masterItem)
				return MasterResult::File;
			if(a_password)
			{
				// The password that was typed must open what is on the disk now.
				Secret l_opened;
				if(fish_master::OpenMasterItem(*a_password, l_item, l_opened) != fish_master::OpenResult::Ok || l_opened.bytes != a_dataKey.bytes)
					return MasterResult::Failed;
			}
			l_change.openKeys = std::max(0, l_scan.openKeys - l_nested);
		}
		if(!Step("flush", l_copyPath) || !FlushToDisk(l_copyPath))
			return MasterResult::File;
		return MasterResult::Ok;
	};

	l_change.result = l_build();
	if(l_change.result == MasterResult::Ok && a_kind == Rewrite::Protect && l_change.protectedKeys == 0)
	{
		DeleteCopy(l_copyPath);
		return l_change;
	}

	// MoveFileEx replaces the file in one step of the file system: at any moment, the name leads
	// to the complete old or the complete new file. ReplaceFile may leave no file of that name.
	for(int l_try = 0; l_change.result == MasterResult::Ok; ++l_try)
	{
		std::string l_now;
		if(!Step("swap", l_copyPath))
			l_change.result = MasterResult::File;
		else if(!ReadBytes(l_path, l_now) || l_now != l_original)
			l_change.result = MasterResult::Changed; // Somebody else saved a change in the meantime.
		else if(::MoveFileExW(l_copyPath.c_str(), l_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
			break;
		else if(l_try == 5) // Virus scanners and indexers keep new files open for a moment.
			l_change.result = MasterResult::File;
		else
			::Sleep(50);
	}
	WipeString(l_original);
	if(l_change.result != MasterResult::Ok)
	{
		DeleteCopy(l_copyPath);
		return { l_change.result };
	}

	FlushProfileCache(l_path);
	m_master->Lock();
	m_master->scanned = false;
	if(l_removing)
		m_master->isProtected = false;
	else
	{
		m_master->dataKey.CopyFrom(a_dataKey);
		m_master->item = a_masterItem;
		m_master->unlocked = true;
	}
	Step("done", l_copyPath);
	return l_change;
}


// Keys added by hand or by an older version are protected at the next unlock.
CBlowIni::MasterChange CBlowIni::ProtectOpenKeys() const
{
	const auto l_lock = LockKeys();
	std::string l_bytes;
	if(!ReadBytes(m_iniPath, l_bytes))
		return {};
	const int l_openKeys = Scan(l_bytes).openKeys;
	WipeString(l_bytes);
	if(l_openKeys == 0)
		return {};
	Secret l_dataKey;
	l_dataKey.CopyFrom(m_master->dataKey);
	const std::string l_item = m_master->item;
	MasterChange l_change = RewriteKeys(Rewrite::Protect, l_dataKey, l_item, nullptr);
	if(l_change.result != MasterResult::Ok)
		return { MasterResult::Ok, 0, l_openKeys }; // The keys are usable, only this step failed.
	return l_change;
}


/* ---- the four operations ---- */

static CBlowIni::MasterResult ToMasterResult(fish_master::OpenResult a_result)
{
	switch(a_result)
	{
	case fish_master::OpenResult::Ok: return CBlowIni::MasterResult::Ok;
	case fish_master::OpenResult::WrongPassword: return CBlowIni::MasterResult::WrongPassword;
	case fish_master::OpenResult::Damaged: return CBlowIni::MasterResult::Damaged;
	default: return CBlowIni::MasterResult::Failed;
	}
}


static CBlowIni::MasterResult CheckProtected(CBlowIni::MasterState a_state)
{
	switch(a_state)
	{
	case CBlowIni::MasterState::Off: return CBlowIni::MasterResult::WrongState;
	case CBlowIni::MasterState::Damaged: return CBlowIni::MasterResult::Damaged;
	case CBlowIni::MasterState::Unavailable: return CBlowIni::MasterResult::NoArgon2;
	default: return fish_master::Argon2Available() ? CBlowIni::MasterResult::Ok : CBlowIni::MasterResult::NoArgon2;
	}
}


CBlowIni::MasterChange CBlowIni::UnlockMaster(const Password& a_password) const
{
	if(const auto l_result = CheckProtected(GetMasterState()); l_result != MasterResult::Ok)
		return { l_result };
	const std::string l_item = GetString(MASTER_ITEM);
	Secret l_dataKey;
	// Argon2id takes a moment: not with the keys locked for other threads.
	if(const auto l_result = ToMasterResult(fish_master::OpenMasterItem(a_password, l_item, l_dataKey)); l_result != MasterResult::Ok)
		return { l_result };
	const auto l_lock = LockKeys();
	if(GetString(MASTER_ITEM) != l_item)
		return { MasterResult::Changed };
	m_master->dataKey.CopyFrom(l_dataKey);
	m_master->item = l_item;
	m_master->unlocked = true;
	return ProtectOpenKeys();
}


CBlowIni::MasterChange CBlowIni::SetMaster(const Password& a_password) const
{
	if(!fish_master::Argon2Available())
		return { MasterResult::NoArgon2 };
	Secret l_dataKey;
	std::string l_item;
	if(!fish_master::GenerateDataKey(l_dataKey) || !fish_master::CreateMasterItem(a_password, l_dataKey, l_item))
		return { MasterResult::Failed };
	const auto l_lock = LockKeys();
	m_master->scanned = false;
	if(const MasterState l_state = GetMasterState(); l_state != MasterState::Off)
		return { l_state == MasterState::Damaged ? MasterResult::Damaged : MasterResult::WrongState };
	return RewriteKeys(Rewrite::Set, l_dataKey, l_item, &a_password);
}


CBlowIni::MasterChange CBlowIni::ChangeMaster(const Password& a_old, const Password& a_new) const
{
	const MasterState l_state = GetMasterState();
	if(const auto l_result = CheckProtected(l_state); l_result != MasterResult::Ok)
		return { l_result };
	const std::string l_oldItem = GetString(MASTER_ITEM);
	Secret l_dataKey;
	if(const auto l_result = ToMasterResult(fish_master::OpenMasterItem(a_old, l_oldItem, l_dataKey)); l_result != MasterResult::Ok)
		return { l_result };
	// The data key stays, so that only one line of the file changes.
	std::string l_newItem;
	if(!fish_master::CreateMasterItem(a_new, l_dataKey, l_newItem))
		return { MasterResult::Failed };
	const auto l_lock = LockKeys();
	if(GetString(MASTER_ITEM) != l_oldItem)
		return { MasterResult::Changed };
	const MasterChange l_change = RewriteKeys(Rewrite::Change, l_dataKey, l_newItem, &a_new);
	return l_change.result == MasterResult::Ok ? ProtectOpenKeys() : l_change;
}


CBlowIni::MasterChange CBlowIni::RemoveMaster(const Password& a_password) const
{
	if(const auto l_result = CheckProtected(GetMasterState()); l_result != MasterResult::Ok)
		return { l_result };
	const std::string l_item = GetString(MASTER_ITEM);
	Secret l_dataKey;
	if(const auto l_result = ToMasterResult(fish_master::OpenMasterItem(a_password, l_item, l_dataKey)); l_result != MasterResult::Ok)
		return { l_result };
	const auto l_lock = LockKeys();
	if(GetString(MASTER_ITEM) != l_item)
		return { MasterResult::Changed };
	return RewriteKeys(Rewrite::Remove, l_dataKey, {}, nullptr);
}
