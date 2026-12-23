// The master password of blow.ini: the state of the file, and the rewrites that protect every key
// or remove the protection. See docs/design/reefcrypt-1.3.md.
#include "fish-internal.h"
#include "master.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cwchar>
#include <map>
#include <set>
#include <aclapi.h>
#include <sddl.h>
#include <wincrypt.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

// wincrypt.h hides these from builds for Windows 2000.
#ifndef PROV_RSA_AES
#define PROV_RSA_AES 24
#endif
#ifndef CALG_SHA_256
#define CALG_SHA_256 0x800c
#endif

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
	std::atomic<DWORD> writer{0}; // The thread that has a WriteLock.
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


// Like the profile functions, which skip blanks and all control characters.
static std::wstring_view Trim(std::wstring_view a_text)
{
	const auto l_skip = [](wchar_t a_char) { return a_char <= L' '; };
	while(!a_text.empty() && l_skip(a_text.front()))
		a_text.remove_prefix(1);
	while(!a_text.empty() && l_skip(a_text.back()))
		a_text.remove_suffix(1);
	return a_text;
}


// The one rule for section headers, as Windows reads them: the name goes from "[" to the first "]"
// or, without one, to the end of the line. Blanks around it and text after "]" do not count.
static bool ReadHeader(std::wstring_view a_line, std::wstring_view& ar_name)
{
	const auto l_line = Trim(a_line);
	if(!l_line.starts_with(L'['))
		return false;
	ar_name = Trim(l_line.substr(1, l_line.find(L']') - 1));
	return true;
}

#ifdef FISH_MASTER_TEST
namespace fish_master::test
{
bool Header(std::wstring_view a_line, std::wstring& ar_name)
{
	std::wstring_view l_name;
	const bool l_result = ReadHeader(a_line, l_name);
	ar_name = l_name;
	return l_result;
}
}
#endif


enum class LineKind { Other, Empty, FishSection, Section, Master, Key };

static LineKind Classify(std::wstring_view a_line, std::wstring_view* ar_value = nullptr)
{
	const auto l_line = Trim(a_line);
	if(l_line.empty())
		return LineKind::Empty;
	const auto l_is = [](std::wstring_view a_text, std::wstring_view a_name) {
		return a_text.size() == a_name.size() && !_wcsnicmp(a_text.data(), a_name.data(), a_name.size());
	};
	if(std::wstring_view l_section; ReadHeader(l_line, l_section))
		return l_is(l_section, MASTER_SECTION) ? LineKind::FishSection : LineKind::Section;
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


// True if the two files differ in nothing but key and master items. Empty lines and blanks around a
// line do not count.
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
		// Windows drops blanks at the end of the file when it adds something, and those behind an item
		// that it removes move to the next line.
		for(auto& l_line : l_lines)
			l_line = std::wstring(Trim(l_line));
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

	if(!l_master.hasMaster)
	{
		l_master.Lock();
		return MasterState::Orphaned;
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
	return l_state != MasterState::Off && l_state != MasterState::Unlocked && l_state != MasterState::Orphaned;
}


bool CBlowIni::CanStoreKeys() const
{
	const MasterState l_state = GetMasterState();
	return l_state == MasterState::Off || l_state == MasterState::Unlocked;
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
	if(l_state != MasterState::Off && l_state != MasterState::Unlocked && l_state != MasterState::Orphaned)
	{
		WipeString(ar_value);
		ar_wrapped = true;
		return false;
	}
	return DecodeStoredKey(l_state == MasterState::Unlocked ? &m_master->dataKey : nullptr, a_item, ar_value, ar_wrapped);
}


bool CBlowIni::WrapKey(Item a_item, const std::string& a_key, std::string& ar_value) const
{
	// The caller has a WriteLock, so the state was read from the file as it is now.
	const MasterState l_state = GetMasterState();
	if(l_state == MasterState::Unlocked)
		return fish_master::SealValue(m_master->dataKey, a_item, a_key, ar_value);
	std::string l_wrapped;
	if(l_state != MasterState::Off || !blowfish_encrypt(a_key, l_wrapped, m_iniBlowKey) || l_wrapped.empty())
		return false;
	ar_value = std::string(WRAP_PREFIX) + l_wrapped;
	return true;
}


// The key and mode that a stored value gives, as in GetBlowKey. The key is empty for a value such as
// "cbc:". False if the value cannot be opened.
bool CBlowIni::EffectiveKey(const Secret* a_dataKey, Item a_item, bool a_cbcItem, std::string& ar_value, bool& ar_cbc) const
{
	bool l_wrapped = false;
	ar_cbc = false;
	if(!DecodeStoredKey(a_dataKey, a_item, ar_value, l_wrapped))
		return false;
	if(a_item == Item::Key)
	{
		ar_cbc = a_cbcItem;
		if(!ar_cbc || !l_wrapped)
			ar_cbc = HasCBCPrefix(ar_value, true) || ar_cbc;
	}
	return true;
}


/* ---- one writer at a time ---- */

// a_volume: 1 for the name of the volume, 0 for a drive letter or a network share.
static std::wstring FinalPath(const std::wstring& a_path, DWORD a_volume)
{
	// The project targets older headers than the systems it supports.
	using GetFinalPath = DWORD(WINAPI*)(HANDLE, wchar_t*, DWORD, DWORD);
	const auto l_getFinalPath = reinterpret_cast<GetFinalPath>(reinterpret_cast<void*>(
		::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "GetFinalPathNameByHandleW")));
	if(!l_getFinalPath)
		return {};
	const HANDLE l_file = ::CreateFileW(a_path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
	if(l_file == INVALID_HANDLE_VALUE)
		return {};
	std::vector<wchar_t> l_buffer(32768);
	const DWORD l_length = l_getFinalPath(l_file, l_buffer.data(), static_cast<DWORD>(l_buffer.size()), a_volume);
	::CloseHandle(l_file);
	return l_length < l_buffer.size() ? std::wstring(l_buffer.data(), l_length) : std::wstring();
}


// The file itself when blow.ini is a symbolic link: only the file is replaced, not the link.
std::wstring CBlowIni::RealPath() const
{
	const DWORD l_attributes = ::GetFileAttributesW(m_iniPath.c_str());
	if(l_attributes == INVALID_FILE_ATTRIBUTES || !(l_attributes & FILE_ATTRIBUTE_REPARSE_POINT))
		return m_iniPath;
	const std::wstring l_path = FinalPath(m_iniPath, 0);
	if(l_path.empty())
		return m_iniPath;
	if(l_path.starts_with(L"\\\\?\\UNC\\"))
		return L"\\\\" + l_path.substr(8);
	return l_path.starts_with(L"\\\\?\\") ? l_path.substr(4) : l_path;
}


static std::wstring UpperCase(std::wstring a_text)
{
	::CharUpperBuffW(a_text.data(), static_cast<DWORD>(a_text.size()));
	return a_text;
}


// The same name for every spelling of a local path: short names, links, drive letters made by subst,
// upper and lower case. A path over the network has a name of its own for every name of the server,
// also if it leads to this computer, and every computer has its own mutexes. Empty if there is no
// SHA-256.
static std::wstring MutexName(const std::wstring& a_path)
{
	std::vector<wchar_t> l_full(32768);
	const DWORD l_length = ::GetFullPathNameW(a_path.c_str(), static_cast<DWORD>(l_full.size()), l_full.data(), nullptr);
	std::wstring l_path = l_length && l_length < l_full.size() ? std::wstring(l_full.data(), l_length) : a_path;
	if(const size_t l_slash = l_path.find_last_of(L"\\/"); l_slash != l_path.npos)
	{
		// The folder and the name apart, because the file may not exist yet.
		std::wstring l_name = l_path.substr(l_slash + 1);
		WIN32_FIND_DATAW l_data{};
		const HANDLE l_find = l_name.find_first_of(L"*?") == l_name.npos ? ::FindFirstFileW(l_path.c_str(), &l_data) : INVALID_HANDLE_VALUE;
		if(l_find != INVALID_HANDLE_VALUE)
		{
			l_name = l_data.cFileName;
			::FindClose(l_find);
		}
		const std::wstring l_folder = l_path.substr(0, l_slash + 1);
		std::wstring l_real = FinalPath(l_folder, 1);
		if(l_real.empty())
			l_real = FinalPath(l_folder, 0);
		if(l_real.empty())
			l_real = l_folder;
		if(l_real.back() != L'\\')
			l_real += L'\\';
		l_path = l_real + l_name;
	}
	l_path = UpperCase(l_path);
	// From Windows, so that writing never depends on which OpenSSL providers mIRC has loaded.
	BYTE l_hash[32] = {};
	DWORD l_size = sizeof(l_hash);
	HCRYPTPROV l_provider = 0;
	HCRYPTHASH l_state = 0;
	const bool l_hashed = ::CryptAcquireContextW(&l_provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)
		&& ::CryptCreateHash(l_provider, CALG_SHA_256, 0, 0, &l_state)
		&& ::CryptHashData(l_state, reinterpret_cast<const BYTE*>(l_path.data()), static_cast<DWORD>(l_path.size() * sizeof(wchar_t)), 0)
		&& ::CryptGetHashParam(l_state, HP_HASHVAL, l_hash, &l_size, 0);
	if(l_state)
		::CryptDestroyHash(l_state);
	if(l_provider)
		::CryptReleaseContext(l_provider, 0);
	if(!l_hashed)
		return {};
	std::wstring l_name = L"Global\\ReefCrypt-ini-";
	for(DWORD i = 0; i < l_size; ++i)
	{
		wchar_t l_hex[3] = {};
		swprintf_s(l_hex, L"%02x", l_hash[i]);
		l_name += l_hex;
	}
	return l_name;
}


static HANDLE OpenFileMutex(const std::wstring& a_name)
{
	constexpr DWORD Access = SYNCHRONIZE | MUTEX_MODIFY_STATE;
	if(const HANDLE l_mutex = ::OpenMutexW(Access, FALSE, a_name.c_str()))
		return l_mutex;
	// Another user or an mIRC that runs as administrator may share the file, so everybody may wait
	// for the mutex. The label is for the second case. Without the right to set it, it is left out.
	for(const wchar_t* l_rights : {L"D:(A;;GA;;;SY)(A;;0x100001;;;WD)S:(ML;;NW;;;ME)", L"D:(A;;GA;;;SY)(A;;0x100001;;;WD)"})
	{
		SECURITY_ATTRIBUTES l_attributes{ sizeof(l_attributes), nullptr, FALSE };
		if(!::ConvertStringSecurityDescriptorToSecurityDescriptorW(l_rights, SDDL_REVISION_1, &l_attributes.lpSecurityDescriptor, nullptr))
			continue;
		HANDLE l_mutex = ::CreateMutexW(&l_attributes, FALSE, a_name.c_str());
		::LocalFree(l_attributes.lpSecurityDescriptor);
		if(!l_mutex) // Somebody else created it a moment ago.
			l_mutex = ::OpenMutexW(Access, FALSE, a_name.c_str());
		if(l_mutex)
			return l_mutex;
	}
	return nullptr;
}


HANDLE CBlowIni::AcquireFileMutex(DWORD a_timeout) const
{
	const DWORD l_start = ::GetTickCount();
	for(;;)
	{
		const std::wstring l_name = MutexName(RealPath());
		const HANDLE l_mutex = l_name.empty() ? nullptr : OpenFileMutex(l_name);
		if(!l_mutex)
			return nullptr;
		const DWORD l_elapsed = ::GetTickCount() - l_start;
		const DWORD l_wait = ::WaitForSingleObject(l_mutex, l_elapsed < a_timeout ? a_timeout - l_elapsed : 0);
		// Abandoned: the other program ended while it was writing. A rewrite leaves blow.ini complete
		// at every moment, and everything is read again now.
		if(l_wait == WAIT_OBJECT_0 || l_wait == WAIT_ABANDONED)
		{
			if(MutexName(RealPath()) == l_name)
				return l_mutex;
			::ReleaseMutex(l_mutex); // A link or folder changed in the meantime.
		}
		::CloseHandle(l_mutex);
		if(::GetTickCount() - l_start >= a_timeout)
			return nullptr;
	}
}


void CBlowIni::LockForWriting(WriteLock& ar_lock, DWORD a_timeout, bool a_report) const
{
	const auto l_master = m_master;
	const DWORD l_thread = ::GetCurrentThreadId();
	if(l_master->writer != l_thread)
	{
		// Always the mutex of the file first. Whoever has only the lock of the keys never waits for it.
		ar_lock.m_file = AcquireFileMutex(a_timeout);
		if(!ar_lock.m_file)
		{
			if(a_report && OnWriteBlocked)
				OnWriteBlocked();
			return;
		}
	}
	ar_lock.m_keys = std::unique_lock(l_master->lock);
	ar_lock.m_master = l_master;
	if(ar_lock.m_file)
	{
		l_master->writer = l_thread;
		l_master->scanned = false;
	}
}


CBlowIni::WriteLock::~WriteLock()
{
	if(m_file)
	{
		m_master->scanned = false; // The time and size of the file may not show a write that was just made.
		m_master->writer = 0;
	}
	if(m_keys)
		m_keys.unlock();
	if(m_file)
	{
		::ReleaseMutex(m_file);
		::CloseHandle(m_file);
	}
}


/* ---- replacing the file ---- */

static void DeleteCopy(const std::wstring& a_copy)
{
	::SetFileAttributesW(a_copy.c_str(), FILE_ATTRIBUTE_NORMAL);
	::DeleteFileW(a_copy.c_str());
}


// Copies have the name "<blow.ini>.reefcrypt-<process>-<16 hexadecimal digits>.tmp".
static constexpr wchar_t COPY_MARK[] = L".reefcrypt-";
static constexpr wchar_t COPY_END[] = L".tmp";

static std::wstring NewCopyPath(const std::wstring& a_path)
{
	unsigned char l_random[8] = {};
	if(RAND_bytes(l_random, sizeof(l_random)) != 1)
		return {};
	std::wstring l_path = a_path + COPY_MARK + std::to_wstring(::GetCurrentProcessId()) + L"-";
	for(const unsigned char l_byte : l_random)
	{
		wchar_t l_hex[3] = {};
		swprintf_s(l_hex, L"%02x", l_byte);
		l_path += l_hex;
	}
	return l_path + COPY_END;
}


static bool IsCopyName(std::wstring_view a_name, std::wstring_view a_original)
{
	const std::wstring_view l_mark(COPY_MARK), l_end(COPY_END);
	const size_t l_start = a_original.size() + l_mark.size();
	if(a_name.size() < l_start + 1 + 1 + 16 + l_end.size() || !a_name.ends_with(l_end) || a_name.substr(a_original.size(), l_mark.size()) != l_mark)
		return false;
	const auto l_middle = a_name.substr(l_start, a_name.size() - l_start - l_end.size());
	const size_t l_dash = l_middle.find(L'-');
	return l_dash != l_middle.npos && l_dash > 0 && l_middle.size() - l_dash == 17
		&& l_middle.substr(0, l_dash).find_first_not_of(L"0123456789") == l_middle.npos
		&& l_middle.substr(l_dash + 1).find_first_not_of(L"0123456789abcdef") == l_middle.npos;
}


// Deletes what a rewrite left that was interrupted.
void CBlowIni::RemoveLeftoverCopies() const
{
	if(m_iniPath.empty())
		return;
	const std::wstring l_path = RealPath();
	const size_t l_slash = l_path.find_last_of(L"\\/");
	const size_t l_nameStart = l_slash == l_path.npos ? 0 : l_slash + 1;
	std::vector<std::wstring> l_copies;
	WIN32_FIND_DATAW l_data{};
	const HANDLE l_find = ::FindFirstFileW((l_path + COPY_MARK + L"*" + COPY_END).c_str(), &l_data);
	if(l_find == INVALID_HANDLE_VALUE)
		return;
	do
	{
		if(!(l_data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
			&& IsCopyName(l_data.cFileName, std::wstring_view(l_path).substr(l_nameStart)))
			l_copies.push_back(l_path.substr(0, l_nameStart) + l_data.cFileName);
	} while(::FindNextFileW(l_find, &l_data));
	::FindClose(l_find);
	if(l_copies.empty())
		return;

	// With this lock, no other mIRC is working on one of the copies.
	WriteLock l_write;
	LockForWriting(l_write, 200, false);
	std::string l_original;
	if(!l_write || !ReadBytes(l_path, l_original))
		return; // Without blow.ini, a copy may be all that is left.
	WipeString(l_original);
	const MasterState l_state = GetMasterState();
	const bool l_complete = l_state == MasterState::Locked || l_state == MasterState::Unlocked || l_state == MasterState::Unavailable;
	for(const auto& l_copy : l_copies)
	{
		// A copy with a master item or protected keys stays unless blow.ini has a master item itself.
		std::string l_bytes;
		if(!ReadBytes(l_copy, l_bytes))
			continue;
		const FileScan l_scan = Scan(l_bytes);
		WipeString(l_bytes);
		if(l_complete || (!l_scan.master && !l_scan.sealedKeys))
			DeleteCopy(l_copy);
	}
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


// Replaces values in the text of the file, so that everything else stays as it is, to the byte.
class ProfileText
{
public:
	explicit ProfileText(const std::string& a_bytes) : m_wide(a_bytes.starts_with("\xFF\xFE")), m_text(ToText(a_bytes))
	{
		// Half a character at the end. The profile functions deal with such a file.
		if(m_wide && a_bytes.size() % 2)
			return;
		Places* l_section = nullptr;
		for(size_t l_start = m_wide ? 1 : 0; l_start < m_text.size();)
		{
			const size_t l_end = std::min(m_text.find_first_of(L"\r\n", l_start), m_text.size());
			const std::wstring_view l_line(m_text.data() + l_start, l_end - l_start);
			std::wstring_view l_value;
			const LineKind l_kind = Classify(l_line, &l_value);
			if(l_kind == LineKind::FishSection || l_kind == LineKind::Section)
			{
				// Windows reads the first of several sections with the same name.
				const std::wstring l_header = Decode(l_line);
				std::wstring_view l_name;
				ReadHeader(l_header, l_name);
				const auto l_result = m_sections.try_emplace(UpperCase(std::wstring(l_name)));
				l_section = l_result.second ? &l_result.first->second : nullptr;
			}
			else if(l_kind == LineKind::Key && l_section)
			{
				const auto l_name = Trim(l_line.substr(0, l_line.find(L'=')));
				Place& l_place = (*l_section)[l_name.size() == 3 ? 0 : 1];
				if(!l_place.found)
				{
					const auto l_whole = Trim(l_line.substr(l_line.find(L'=') + 1));
					l_place = { true, static_cast<size_t>(l_whole.data() - m_text.data()), l_whole.size(), std::wstring(l_value) };
				}
			}
			l_start = l_end + 1;
		}
	}
	~ProfileText() { OPENSSL_cleanse(m_text.data(), m_text.size() * sizeof(wchar_t)); }

	// False unless the text has exactly the value that the profile functions returned.
	bool Replace(const std::wstring& a_section, Item a_item, const std::wstring& a_old, const std::string& a_new)
	{
		const auto l_section = m_sections.find(UpperCase(a_section));
		if(l_section == m_sections.end())
			return false;
		const Place& l_place = l_section->second[a_item == Item::Key ? 0 : 1];
		if(!l_place.found || l_place.length == 0 || Decode(l_place.value) != a_old)
			return false;
		m_changes.insert_or_assign(l_place.start, Change{ l_place.length, a_new });
		return true;
	}

	bool HasChanges() const { return !m_changes.empty(); }

	std::string Bytes() const
	{
		std::string l_bytes;
		const auto l_add = [&](wchar_t a_unit) {
			l_bytes += static_cast<char>(a_unit & 0xFF);
			if(m_wide)
				l_bytes += static_cast<char>(a_unit >> 8);
		};
		size_t l_position = 0;
		for(const auto& [l_start, l_change] : m_changes)
		{
			for(; l_position < l_start; ++l_position)
				l_add(m_text[l_position]);
			for(const char l_char : l_change.value)
				l_add(static_cast<unsigned char>(l_char));
			l_position += l_change.length;
		}
		for(; l_position < m_text.size(); ++l_position)
			l_add(m_text[l_position]);
		return l_bytes;
	}

private:
	struct Place { bool found = false; size_t start = 0, length = 0; std::wstring value; };
	struct Change { size_t length; std::string value; };
	using Places = std::array<Place, 2>;

	static std::wstring ToText(const std::string& a_bytes)
	{
		std::wstring l_text;
		const bool l_wide = a_bytes.starts_with("\xFF\xFE");
		l_text.reserve(a_bytes.size());
		for(size_t i = 0; i + (l_wide ? 1 : 0) < a_bytes.size(); i += l_wide ? 2 : 1)
			l_text += static_cast<wchar_t>(static_cast<unsigned char>(a_bytes[i]) | (l_wide ? static_cast<unsigned char>(a_bytes[i + 1]) << 8 : 0));
		return l_text;
	}
	// The profile functions read every file without a UTF-16 mark in the ANSI code page.
	std::wstring Decode(std::wstring_view a_text) const
	{
		if(m_wide)
			return std::wstring(a_text);
		std::string l_bytes;
		for(const wchar_t l_char : a_text)
			l_bytes += static_cast<char>(l_char);
		return UnicodeFromCp(CP_ACP, l_bytes);
	}

	bool m_wide;
	std::wstring m_text;
	std::map<std::wstring, Places> m_sections;
	std::map<size_t, Change> m_changes;
};


static bool WriteBytes(const std::wstring& a_path, const std::string& a_bytes)
{
	// In two parts, for the tests of a failure in the middle.
	const size_t l_half = a_bytes.size() / 2;
	for(const size_t l_start : {size_t(0), l_half})
	{
		const auto l_part = std::string_view(a_bytes).substr(l_start, l_start ? std::string_view::npos : l_half);
		const HANDLE l_file = ::CreateFileW(a_path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
		if(l_file == INVALID_HANDLE_VALUE)
			return false;
		DWORD l_written = 0;
		const bool l_success = ::SetFilePointer(l_file, static_cast<LONG>(l_start), nullptr, FILE_BEGIN) == l_start
			&& ::WriteFile(l_file, l_part.data(), static_cast<DWORD>(l_part.size()), &l_written, nullptr)
			&& l_written == l_part.size() && ::SetEndOfFile(l_file);
		if(!::CloseHandle(l_file) || !l_success || !Step("entry", a_path))
			return false;
	}
	return true;
}


CBlowIni::MasterChange CBlowIni::RewriteKeys(Rewrite a_kind, const Secret& a_dataKey, const std::string& a_oldItem,
	const std::string& a_masterItem, const Password* a_password) const
{
	const std::wstring l_path = RealPath(), l_copyPath = NewCopyPath(l_path);
	const bool l_removing = a_kind == Rewrite::Remove;
	MasterChange l_change;
	if(l_copyPath.empty())
		return { MasterResult::Failed };

	std::string l_original, l_verified;
	FlushProfileCache(l_path);
	if(!ReadBytes(l_path, l_original))
		return { MasterResult::File };
	if(GetString(MASTER_ITEM) != a_oldItem)
		return { MasterResult::Changed };

	// A key item of the file as it was.
	struct Stored
	{
		std::wstring section;
		const KeyItem* item;
		std::wstring value;
		DWORD length;
		bool cbc;
	};
	std::vector<Stored> l_stored;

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
		std::vector<std::wstring> l_names;
		if(ReadSectionNames(l_names, 4 * 1024 * 1024) != NamesResult::Ok)
			return MasterResult::File;
		std::set<std::wstring> l_seen;
		for(const auto& l_section : l_names)
		{
			if(l_section.empty() || !l_seen.insert(UpperCase(l_section)).second)
				continue;
			for(const KeyItem& l_item : KEY_ITEMS)
			{
				Stored l_entry{ l_section, &l_item, {}, 0, false };
				l_entry.length = ReadValue(l_path, l_section.c_str(), l_item.name, l_entry.value);
				if(l_entry.length && l_item.item == Item::Key)
					l_entry.cbc = GetSectionBool(UnicodeToCp(l_codePage, l_section), L"cbc", false);
				l_stored.push_back(std::move(l_entry));
			}
		}

		const Secret* const l_oldKey = a_kind == Rewrite::Set ? nullptr : &a_dataKey;
		const Secret* const l_newKey = l_removing ? nullptr : &a_dataKey;
		const auto l_text = [&](const KeyItem& a_item, const std::wstring& a_value) {
			return UnicodeToCp(a_item.item == Item::AeadKey ? CP_UTF8 : l_codePage, a_value);
		};

		int l_nested = 0;
		if(a_kind != Rewrite::Change)
		{
			ProfileText l_file(l_original);
			std::vector<std::pair<const Stored*, std::string>> l_others;
			for(const Stored& l_entry : l_stored)
			{
				if(l_entry.length == 0 || l_entry.length == MAX_VALUE)
					continue;
				const Item l_item = l_entry.item->item;
				std::string l_key = l_text(*l_entry.item, l_entry.value), l_value;
				if(fish_master::IsSealed(l_key) && !l_removing)
					continue;

				// Plain text, or wrapped with the built-in key as version 1.2 does.
				bool l_wrapped = false;
				std::string l_open = l_key;
				const bool l_isOpen = !fish_master::IsSealed(l_key) && DecodeStoredKey(nullptr, l_item, l_open, l_wrapped);
				bool l_converted = false, l_skip = false;
				if(l_removing)
				{
					// Keys that do not open are left alone. The check below then stops the removal.
					l_skip = l_isOpen || !DecodeStoredKey(l_oldKey, l_item, l_key, l_wrapped);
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
					if(DecodeStoredKey(l_oldKey, l_item, l_key, l_wrapped))
						++l_nested;
				}
				else
				{
					// "cbc:" in front of a plain-text key counts even with cbc=1, but it would be
					// a part of the sealed key then.
					if(!l_wrapped && l_entry.cbc)
						HasCBCPrefix(l_open, true);
					// A value without a key in it, such as "cbc:", stays as it is.
					std::string l_effective = l_key;
					bool l_cbc = false;
					l_skip = !EffectiveKey(nullptr, l_item, l_entry.cbc, l_effective, l_cbc) || l_effective.empty()
						|| l_open.size() > fish_master::MaxSealedPlaintext;
					WipeString(l_effective);
					if(!l_skip)
						l_converted = fish_master::SealValue(a_dataKey, l_item, l_open, l_value);
				}
				WipeString(l_key);
				WipeString(l_open);
				if(l_skip)
					continue;
				if(!l_converted)
					return MasterResult::Failed;
				if(!l_file.Replace(l_entry.section, l_item, l_entry.value, l_value))
					l_others.emplace_back(&l_entry, l_value);
				++l_change.protectedKeys;
			}
			if(l_file.HasChanges() && !WriteBytes(l_copyPath, l_file.Bytes()))
				return MasterResult::File;
			// Lines that Windows reads in another way than this program: Windows changes them.
			for(const auto& [l_entry, l_value] : l_others)
			{
				const std::wstring l_wide(l_value.begin(), l_value.end());
				if(!::WritePrivateProfileStringW(l_entry->section.c_str(), l_entry->item->name, l_wide.c_str(), l_copyPath.c_str()) || !Step("entry", l_copyPath))
					return MasterResult::File;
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
		if(!Step("verify", l_copyPath) || !ReadBytes(l_copyPath, l_verified) || !SameOtherLines(l_original, l_verified))
			return MasterResult::File;
		const FileScan l_scan = Scan(l_verified);
		for(const Stored& l_entry : l_stored)
		{
			std::wstring l_after;
			const DWORD l_length = ReadValue(l_copyPath, l_entry.section.c_str(), l_entry.item->name, l_after);
			if(l_length != l_entry.length && (l_entry.length == 0 || l_entry.length == MAX_VALUE))
				return MasterResult::File;
			if(l_entry.value == l_after)
				continue; // Not changed, whether it can be read or not.
			std::string l_old = l_text(*l_entry.item, l_entry.value), l_new = l_text(*l_entry.item, l_after);
			bool l_oldCbc = false, l_newCbc = false;
			// The cbc item is one of the other lines, which are the same.
			const bool l_same = fish_master::IsSealed(l_new) != l_removing
				&& EffectiveKey(l_oldKey, l_entry.item->item, l_entry.cbc, l_old, l_oldCbc)
				&& EffectiveKey(l_newKey, l_entry.item->item, l_entry.cbc, l_new, l_newCbc)
				&& l_old == l_new && l_oldCbc == l_newCbc;
			WipeString(l_old);
			WipeString(l_new);
			if(!l_same)
				return MasterResult::File;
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
		// The next start must find what this operation promises, by the same way of reading.
		if(l_copy.GetMasterState() != (l_removing ? MasterState::Off : MasterState::Locked))
			return MasterResult::File;
		if(!Step("flush", l_copyPath) || !FlushToDisk(l_copyPath))
			return MasterResult::File;
		return MasterResult::Ok;
	};

	l_change.result = l_build();
	for(Stored& l_entry : l_stored)
	{
		if(!l_entry.value.empty())
			OPENSSL_cleanse(l_entry.value.data(), l_entry.value.size() * sizeof(wchar_t));
	}
	if(l_change.result == MasterResult::Ok && a_kind == Rewrite::Protect && l_change.protectedKeys == 0)
	{
		DeleteCopy(l_copyPath);
		return l_change;
	}

	// MoveFileEx replaces the file in one step of the file system: at any moment, the name leads
	// to the complete old or the complete new file. ReplaceFile may leave no file of that name.
	for(int l_try = 0; l_change.result == MasterResult::Ok; ++l_try)
	{
		std::string l_now, l_new;
		if(!Step("swap", l_copyPath))
			l_change.result = MasterResult::File;
		else if(!ReadBytes(l_path, l_now) || l_now != l_original)
			l_change.result = MasterResult::Changed; // Somebody else saved a change in the meantime.
		else if(!ReadBytes(l_copyPath, l_new) || l_new != l_verified)
			l_change.result = MasterResult::File; // Not the bytes that were checked.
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
	std::string l_bytes;
	if(!ReadBytes(m_iniPath, l_bytes))
		return {};
	const int l_openKeys = Scan(l_bytes).openKeys;
	WipeString(l_bytes);
	if(l_openKeys == 0)
		return {};
	// The keys are usable whether this step works or not.
	const MasterChange l_failed{ MasterResult::Ok, 0, l_openKeys };
	WriteLock l_write;
	LockForWriting(l_write, WriteTimeout, false);
	if(!l_write || GetMasterState() != MasterState::Unlocked)
		return l_failed;
	Secret l_dataKey;
	l_dataKey.CopyFrom(m_master->dataKey);
	const std::string l_item = m_master->item;
	const MasterChange l_change = RewriteKeys(Rewrite::Protect, l_dataKey, l_item, l_item, nullptr);
	return l_change.result == MasterResult::Ok ? l_change : l_failed;
}


/* ---- the four operations ---- */

// How long to wait for another mIRC, which may be rewriting a large file.
static constexpr DWORD RewriteTimeout = 5000;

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
	case CBlowIni::MasterState::Orphaned: return CBlowIni::MasterResult::Orphaned;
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
	{
		const auto l_lock = LockKeys();
		if(GetString(MASTER_ITEM) != l_item)
			return { MasterResult::Changed };
		m_master->dataKey.CopyFrom(l_dataKey);
		m_master->item = l_item;
		m_master->unlocked = true;
	}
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
	WriteLock l_write;
	LockForWriting(l_write, RewriteTimeout, false);
	if(!l_write)
		return { MasterResult::Busy };
	if(const MasterState l_state = GetMasterState(); l_state != MasterState::Off)
	{
		return { l_state == MasterState::Damaged ? MasterResult::Damaged
			: l_state == MasterState::Orphaned ? MasterResult::Orphaned : MasterResult::WrongState };
	}
	return RewriteKeys(Rewrite::Set, l_dataKey, GetString(MASTER_ITEM), l_item, &a_password);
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
	WriteLock l_write;
	LockForWriting(l_write, RewriteTimeout, false);
	if(!l_write)
		return { MasterResult::Busy };
	if(GetString(MASTER_ITEM) != l_oldItem)
		return { MasterResult::Changed };
	const MasterChange l_change = RewriteKeys(Rewrite::Change, l_dataKey, l_oldItem, l_newItem, &a_new);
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
	WriteLock l_write;
	LockForWriting(l_write, RewriteTimeout, false);
	if(!l_write)
		return { MasterResult::Busy };
	if(GetString(MASTER_ITEM) != l_item)
		return { MasterResult::Changed };
	return RewriteKeys(Rewrite::Remove, l_dataKey, l_item, {}, nullptr);
}
