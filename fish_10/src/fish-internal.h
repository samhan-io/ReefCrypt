#include "targetver.h"
#include <windows.h>
#include <string>
#include <string_view>
#include <memory>
#include <map>
#include <mutex>
#include <set>
#include <vector>

namespace fish_master
{
struct Secret;
class Password;
enum class Item;
}

class CBlowIni
{
protected:
	// The data key while unlocked, and what is known about the file. See blowini_master.cpp.
	struct Master;
	std::shared_ptr<Master> m_master;

	std::wstring m_iniPath;
	std::string m_iniBlowKey;
	bool m_noLegacy;

	std::string GetBlowKey(const std::string& a_name, bool& ar_cbc, bool& ar_keyUnreadable) const;
	std::string FindBlowKey(const std::string& a_network, const std::string& a_contact,
		bool& ar_cbc, std::string& ar_alias, bool& ar_keyUnreadable) const;
	std::string ResolveBlowKey(const std::string& a_network, const std::string& a_contact,
		bool& ar_cbc, bool& ar_aliasBroken, bool& ar_keyUnreadable) const;
	bool DeleteBlowKey(const std::string& a_name) const;
	bool WriteBlowKey(const std::string& a_name, const std::string& a_value, bool a_enforceMaxLength = true) const;
	bool GetSectionBool(const std::string& a_name, const wchar_t* a_key, bool a_default) const;
	std::wstring GetSectionValue(const std::string& a_name, const wchar_t* a_key) const;
	// Empty and true if the item does not exist. False if the file could not be read, for example
	// because another program is writing to it.
	bool ReadSectionValue(const std::string& a_name, const wchar_t* a_key, std::wstring& ar_value) const;
	bool SetSectionValue(const std::string& a_name, const wchar_t* a_key, const wchar_t* a_value) const;

	static std::string FixContactName(const std::string& a_name);

	/* section names */
	enum class NamesResult { Ok, Missing, Unreadable, Incomplete };
	NamesResult ReadSectionNames(std::vector<std::wstring>& ar_names, DWORD a_maxSize) const;
	// True as well if the file cannot be read.
	bool HasItem(const wchar_t* a_section, const wchar_t* a_item) const;
	bool SectionHasKey(const std::string& a_name) const;
	bool IsKeySection(const std::string& a_name) const;
	bool StoreBlowKeyValue(const std::string& a_name, const std::string& a_value, bool a_cbc) const;

	/* master password, see blowini_master.cpp */
	// For reading the state together with a key. Never call LockForWriting while holding only this.
	std::unique_lock<std::recursive_mutex> LockKeys() const;
	// Replaces a stored value with the key in it. ar_wrapped is false for a plain-text key.
	bool ReadStoredKey(fish_master::Item a_item, std::string& ar_value, bool& ar_wrapped) const;
	bool DecodeStoredKey(const fish_master::Secret* a_dataKey, fish_master::Item a_item, std::string& ar_value, bool& ar_wrapped) const;
	bool EffectiveKey(const fish_master::Secret* a_dataKey, fish_master::Item a_item, bool a_cbcItem,
		std::string& ar_value, bool& ar_cbc) const;
	// The value to store for a key: sealed with a master password, otherwise wrapped as before.
	// Fails while the keys are locked.
	bool WrapKey(fish_master::Item a_item, const std::string& a_key, std::string& ar_value) const;
	enum class Rewrite { Set, Protect, Change, Remove };
	void ResetMaster();
	std::wstring RealPath() const;
	HANDLE AcquireFileMutex(DWORD a_timeout) const;
	void RemoveLeftoverCopies() const;
	std::vector<std::wstring> StoredNames(const std::string& a_contact) const;
public:
	CBlowIni(std::wstring a_iniPath = L"");
	void SetIniPath(std::wstring a_iniPath);

	// Held from the check of the state to the end of a write, never while waiting for the user. It
	// keeps other copies of mIRC that use the same blow.ini from writing (a named mutex, taken first),
	// and other threads from reading keys. The state is read from the file again. Can be nested.
	class WriteLock
	{
	public:
		WriteLock() = default;
		~WriteLock();
		WriteLock(const WriteLock&) = delete;
		WriteLock& operator=(const WriteLock&) = delete;
		explicit operator bool() const { return m_master != nullptr; }
	private:
		friend class CBlowIni;
		std::shared_ptr<Master> m_master;
		std::unique_lock<std::recursive_mutex> m_keys;
		HANDLE m_file = nullptr;
	};
	static constexpr DWORD WriteTimeout = 3000;
	// Fails after the time limit. Nothing may be written then. a_report: tell the user.
	void LockForWriting(WriteLock& ar_lock, DWORD a_timeout = WriteTimeout, bool a_report = true) const;
	static inline void (*OnWriteBlocked)() = nullptr;

	/* general purpose INI tools */
	std::wstring GetStringW(const wchar_t* a_key, const wchar_t* a_default = nullptr) const;
	std::string GetString(const wchar_t* a_key, const wchar_t* a_default = nullptr) const;
	bool GetBool(const wchar_t* a_key, bool a_default) const;
	int GetInt(const wchar_t* a_key, int a_default = 0) const;
	bool SetInt(const wchar_t* a_key, int a_value) const;
	// Writes the text as given, quotes included. Fails if it cannot be stored without loss.
	bool SetString(const std::string& a_key, const std::string& a_value) const;
	
	bool NoLegacy() const { return m_noLegacy; }
	bool IsWritable() const;
	size_t MaxKeyLength(bool a_cbc) const;

	/* master password */
	// Damaged: the master item is damaged, or the file cannot be read. Unavailable: a master password
	// is set, but OpenSSL has no Argon2id. Orphaned: protected keys exist, but no master item. Only
	// those keys cannot be used then.
	enum class MasterState { Off, Locked, Unlocked, Damaged, Unavailable, Orphaned };
	MasterState GetMasterState() const;
	// True in every state in which no stored key can be used.
	bool IsLocked() const;
	// Keys are never written while the file is locked or orphaned: they would be stored without the
	// protection that the file had.
	bool CanStoreKeys() const;
	// True if nothing may be sent to this contact, whatever the settings: it has a key that cannot be
	// used because of the state of the file. With an empty network, any network counts.
	bool IsKeyLocked(const std::string& a_network, const std::string& a_contact) const;
	enum class MasterResult { Ok, WrongPassword, WrongState, Damaged, NoArgon2, Failed, File, Changed, Unreadable, Busy, Orphaned };
	struct MasterChange
	{
		MasterResult result = MasterResult::Ok;
		// Keys that were stored without the master password and are protected now.
		int protectedKeys = 0;
		// Keys that stay stored without it because they could not be read.
		int openKeys = 0;
	};
	MasterChange UnlockMaster(const fish_master::Password& a_password) const;
	MasterChange SetMaster(const fish_master::Password& a_password) const;
	MasterChange ChangeMaster(const fish_master::Password& a_old, const fish_master::Password& a_new) const;
	MasterChange RemoveMaster(const fish_master::Password& a_password) const;
	void LockMaster() const;
	// Whether a contact has a key, readable or not. Needs no password. With an empty network,
	// any network counts. True as well when this cannot be determined.
	bool HasStoredKey(const std::string& a_network, const std::string& a_contact) const;
	// The kinds of keys: "none", "legacy", "aead", "both" or "unknown". See also GetKeyState.
	std::string KeyState(const std::string& a_network, const std::string& a_contact) const;

	/* blow.ini-specific methods */
	enum class AliasWriteResult { Ok, NoKey, Error };
	AliasWriteResult WriteBlowAlias(const std::string& a_network, const std::string& a_target,
		const std::string& a_source, bool a_trackNick) const;
	// A "+OK " key that fails to decrypt (e.g. malformed value) sets ar_keyUnreadable so it is not
	// treated as an unkeyed contact. A wrong ini password is NOT detected: Blowfish ECB has no
	// integrity check, so such a key decrypts to garbage and is returned as if valid.
	// ar_aliasBroken: the contact has a legacy Alias= entry that resolves to no key.
	std::string GetBlowKey(const std::string& a_network, const std::string& a_contact,
		bool& ar_cbc, bool* ar_keyUnreadable = nullptr, bool* ar_aliasBroken = nullptr) const;
	bool DeleteBlowKey(const std::string& a_network, const std::string& a_contact) const;
	bool WriteBlowKey(const std::string& a_network, const std::string& a_contact, const std::string& a_value) const;
	// The section [network:contact] itself has a key or an alias.
	bool HasNetworkKey(const std::string& a_network, const std::string& a_contact) const;
	// What a new key would replace: "none", "other" (only another network or a similar spelling has
	// a key), or "<cbc|ecb|locked|unreadable> <stored contact> <network|global|both>". Without no_legacy=1,
	// a new key also replaces the global one, which is used on every network without its own key.
	// Needs no password, and is never "none" if the file cannot be read.
	std::string GetKeyState(const std::string& a_network, const std::string& a_contact) const;
	// Any section has a key for this contact, whatever the network, with the similar spellings of
	// HasAeadKeyForTarget. a_topics: only sections with encrypt_topic=1.
	bool HasBlowKeyForTarget(const std::string& a_contact, bool a_topics = false) const;
	// The address of the server on which the user allowed plain text for a contact that has a key on
	// another network. The address is part of it because servers choose their network name themselves.
	std::string GetPlainTextServer(const std::string& a_network, const std::string& a_contact) const;
	bool SetPlainTextServer(const std::string& a_network, const std::string& a_contact, const std::string& a_server) const;
	std::string GetAeadKey(const std::string& a_network, const std::string& a_contact) const;
	bool HasAeadKeyForTarget(const std::string& a_contact) const;
	// False if a key for this contact would be stored under another name, because the file cannot hold
	// this one.
	bool KeepsName(const std::string& a_network, const std::string& a_contact) const;
	// Copies the AEAD key of a contact as it is stored, without its verified mark, for a nick
	// change while the keys are locked. An existing key is never replaced.
	AliasWriteResult CopyStoredAeadKey(const std::string& a_network, const std::string& a_target, const std::string& a_source) const;
	// Writing or removing a key also clears its verified mark.
	bool SetAeadKey(const std::string& a_network, const std::string& a_contact, const std::string& a_hex) const;
	// The aead_verified fingerprint of a contact ("" when none). An empty tag removes it.
	// a_forNick: aead_verified_nick, which shows that the user confirmed the key for exactly this nick.
	std::string GetAeadVerified(const std::string& a_network, const std::string& a_contact, bool a_forNick = false) const;
	bool SetAeadVerified(const std::string& a_network, const std::string& a_contact, const std::string& a_tag, bool a_forNick = false) const;
	// One line per contact that has a key, for display: "<network> <contact> <mode> <aead> <alias>".
	// network is "*" for a section without one ("?" for an empty one); mode is ECB, CBC, unreadable,
	// locked, broken (an Alias= without a key) or "-"; aead is verified, unverified, unreadable, locked
	// or "-"; alias is the Alias= contact or "-". Never holds key material and only reads blow.ini.
	// ar_ok is false when an existing blow.ini cannot be read.
	std::vector<std::string> ListKeys(bool (*a_verifiedTag)(std::string_view, std::string&), bool& ar_ok) const;
	bool GetSectionBool(const std::string& a_network, const std::string& a_contact, const wchar_t* a_key, bool a_default) const;
	bool SetSectionBool(const std::string& a_network, const std::string& a_contact, const wchar_t* a_key, bool a_value) const;

protected:
	void RemoveMarks(const std::string& a_section) const;
	AliasWriteResult CopyStoredBlowKey(const std::string& a_network, const std::string& a_target, const std::string& a_source) const;
	// Needs a WriteLock. a_oldItem is the master item that the file has now.
	MasterChange RewriteKeys(Rewrite a_kind, const fish_master::Secret& a_dataKey, const std::string& a_oldItem,
		const std::string& a_masterItem, const fish_master::Password* a_password) const;
	MasterChange ProtectOpenKeys() const;
};

typedef std::vector<std::string> string_vector;

/* from util.cpp */
// Overwrites the part of the stack that finished functions have used.
void WipeStack();
std::string UnicodeToCp(UINT a_codePage, const std::wstring& a_wstr);
std::wstring UnicodeFromCp(UINT a_codePage, const std::string& a_str);
void StrTrimRight(std::string& a_str);
std::string HttpDownloadTextFile(const std::wstring& a_url);
std::string Base64_Encode(const std::string& a_input);
std::string Base64_Decode(const std::string& a_input);
bool HasCBCPrefix(std::string& a_key, bool a_strip = false);
void remove_bad_chars(std::string &str);
const string_vector SplitString(const std::string& a_in, const char *a_delimiter, size_t a_limit = 0);
std::string SimpleMIRCParser(const std::string& a_str);
bool Utf8Validate(const char* a_str);

/* from blowfish.cpp */
bool blowfish_encrypt(const std::string& a_in, std::string& ar_out, const std::string& a_key);
int blowfish_decrypt(const std::string& ain, std::string &out, const std::string &key);

/* from dh1080.cpp */
bool DH1080_Generate(std::string& ar_priv, std::string& ar_pub);
std::string DH1080_Compute(const std::string& a_priv, const std::string& a_pub);

/* from blowfish_cbc.cpp */
int blowfish_decrypt_cbc(const std::string& a_in, std::string &ar_out, const std::string &a_key);
void blowfish_encrypt_cbc(const std::string& a_in, std::string &ar_out, const std::string &a_key);

/* for fish-main.cpp */
#define blowfish_encrypt_auto(CBC, A, B, C) if(CBC) blowfish_encrypt_cbc(A, B, C); else blowfish_encrypt(A, B, C)
#define blowfish_decrypt_auto(CBC, A, B, C) ((CBC) ? blowfish_decrypt_cbc(A, B, C) : blowfish_decrypt(A, B, C))
