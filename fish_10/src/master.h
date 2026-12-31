#pragma once

// Master password for blow.ini, see docs/design/reefcrypt-1.3.md. This module only holds the
// cryptography and the two text formats. It has no file, window or mIRC dependency.
//
//   master item   1,<m>,<t>,<p>,<salt>,<wrapped data key>
//   stored key    +MP1 <entry salt || ciphertext || tag>

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

namespace fish_master
{
// 32 secret bytes, wiped when they go out of scope.
struct Secret
{
	std::array<unsigned char, 32> bytes{};

	Secret() = default;
	~Secret() { Wipe(); }
	Secret(const Secret&) = delete;
	Secret& operator=(const Secret&) = delete;
	void Wipe();
	void CopyFrom(const Secret& other) { bytes = other.bytes; }
};

inline constexpr std::size_t MinPasswordLength = 8;
inline constexpr std::size_t MaxPasswordLength = 256;

// A password as UTF-8 in Unicode NFC. Never reallocated, so no copy of it stays in memory.
class Password
{
public:
	enum class Error { None, TooShort, TooLong, Invalid };

	Password() = default;
	~Password() { Wipe(); }
	Password(const Password&) = delete;
	Password& operator=(const Password&) = delete;

	// Lengths count Unicode characters. Without checkLength, only an empty text is too short,
	// so that every password that could ever be set can also be typed.
	Error Assign(const wchar_t* text, std::size_t size, bool checkLength);
	bool operator==(const Password& other) const;
	std::string_view View() const { return { m_text.data(), m_size }; }
	void Wipe();

private:
	std::array<char, MaxPasswordLength * 4> m_text{};
	std::size_t m_size = 0;
};

// True if the OpenSSL library in this process has Argon2id (3.2 or later). Tested once.
bool Argon2Available();

bool GenerateDataKey(Secret& dataKey);

// True if the text has the exact form of a master item, with accepted parameters.
bool ValidMasterItem(std::string_view item);
// Wraps the data key with a new salt.
bool CreateMasterItem(const Password& password, const Secret& dataKey, std::string& item);

enum class OpenResult { Ok, WrongPassword, Damaged, Failed };
// A changed master item is reported as WrongPassword as well: the two cannot be told apart.
// Failed: Argon2id could not run, for example because its memory was not available.
OpenResult OpenMasterItem(const Password& password, std::string_view item, Secret& dataKey);

// The kind is authenticated, so a value moved to the other item does not open.
enum class Item { Key, AeadKey };

inline constexpr std::string_view SealedPrefix = "+MP1 ";
inline bool IsSealed(std::string_view value) { return value.starts_with(SealedPrefix); }
// Also checks that the rest can be a sealed value.
bool HasSealedForm(std::string_view value);

// blow.ini values are read into 4096 characters. Longer keys are not sealed.
inline constexpr std::size_t MaxSealedPlaintext = 2048;
bool SealValue(const Secret& dataKey, Item item, std::string_view plaintext, std::string& value);
bool OpenValue(const Secret& dataKey, Item item, std::string_view value, std::string& plaintext);

#ifdef FISH_MASTER_TEST
namespace test
{
// 1 or 0 replaces the result of the Argon2id check, -1 restores it.
void SetArgon2Available(int available);
// The next random values of this process, for the vectors.
void QueueRandom(std::string bytes);
}
#endif
}
