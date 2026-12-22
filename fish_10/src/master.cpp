#include "master.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <vector>

// Not targetver.h: NormalizeString needs Windows Vista.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#pragma comment(lib, "Normaliz.lib")

namespace fish_master
{
namespace
{
constexpr std::string_view Base64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr std::string_view MasterContext = "ReefCrypt master v1 ";
constexpr std::string_view EntryInfo = "ReefCrypt master entry";
constexpr std::size_t SaltSize = 16;
constexpr std::size_t TagSize = 16;
constexpr std::size_t WrappedSize = 32 + TagSize;

using Salt = std::array<unsigned char, SaltSize>;
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Kdf = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
using KdfContext = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

struct ErrorQueueScope
{
	const bool marked = ERR_set_mark() == 1;

	~ErrorQueueScope()
	{
		// mIRC uses the same libcrypto and may have its own thread-local errors.
		if (marked)
			ERR_pop_to_mark();
		else
			ERR_clear_error();
	}
};

void WipeText(std::string& text)
{
	if (!text.empty())
		OPENSSL_cleanse(text.data(), text.size());
	text.clear();
}

#ifdef FISH_MASTER_TEST
int testArgon2Available = -1;
std::string testRandom;
#endif

bool RandomBytes(unsigned char* bytes, std::size_t size)
{
#ifdef FISH_MASTER_TEST
	if (testRandom.size() >= size)
	{
		std::copy_n(testRandom.begin(), size, bytes);
		testRandom.erase(0, size);
		return true;
	}
#endif
	return RAND_bytes(bytes, static_cast<int>(size)) == 1;
}

std::string Encode(const unsigned char* data, std::size_t size)
{
	std::string text;
	text.reserve((4 * size + 2) / 3);
	std::uint32_t bits = 0;
	unsigned count = 0;
	for (std::size_t i = 0; i < size; ++i)
	{
		bits = (bits << 8) | data[i];
		count += 8;
		while (count >= 6)
		{
			count -= 6;
			text += Base64url[(bits >> count) & 63];
		}
	}
	if (count != 0)
		text += Base64url[(bits << (6 - count)) & 63];
	return text;
}

bool Decode(std::string_view text, std::vector<unsigned char>& bytes)
{
	if (text.size() % 4 == 1)
		return false;
	std::vector<unsigned char> decoded;
	decoded.reserve(text.size() * 3 / 4);
	std::uint32_t bits = 0;
	unsigned count = 0;
	for (const char character : text)
	{
		const auto value = Base64url.find(character);
		if (value == std::string_view::npos)
			return false;
		bits = (bits << 6) | static_cast<std::uint32_t>(value);
		count += 6;
		if (count >= 8)
		{
			count -= 8;
			decoded.push_back(static_cast<unsigned char>(bits >> count));
		}
	}
	// Unused bits must be zero, so that every value has one spelling.
	if ((bits & ((std::uint32_t{1} << count) - 1)) != 0)
		return false;
	bytes = std::move(decoded);
	return true;
}

// Every key is used for one message only, so the nonce is zero.
bool SealBytes(const Secret& key, std::string_view aad, const unsigned char* plaintext, std::size_t size,
	std::vector<unsigned char>& sealed)
{
	const std::array<unsigned char, 12> nonce{};
	const CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	std::vector<unsigned char> output(size + TagSize);
	int length = 0, rest = 0;
	if (!context
		|| EVP_CipherInit_ex2(context.get(), EVP_chacha20_poly1305(), key.bytes.data(), nonce.data(), 1, nullptr) != 1
		|| EVP_CipherUpdate(context.get(), nullptr, &length, reinterpret_cast<const unsigned char*>(aad.data()), static_cast<int>(aad.size())) != 1
		|| EVP_CipherUpdate(context.get(), output.data(), &length, plaintext, static_cast<int>(size)) != 1
		|| EVP_CipherFinal_ex(context.get(), output.data() + length, &rest) != 1
		|| static_cast<std::size_t>(length + rest) != size
		|| EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(TagSize), output.data() + size) != 1)
		return false;
	sealed.insert(sealed.end(), output.begin(), output.end());
	return true;
}

// plaintext has room for size - TagSize bytes. It is wiped on failure.
bool OpenBytes(const Secret& key, std::string_view aad, const unsigned char* sealed, std::size_t size, unsigned char* plaintext)
{
	if (size < TagSize)
		return false;
	const std::size_t textSize = size - TagSize;
	const std::array<unsigned char, 12> nonce{};
	std::array<unsigned char, TagSize> tag;
	std::copy_n(sealed + textSize, TagSize, tag.begin());
	const CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
	int length = 0, rest = 0;
	const bool opened = context
		&& EVP_CipherInit_ex2(context.get(), EVP_chacha20_poly1305(), key.bytes.data(), nonce.data(), 0, nullptr) == 1
		&& EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(TagSize), tag.data()) == 1
		&& EVP_CipherUpdate(context.get(), nullptr, &length, reinterpret_cast<const unsigned char*>(aad.data()), static_cast<int>(aad.size())) == 1
		&& EVP_CipherUpdate(context.get(), plaintext, &length, sealed, static_cast<int>(textSize)) == 1
		&& EVP_CipherFinal_ex(context.get(), plaintext + length, &rest) == 1
		&& static_cast<std::size_t>(length + rest) == textSize;
	if (!opened)
		OPENSSL_cleanse(plaintext, textSize);
	return opened;
}

struct MasterItem
{
	int memory = 0, iterations = 0, lanes = 0;
	Salt salt{};
	std::vector<unsigned char> wrapped;
	std::string_view head; // Everything up to and including the salt.
};

bool ParseNumber(std::string_view text, int minimum, int maximum, int& value)
{
	if (text.empty() || text.size() > 6 || text.front() == '0' || text.find_first_not_of("0123456789") != std::string_view::npos)
		return false;
	int number = 0;
	for (const char digit : text)
		number = number * 10 + (digit - '0');
	if (number < minimum || number > maximum)
		return false;
	value = number;
	return true;
}

bool ParseMasterItem(std::string_view text, MasterItem& item)
{
	std::array<std::string_view, 6> fields;
	std::size_t start = 0, saltEnd = 0;
	for (std::size_t i = 0; i < fields.size(); ++i)
	{
		const auto comma = text.find(',', start);
		if ((comma == std::string_view::npos) != (i + 1 == fields.size()))
			return false;
		fields[i] = text.substr(start, comma - start);
		if (i == 4)
			saltEnd = comma;
		start = comma + 1;
	}
	std::vector<unsigned char> salt;
	if (fields[0] != "1" || !ParseNumber(fields[1], 8192, 262144, item.memory) || !ParseNumber(fields[2], 1, 10, item.iterations)
		|| !ParseNumber(fields[3], 1, 16, item.lanes) || !Decode(fields[4], salt) || salt.size() != SaltSize
		|| !Decode(fields[5], item.wrapped) || item.wrapped.size() != WrappedSize)
		return false;
	std::copy(salt.begin(), salt.end(), item.salt.begin());
	item.head = text.substr(0, saltEnd);
	return true;
}

bool DerivePasswordKey(const Password& password, const MasterItem& item, Secret& key)
{
	if (!Argon2Available())
		return false;
	const Kdf kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr), EVP_KDF_free);
	const KdfContext context(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr, EVP_KDF_CTX_free);
	if (!context)
		return false;
	const auto text = password.View();
	int memory = item.memory, iterations = item.iterations, lanes = item.lanes, version = 0x13;
	// The names are literals: headers before OpenSSL 3.2 do not define all of them. One thread
	// computes the lanes in turn, which gives the same result.
	const OSSL_PARAM params[] = {
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, const_cast<char*>(text.data()), text.size()),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<unsigned char*>(item.salt.data()), item.salt.size()),
		OSSL_PARAM_construct_int("memcost", &memory),
		OSSL_PARAM_construct_int("iter", &iterations),
		OSSL_PARAM_construct_int("lanes", &lanes),
		OSSL_PARAM_construct_int("version", &version),
		OSSL_PARAM_construct_end()
	};
	return EVP_KDF_derive(context.get(), key.bytes.data(), key.bytes.size(), params) == 1;
}

bool DeriveEntryKey(const Secret& dataKey, const unsigned char* salt, Secret& key)
{
	const Kdf kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
	const KdfContext context(kdf ? EVP_KDF_CTX_new(kdf.get()) : nullptr, EVP_KDF_CTX_free);
	if (!context)
		return false;
	char digest[] = "SHA256";
	int mode = EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
	const OSSL_PARAM params[] = {
		OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
		OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<unsigned char*>(dataKey.bytes.data()), dataKey.bytes.size()),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<unsigned char*>(salt), SaltSize),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, const_cast<char*>(EntryInfo.data()), EntryInfo.size()),
		OSSL_PARAM_construct_end()
	};
	return EVP_KDF_derive(context.get(), key.bytes.data(), key.bytes.size(), params) == 1;
}

std::string EntryContext(Item item)
{
	return std::string(SealedPrefix) + (item == Item::Key ? "key" : "aead_key");
}
}

void Secret::Wipe()
{
	OPENSSL_cleanse(bytes.data(), bytes.size());
}

void Password::Wipe()
{
	OPENSSL_cleanse(m_text.data(), m_text.size());
	m_size = 0;
}

bool Password::operator==(const Password& other) const
{
	return m_size == other.m_size && CRYPTO_memcmp(m_text.data(), other.m_text.data(), m_size) == 0;
}

Password::Error Password::Assign(const wchar_t* text, std::size_t size, bool checkLength)
{
	Wipe();
	if (size == 0)
		return Error::TooShort;
	if (size > MaxPasswordLength * 4)
		return Error::TooLong;

	// NFC, so that the same characters typed on another keyboard give the same password.
	std::vector<wchar_t> composed(size * 3 + 16);
	const int length = ::NormalizeString(NormalizationC, text, static_cast<int>(size), composed.data(), static_cast<int>(composed.size()));
	Error error = Error::Invalid;
	if (length > 0)
	{
		const auto characters = static_cast<std::size_t>(std::count_if(composed.begin(), composed.begin() + length,
			[](wchar_t c) { return c < 0xDC00 || c > 0xDFFF; }));
		if (characters > MaxPasswordLength)
			error = Error::TooLong;
		else if (checkLength && characters < MinPasswordLength)
			error = Error::TooShort;
		else if (const int bytes = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, composed.data(), length, m_text.data(),
			static_cast<int>(m_text.size()), nullptr, nullptr); bytes > 0)
		{
			m_size = static_cast<std::size_t>(bytes);
			error = Error::None;
		}
	}
	OPENSSL_cleanse(composed.data(), composed.size() * sizeof(wchar_t));
	if (error != Error::None)
		Wipe();
	return error;
}

bool Argon2Available()
{
#ifdef FISH_MASTER_TEST
	if (testArgon2Available >= 0)
		return testArgon2Available == 1;
#endif
	// mIRC may have loaded any 3.x library, so ask for the algorithm and not for the version.
	static const bool available = [] {
		const ErrorQueueScope errors;
		EVP_KDF* const kdf = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
		EVP_KDF_free(kdf);
		return kdf != nullptr;
	}();
	return available;
}

bool GenerateDataKey(Secret& dataKey)
{
	const ErrorQueueScope errors;
	return RandomBytes(dataKey.bytes.data(), dataKey.bytes.size());
}

bool ValidMasterItem(std::string_view text)
{
	MasterItem item;
	return ParseMasterItem(text, item);
}

bool CreateMasterItem(const Password& password, const Secret& dataKey, std::string& text)
{
	const ErrorQueueScope errors;
	MasterItem item;
	item.memory = 65536;
	item.iterations = 3;
	item.lanes = 4;
	if (password.View().empty() || !RandomBytes(item.salt.data(), item.salt.size()))
		return false;
	Secret key;
	if (!DerivePasswordKey(password, item, key))
		return false;
	std::string head = "1," + std::to_string(item.memory) + "," + std::to_string(item.iterations) + ","
		+ std::to_string(item.lanes) + "," + Encode(item.salt.data(), item.salt.size());
	std::vector<unsigned char> wrapped;
	if (!SealBytes(key, std::string(MasterContext) + head, dataKey.bytes.data(), dataKey.bytes.size(), wrapped))
		return false;
	text = head + "," + Encode(wrapped.data(), wrapped.size());
	return true;
}

OpenResult OpenMasterItem(const Password& password, std::string_view text, Secret& dataKey)
{
	const ErrorQueueScope errors;
	MasterItem item;
	if (!ParseMasterItem(text, item))
		return OpenResult::Damaged;
	if (password.View().empty())
		return OpenResult::WrongPassword;
	Secret key;
	if (!DerivePasswordKey(password, item, key))
		return OpenResult::Failed;
	Secret opened;
	if (!OpenBytes(key, std::string(MasterContext) + std::string(item.head), item.wrapped.data(), item.wrapped.size(), opened.bytes.data()))
		return OpenResult::WrongPassword;
	dataKey.CopyFrom(opened);
	return OpenResult::Ok;
}

bool HasSealedForm(std::string_view value)
{
	std::vector<unsigned char> bytes;
	return IsSealed(value) && Decode(value.substr(SealedPrefix.size()), bytes) && bytes.size() > SaltSize + TagSize;
}

bool SealValue(const Secret& dataKey, Item item, std::string_view plaintext, std::string& value)
{
	const ErrorQueueScope errors;
	if (plaintext.empty() || plaintext.size() > MaxSealedPlaintext)
		return false;
	std::vector<unsigned char> bytes(SaltSize);
	Secret key;
	if (!RandomBytes(bytes.data(), SaltSize) || !DeriveEntryKey(dataKey, bytes.data(), key)
		|| !SealBytes(key, EntryContext(item), reinterpret_cast<const unsigned char*>(plaintext.data()), plaintext.size(), bytes))
		return false;
	std::string sealed = std::string(SealedPrefix) + Encode(bytes.data(), bytes.size());
	// Never hand out a value that cannot be opened again.
	std::string check;
	const bool same = OpenValue(dataKey, item, sealed, check) && check == plaintext;
	WipeText(check);
	if (same)
		value = std::move(sealed);
	return same;
}

bool OpenValue(const Secret& dataKey, Item item, std::string_view value, std::string& plaintext)
{
	const ErrorQueueScope errors;
	std::vector<unsigned char> bytes;
	if (!IsSealed(value) || !Decode(value.substr(SealedPrefix.size()), bytes) || bytes.size() <= SaltSize + TagSize)
		return false;
	Secret key;
	std::string opened(bytes.size() - SaltSize - TagSize, '\0');
	if (!DeriveEntryKey(dataKey, bytes.data(), key)
		|| !OpenBytes(key, EntryContext(item), bytes.data() + SaltSize, bytes.size() - SaltSize, reinterpret_cast<unsigned char*>(opened.data())))
		return false;
	WipeText(plaintext);
	plaintext.swap(opened);
	return true;
}

#ifdef FISH_MASTER_TEST
namespace test
{
void SetArgon2Available(int available)
{
	testArgon2Available = available;
}

void QueueRandom(std::string bytes)
{
	testRandom = std::move(bytes);
}
}
#endif
}
