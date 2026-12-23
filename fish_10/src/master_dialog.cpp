#include "master_dialog.h"
#include "fish-internal.h"
#include "master.h"
#include "master_ids.h"

#include <array>
#include <atomic>

#include <openssl/crypto.h>
#include <openssl/rand.h>

namespace fish_master
{
namespace
{
constexpr const wchar_t* Words[] = {
#include "master_words.inc"
};
static_assert(std::size(Words) == 512);
// 7 words of 9 bits each.
constexpr std::size_t SuggestedWords = 7;
// More than a password may have, so that a pasted text that is too long is refused and not cut.
constexpr int FieldLimit = 1024;

std::atomic<bool> dialogOpen{false};
std::atomic<HWND> dialogWindow{nullptr};

struct DialogState
{
	DialogMode mode;
	const CBlowIni& ini;
	std::string result = "cancelled";
};

void OverwriteField(HWND dialog, int id)
{
	const HWND field = ::GetDlgItem(dialog, id);
	if (!field)
		return;
	// The control keeps its text in one buffer, so text of the same length replaces it there.
	const std::wstring blank(static_cast<std::size_t>(::GetWindowTextLengthW(field)), L' ');
	::SetWindowTextW(field, blank.c_str());
	::SetWindowTextW(field, L"");
	::SendMessageW(field, EM_EMPTYUNDOBUFFER, 0, 0);
}

void OverwriteFields(HWND dialog)
{
	for (const int id : {IDC_MASTER_PASSWORD, IDC_MASTER_NEW, IDC_MASTER_REPEAT, IDC_MASTER_SUGGESTION})
		OverwriteField(dialog, id);
}

Password::Error ReadField(HWND dialog, int id, bool checkLength, Password& password)
{
	std::array<wchar_t, FieldLimit + 2> text{};
	const UINT length = ::GetDlgItemTextW(dialog, id, text.data(), static_cast<int>(text.size()));
	const auto error = password.Assign(text.data(), length, checkLength);
	OPENSSL_cleanse(text.data(), sizeof(text));
	return error;
}

void ShowStatus(HWND dialog, const wchar_t* text, int field)
{
	::SetDlgItemTextW(dialog, IDC_MASTER_STATUS, text);
	if (field)
		::SendMessageW(dialog, WM_NEXTDLGCTL, reinterpret_cast<WPARAM>(::GetDlgItem(dialog, field)), TRUE);
}

void Suggest(HWND dialog)
{
	std::array<unsigned char, SuggestedWords * 2> random{};
	if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1)
	{
		ShowStatus(dialog, L"No random words are available.", 0);
		return;
	}
	std::array<wchar_t, 128> text{};
	for (std::size_t i = 0; i < SuggestedWords; ++i)
	{
		if (i)
			wcscat_s(text.data(), text.size(), L" ");
		wcscat_s(text.data(), text.size(), Words[(random[i * 2] | (random[i * 2 + 1] << 8)) & 511]);
	}
	::SetDlgItemTextW(dialog, IDC_MASTER_SUGGESTION, text.data());
	OPENSSL_cleanse(text.data(), sizeof(text));
	OPENSSL_cleanse(random.data(), random.size());
}

const char* Reason(CBlowIni::MasterResult result)
{
	switch (result)
	{
	case CBlowIni::MasterResult::WrongPassword: return "password";
	case CBlowIni::MasterResult::WrongState: return "state";
	case CBlowIni::MasterResult::Damaged: return "damaged";
	case CBlowIni::MasterResult::NoArgon2: return "argon2";
	case CBlowIni::MasterResult::File: return "file";
	case CBlowIni::MasterResult::Changed: return "changed";
	case CBlowIni::MasterResult::Unreadable: return "unreadable";
	case CBlowIni::MasterResult::Busy: return "inuse";
	case CBlowIni::MasterResult::Orphaned: return "orphaned";
	default: return "failed";
	}
}

bool ReadNewPassword(HWND dialog, Password& password)
{
	switch (ReadField(dialog, IDC_MASTER_NEW, true, password))
	{
	case Password::Error::TooShort:
		ShowStatus(dialog, L"The new password needs at least 8 characters.", IDC_MASTER_NEW);
		return false;
	case Password::Error::TooLong:
		ShowStatus(dialog, L"The new password can have at most 256 characters.", IDC_MASTER_NEW);
		return false;
	case Password::Error::Invalid:
		ShowStatus(dialog, L"The new password has invalid characters.", IDC_MASTER_NEW);
		return false;
	default:
		break;
	}
	Password repeated;
	if (ReadField(dialog, IDC_MASTER_REPEAT, false, repeated) != Password::Error::None || !(repeated == password))
	{
		OverwriteField(dialog, IDC_MASTER_REPEAT);
		ShowStatus(dialog, L"The two new passwords are not the same.", IDC_MASTER_REPEAT);
		return false;
	}
	if (::IsDlgButtonChecked(dialog, IDC_MASTER_UNDERSTOOD) != BST_CHECKED)
	{
		ShowStatus(dialog, L"Please confirm that a lost password cannot be recovered.", IDC_MASTER_UNDERSTOOD);
		return false;
	}
	return true;
}

void Confirm(HWND dialog, DialogState& state)
{
	Password password, replacement;
	const bool hasNew = state.mode == DialogMode::Set || state.mode == DialogMode::Change;
	if (hasNew && !ReadNewPassword(dialog, replacement))
		return;
	if (state.mode != DialogMode::Set && ReadField(dialog, IDC_MASTER_PASSWORD, false, password) == Password::Error::TooShort)
	{
		ShowStatus(dialog, L"Please type the master password.", IDC_MASTER_PASSWORD);
		return;
	}

	ShowStatus(dialog, L"Please wait...", 0);
	::UpdateWindow(dialog);
	const HCURSOR cursor = ::SetCursor(::LoadCursorW(nullptr, IDC_WAIT));
	CBlowIni::MasterChange change;
	switch (state.mode)
	{
	case DialogMode::Unlock: change = state.ini.UnlockMaster(password); break;
	case DialogMode::Set: change = state.ini.SetMaster(replacement); break;
	case DialogMode::Change: change = state.ini.ChangeMaster(password, replacement); break;
	case DialogMode::Remove: change = state.ini.RemoveMaster(password); break;
	}
	::SetCursor(cursor);

	if (change.result == CBlowIni::MasterResult::WrongPassword)
	{
		OverwriteField(dialog, IDC_MASTER_PASSWORD);
		ShowStatus(dialog, L"Wrong password.", IDC_MASTER_PASSWORD);
		return;
	}
	state.result = change.result == CBlowIni::MasterResult::Ok
		? "ok " + std::to_string(change.protectedKeys) + " " + std::to_string(change.openKeys)
		: std::string("error ") + Reason(change.result);
	OverwriteFields(dialog);
	::EndDialog(dialog, IDOK);
}

INT_PTR CALLBACK DialogProcedure(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam)
{
	auto* const state = reinterpret_cast<DialogState*>(::GetWindowLongPtrW(dialog, DWLP_USER));
	switch (message)
	{
	case WM_INITDIALOG:
	{
		::SetWindowLongPtrW(dialog, DWLP_USER, lParam);
		dialogWindow = dialog;
		for (const int id : {IDC_MASTER_PASSWORD, IDC_MASTER_NEW, IDC_MASTER_REPEAT})
			::SendDlgItemMessageW(dialog, id, EM_LIMITTEXT, FieldLimit, 0);
		if (reinterpret_cast<DialogState*>(lParam)->mode == DialogMode::Remove)
		{
			::SetDlgItemTextW(dialog, IDC_MASTER_TEXT, L"Type the master password to remove it. The keys in blow.ini are then stored as before, and anybody who can copy the file can use them.");
			::SetDlgItemTextW(dialog, IDOK, L"Remove");
		}
		::SetForegroundWindow(dialog);
		return TRUE;
	}
	case WM_COMMAND:
		if (!state)
			return FALSE;
		switch (LOWORD(wParam))
		{
		case IDOK:
			Confirm(dialog, *state);
			return TRUE;
		case IDCANCEL:
			OverwriteFields(dialog);
			::EndDialog(dialog, IDCANCEL);
			return TRUE;
		case IDC_MASTER_SUGGEST:
			Suggest(dialog);
			return TRUE;
		default:
			return FALSE;
		}
	default:
		return FALSE;
	}
}
}

std::string RunDialog(HWND owner, DialogMode mode, const CBlowIni& ini)
{
	const auto current = ini.GetMasterState();
	using State = CBlowIni::MasterState;
	if (current == State::Damaged)
		return "error damaged";
	if (current == State::Orphaned)
		return "error orphaned";
	if ((mode == DialogMode::Set) != (current == State::Off) || (mode == DialogMode::Unlock && current == State::Unlocked))
		return "error state";
	if (current == State::Unavailable || !Argon2Available())
		return "error argon2";
	if (dialogOpen.exchange(true))
		return "error busy";

	HMODULE module = nullptr;
	::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		reinterpret_cast<const wchar_t*>(&RunDialog), &module);
	DialogState state{mode, ini};
	const int id = mode == DialogMode::Set ? IDD_MASTER_SET : mode == DialogMode::Change ? IDD_MASTER_CHANGE : IDD_MASTER_ONE;
	if (::DialogBoxParamW(module, MAKEINTRESOURCEW(id), owner, DialogProcedure, reinterpret_cast<LPARAM>(&state)) <= 0)
		state.result = "error dialog";
	dialogWindow = nullptr;
	dialogOpen = false;
	return state.result;
}

void CloseDialogForUnload()
{
	if (!dialogOpen)
		return;
	// RunDialog still has to return, so the code must stay in memory until mIRC ends.
	HMODULE module = nullptr;
	::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
		reinterpret_cast<const wchar_t*>(&RunDialog), &module);
	if (const HWND dialog = dialogWindow)
		::PostMessageW(dialog, WM_COMMAND, IDCANCEL, 0);
}
}
