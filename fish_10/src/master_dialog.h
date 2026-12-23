#pragma once

// The only place where the master password is typed. See docs/design/reefcrypt-1.3.md.

#include "targetver.h"
#include <windows.h>
#include <string>

class CBlowIni;

namespace fish_master
{
enum class DialogMode { Unlock, Set, Change, Remove };

// Shows the dialog and does what it is for. The user can try again after a wrong password.
// Returns "ok <newly protected keys> <keys that stay open>", "cancelled" or "error <reason>".
// Never returns or stores anything the user typed.
std::string RunDialog(HWND owner, DialogMode mode, const CBlowIni& ini);

// For a forced unload: closes an open dialog and keeps this DLL in memory, so that RunDialog can return.
void CloseDialogForUnload();
}
