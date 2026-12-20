# Installation

The installer is the easiest way to set up ReefCrypt.

## Steps

1. Open the [latest release page](https://github.com/samhan-io/ReefCrypt/releases/latest).
2. Download the installer. It is named like `ReefCrypt-setup-1.1.2.exe` (the number is the
   version).
3. Optionally, [verify the download](upgrading.md#verify-your-download).
4. Close mIRC. Start it at least once before the first installation, then close it again.
5. Run the installer and enter the folder that contains `mirc.exe`.
6. Start mIRC.

## What the installer does

- Detects whether mIRC runs in **portable mode**. In portable mode, setup leaves no traces
  outside the mIRC folder.
- Checks that the folder contains `mirc.exe` and a `mirc.ini`, and that mIRC is version
  7.73 or later.
- Copies the five DLLs next to `mirc.exe`: `fish_10.dll`, `fish_inject.dll`,
  `libssl-3.dll`, `libcrypto-3.dll` and `libcrypto-legacy.dll`.
- Copies `fish_10.mrc` to your mIRC settings folder. If a `fish_10.mrc` was already there,
  it is saved as `fish_10.mrc.bak` first.
- Copies `README.BLOWINI` (as `README.BLOWINI.txt`) and `blow.ini-EXAMPLE` to your mIRC
  settings folder.
- Creates `blow.ini` from the example file **only if you do not have one**. An existing
  `blow.ini` is never overwritten.
- Registers `fish_10.mrc` in mIRC's list of remote scripts.
- Sets `load=1` in the `[ssl]` section of `mirc.ini`.
- Removes the old `libcrypto-1_1.dll` and `libssl-1_1.dll` from the mIRC folder if present.
- Creates an uninstaller, unless mIRC is in portable mode.

The setup offers to launch mIRC when it finishes.

!!! tip "Where do the files go?"
    - Portable mIRC: everything goes into the folder of `mirc.exe`.
    - Installed mIRC: the DLLs go next to `mirc.exe`, and the script and `blow.ini` go into
      the mIRC settings folder (`%appdata%\mIRC`).

!!! warning "If the installer stops"
    - "mIRC has never been started": launch mIRC once, close it, and run the installer again.
    - "mIRC version ... is not supported": upgrade to mIRC 7.73 or later.
    - "mirc.exe could not be found": check the folder you entered.

!!! note "Upgrading from mIRC 6"
    If you upgraded from mIRC 6, unload the old `FiSH.mrc` file manually.

If you prefer not to use the installer, follow [Manual installation](manual-installation.md).
