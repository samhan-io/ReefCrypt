# Building from source

ReefCrypt builds for **Win32** only. The instructions below match
[BUILD.md](https://github.com/samhan-io/ReefCrypt/blob/master/BUILD.md).

## Requirements

- Visual Studio 2022 or Build Tools 2022 with the **Desktop development with C++** workload.
- A Windows 10 or 11 SDK.
- PowerShell 7.
- The `v143` toolset and the `Win32` platform (the solution uses these).

## Build

Run these commands from a Visual Studio Developer PowerShell at the repository root:

```powershell
git submodule update --init --recursive
pwsh -File .\scripts\bootstrap-openssl.ps1
msbuild .\mirc_fish_10.sln /m /p:Configuration=Release /p:Platform=Win32
```

1. The first command initialises the pinned
   [MinHook v1.3.4](https://github.com/TsudaKageyu/minhook/releases/tag/v1.3.4) submodule.
2. `bootstrap-openssl.ps1` downloads the pinned FireDaemon OpenSSL 3.5.9 x86 package, verifies its
   SHA-256 checksum **before** extracting it, copies the Win32 import libraries and runtime
   DLLs into `.\lib`, copies the legacy provider DLL expected by the release packaging, and
   copies the headers into `.\include`.
3. MSBuild builds `fish_10` and `fish_inject`. The MinHook source is compiled into
   `fish_inject.dll`.

The file properties of both DLLs show the version `0.0.0-dev`. Add `/p:ReefCryptVersion=1.2.3`
to set another one.

The build uses headers under `include\openssl` and the import libraries `lib\libcrypto.lib`
and `lib\libssl.lib`.

## Output

The `Release` folder contains:

- `fish_10.dll`
- `fish_inject.dll`
- `libcrypto-3.dll`
- `libssl-3.dll`
- `libcrypto-legacy.dll`

Use `Debug` or `RelWithDebInfo` instead of `Release` to build into a folder named for that
configuration. Building `fish_10` copies the three OpenSSL runtime DLLs into the output
folder.

## Try it

Copy the DLLs and `fish_10.mrc` next to a test mIRC, load the script as described in
[Manual installation](../getting-started/manual-installation.md), and run `/fishdebug`.
See [Diagnostics](../troubleshooting/diagnostics.md).

## How the pieces fit

`fish_inject.dll` intercepts the system calls and manages buffers. For complete lines, it
calls into `fish_10.dll`, which does the IRC parsing and the encryption. Key exchange and getting
the public IP are handled by `fish_10.mrc`, with the help of `fish_10.dll`.

## Calling the DLL from a script

Use `FiSH_GetKey10` with `<network> <contact> hex` to retrieve the active key bytes as hex. CBC
keys keep the `cbc:` prefix. Pass the result to `FiSH_EncryptMsg10` or `FiSH_DecryptMsg10` as
`hex_key <key> <message>`. This keeps spaces and byte values in the key intact across the mIRC
DLL interface. The first space after the key separates the arguments, and further spaces belong
to the message.

The `raw_bytes` format passes key bytes through as supplied. The legacy `decode_utf8` format
uses the Windows ANSI code page and rejects keys that cannot be converted without changing the
input.
