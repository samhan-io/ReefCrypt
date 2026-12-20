# Requirements

| Requirement | Details |
| --- | --- |
| Operating system | Windows. The installer needs Windows 7 SP1 or later (version 6.1 SP1). |
| mIRC | mIRC 7.73 or later. |
| OpenSSL | Three OpenSSL 3.x DLLs next to `mirc.exe`: `libssl-3.dll`, `libcrypto-3.dll` and `libcrypto-legacy.dll`. The installer and the ZIP file include them. |
| mIRC SSL setting | `load=1` under `[ssl]` in `mirc.ini`. The installer sets it, and `fish_10.mrc` sets it on first start if it is missing. |

ReefCrypt reports missing or incompatible OpenSSL DLLs at startup.

!!! note "mIRC 7.83 and 7.85"
    If ReefCrypt reports an OpenSSL error with a recent mIRC, you may have to copy matching
    OpenSSL DLLs next to `mirc.exe`. See
    [OpenSSL and mIRC 7.83/7.85](../troubleshooting/openssl.md).

!!! note "The Win32 build"
    The release files are 32-bit (Win32) builds, and so are the OpenSSL DLLs they include
    (the x86 FireDaemon OpenSSL package).

## Other things you need

- A **writable** `blow.ini`. ReefCrypt tells you on startup if it is not.
- Connections must be made **after** ReefCrypt is loaded. See
  [Common problems](../troubleshooting/common-problems.md).
