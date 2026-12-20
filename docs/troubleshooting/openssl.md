# OpenSSL and mIRC 7.83/7.85

mIRC has its own SSL support. ReefCrypt uses the external OpenSSL 3 DLLs for encryption and to
intercept TLS reads and writes. See the [mIRC SSL documentation](https://www.mirc.com/ssl.html).

ReefCrypt needs three OpenSSL 3.x runtime DLLs next to `mirc.exe`:

- `libssl-3.dll`
- `libcrypto-3.dll`
- `libcrypto-legacy.dll`

ReefCrypt reports missing or incompatible OpenSSL dependencies at startup.

## If ReefCrypt reports an OpenSSL error

1. Close mIRC.
2. Download the FireDaemon OpenSSL 3.5 LTS ZIP from the
   [FireDaemon downloads](https://kb.firedaemon.com/support/solutions/articles/4000121705).
3. **Back up** any existing copies of the files below.
4. Copy these files from the **same** ZIP to the folder that contains `mirc.exe`:

| ZIP path | Name alongside `mirc.exe` |
| --- | --- |
| `x86/bin/libcrypto-3.dll` | `libcrypto-3.dll` |
| `x86/bin/libssl-3.dll` | `libssl-3.dll` |
| `x86/lib/ossl-modules/legacy.dll` | `libcrypto-legacy.dll` |

5. Set `load=1` in the `[ssl]` section of `mirc.ini`.
6. Restart mIRC and run `/fishdebug`. Check that `SSL ready` is `$true` and `SSL mode` is `1`.
7. To check key storage, run `/FiSH.setkey #fish-test test-key` on a connected network, verify it
   with `/FiSH.showkey #fish-test`, then remove it with `/FiSH.removekey #fish-test`.

This setup was reported to work with mIRC 7.83 using OpenSSL 3.6.0, and with mIRC 7.85 using
OpenSSL 3.5.9. Reports:
[mIRC 7.83](https://github.com/flakes/mirc_fish_10/issues/80#issuecomment-3651525338),
[mIRC 7.85](https://github.com/flakes/mirc_fish_10/issues/80#issuecomment-6372411019).

!!! note
    The ReefCrypt releases are built with FireDaemon OpenSSL 3.5.9 (x86).
