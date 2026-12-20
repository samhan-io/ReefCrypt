# Credits

- **flakes**, for [FiSH 10](https://github.com/flakes/mirc_fish_10), on which ReefCrypt is based.
  The name "FiSH 10" means "FiSH 2" in binary, and 2010 is the year it started.
- **RXD**, who wrote the original FiSH 1.30 add-on. The FiSH 10 script adapted RXD's `FiSH.mrc`
  with changes by flakes.
- [MinHook](https://github.com/TsudaKageyu/minhook) by TsudaKageyu, used for the in-memory
  patching.
- [OpenSSL](https://www.openssl.org/), used for Blowfish ECB, CBC, ChaCha20-Poly1305 and
  DH1080. Windows builds come from
  [FireDaemon](https://kb.firedaemon.com/support/solutions/articles/4000121705).
- Utility methods from [iNFekt](http://code.google.com/p/infekt/). Earlier releases also used
  code from [DirtIRC](https://dirtirc.sourceforge.net/) for Blowfish ECB. The current ECB
  implementation uses OpenSSL and preserves the FiSH wire format.
- Mircryption's CBC mode, as defined at
  [donationcoder.com](https://www.donationcoder.com/Software/Mouser/mircryption/extra_cbcinfo.php).

ReefCrypt's `fish_10.mrc` is derived from the FiSH 10 script and restructured for ReefCrypt.
It keeps the script file name, the `/FiSH.*` and `/keyx` commands, the existing `blow.ini`
profiles, and DH1080 key exchange with ECB and optional CBC negotiation.
