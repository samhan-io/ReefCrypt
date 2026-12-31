# Upgrading

!!! danger "Versions before 1.2.1"
    A server could make ReefCrypt send your messages in plain text. Update if you use an older
    version or FiSH 10. See
    [Known issues](../troubleshooting/known-issues.md#before-121-a-server-could-turn-off-the-encryption).

## Check for a new version

With ReefCrypt 1.2.1 or later, right-click in mIRC and choose **ReefCrypt > Check for a new version**, or type
`/FiSH.checkupdate`. ReefCrypt shows the installed version, the latest stable version and the
download link. It does not download or install anything.

ReefCrypt never checks on its own. When you ask, mIRC contacts `api.github.com` directly, so
GitHub sees your IP address. No key, nick or channel is sent.

## From FiSH 10 or an older ReefCrypt

ReefCrypt is designed as a drop-in replacement:

- The DLL file names are the same (`fish_10.dll` and `fish_inject.dll`).
- The script name (`fish_10.mrc`), the `/FiSH.*` commands and `/keyx` are the same.
- Your `blow.ini` profiles keep working.
- ECB, CBC and the AEAD format keep working. Keys you already use do not change.

!!! tip "Back up first"
    Copy `blow.ini` somewhere safe before you upgrade.

### With the installer

Run the new installer. It keeps your `blow.ini`, saves any existing `fish_10.mrc` as
`fish_10.mrc.bak`, and replaces the DLLs. It also removes the old `libcrypto-1_1.dll` and
`libssl-1_1.dll` files from the mIRC folder. See [Installation](installation.md).

### Manually

Shut down mIRC and overwrite the DLLs and `fish_10.mrc` with the files from the new ZIP.
Keep your `blow.ini`. See [Manual installation](manual-installation.md).

### Things to check after upgrading

- If you have ECB keys between 57 and 72 bytes, set `enforce_max_key_length=0` in
  `blow.ini`. See [Keys and modes](../usage/keys-and-modes.md).
- If your `mark_encrypted` uses a non-ANSI character such as the default middot, read the
  [Known issues](../troubleshooting/known-issues.md).
- Since 1.2.1, a message is not sent if the contact only has a key on another network. If you want
  plain text there, type `/FiSH.allowplain <target>` once. See
  [Multi-network keys](../usage/multi-network.md#the-same-name-on-two-networks).
- Since 1.2.1, a message to the new nick of a contact is not sent if the key could not be copied, also
  when NickTracker is off. See [Nick changes](../usage/nick-changes.md#if-the-key-was-not-copied).
- Since 1.2.1, ReefCrypt asks before a key exchange that somebody else starts replaces a key. See
  [DH1080 key exchange](../usage/key-exchange.md#when-you-already-have-a-key).
- Run `/fishdebug` to confirm that everything loaded.

### From 1.2 to 1.3

- Before you can share a channel key with a contact that you verified with 1.2, or accept one, compare
  the code once more and type `/FiSH.aeadverify <nick> confirm`. The contact has to do the same for
  you. Messages keep working without it. See [Share a channel key](../usage/sharing-keys.md).
- After a nick change, the new nick gets the AEAD key, but is not marked as verified.
- Notices to contacts with an AEAD key are encrypted, and AEAD channels encrypt their topics. Versions
  1.1 and 1.2 cannot read them. For notices, [`aead_notice=0`](../configuration/blow-ini.md) keeps the
  old behavior.
- On WebSocket connections, messages for a contact with a key are not sent. See
  [Known issues](../troubleshooting/known-issues.md).

### Going back to an older version

If you use a [master password](../usage/master-password.md), first remove it with
`/FiSH.masterpassword remove`. Older versions cannot use protected keys, and versions 1.1.0 to 1.2.0 can then
send messages in plain text after a nick change. See
[Older versions](../usage/master-password.md#older-versions).

## Test a release candidate

A release candidate, such as `1.3.0-rc1`, is a version for testing. It is marked **Pre-release** on the
[releases page](https://github.com/samhan-io/ReefCrypt/releases). Use the version marked **Latest** if you only want to chat.

1. Close mIRC and copy `blow.ini` to a safe place.
2. Install the release candidate over your version, as for any update.
3. Read [From 1.2 to 1.3](#from-12-to-13).
4. Report problems in `#reefcrypt` on EFnet or as an
   [issue](https://github.com/samhan-io/ReefCrypt/issues). Report security problems
   [in private](../security/reporting.md).

To go back, follow [Going back to an older version](#going-back-to-an-older-version).

## Verify your download

Every release includes a `SHA256SUMS.txt` file. Compare the SHA-256 hash of your download
with the matching line in that file.

```powershell
Get-FileHash .\ReefCrypt-1.1.2-win32.zip -Algorithm SHA256
```

Or, with `sha256sum` and the files in one folder:

```text
sha256sum -c SHA256SUMS.txt
```

!!! warning "The binaries are not signed"
    The files are not code-signed, so a matching hash is the only integrity check you get.
    Always download from the official
    [releases page](https://github.com/samhan-io/ReefCrypt/releases) over HTTPS.
    See the [Security model](../security/model.md).
