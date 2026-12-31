# Master password

ReefCrypt 1.3 can encrypt the keys in `blow.ini` with a password that only you know. It is
optional and off by default.

!!! danger "A forgotten password cannot be recovered"
    There is no hint, no back door and no reset. Without the password, the keys in `blow.ini`
    are lost and you have to set up new ones with every contact. Write the password down and
    keep it in a safe place, not on the same computer.

## What it protects

Without a master password, everybody who gets a copy of `blow.ini` can read your keys: another
user of the computer, a backup service, or somebody who finds the disk.

With a master password, the copy is useless without the password. It does **not** protect
against:

- a program that runs on your computer while mIRC is open, or that records what you type
- somebody who uses your mIRC while the keys are unlocked. `/FiSH.showkey` shows them.
- a weak password. Somebody with a copy of the file can try passwords for as long as they like.
- your chat logs, which mIRC stores as readable text

The names of your contacts and all settings stay readable in the file.

## Set the password

1. Type `/FiSH.masterpassword set`, or choose *ReefCrypt > Master password > Set a master
   password*.
2. Type the password twice in the window that opens. It needs 8 to 256 characters. **Suggest
   words** shows seven random words, which are easier to write down and hard to guess.
3. Tick *I understand that a lost password cannot be recovered* and press **Set password**.

ReefCrypt protects all stored keys at once. Afterwards, delete your older copies and backups of
`blow.ini`: the keys in them are still readable. Deleted files may be found on a disk later.

!!! warning "Type it only in the ReefCrypt window"
    Never type the password behind a command such as `/FiSH.unlock`. It would stay in the
    history of the mIRC window. ReefCrypt refuses it and tells you to choose another password.

With thousands of contacts, setting or removing the password takes some seconds, and mIRC does not
react during this time.

## Unlock and lock

After each start of mIRC, ReefCrypt asks for the password. mIRC keeps working while the window is
open. You can close it and unlock later with `/FiSH.unlock`. `/FiSH.lock` locks the keys again
without closing mIRC.

While the keys are locked:

| Situation | What happens |
| --- | --- |
| You write to a contact or channel that has a key: a message, action, notice or topic | **Nothing is sent**, also with the `+p ` prefix. A line in the window says so. |
| You write to somebody without a key, or to whom you [allowed plain text](multi-network.md#the-same-name-on-two-networks) | Sent as usual, in plain text. |
| An encrypted message or topic arrives | It stays encrypted and is marked `[LOCKED]`. In a conversation with an AEAD key, other text that only starts like an encrypted message gets the usual `[UNAUTHENTICATED]` mark. A message cannot be decrypted later. For a topic, unlock the keys and type `/topic #channel` to see it. |
| Setting, showing, sharing or removing a key, or a key exchange | Refused. Key exchanges and channel keys from others get no answer. |
| A contact changes nick | The key goes with the contact as usual. |

## Change or remove it

`/FiSH.masterpassword change` asks for the old and the new password. The old password still opens
**older copies** of `blow.ini`, and somebody who has such a copy and the old password can also open
newer ones. If somebody else may know your password, do this instead:

1. Remove the master password.
2. Set a new one.
3. Replace the keys with your contacts.

`/FiSH.masterpassword remove` stores the keys as before. ReefCrypt refuses this while a protected
key cannot be read, because that key would be lost. `/FiSH.listkeys` shows it: set it again or
remove it first.

## If you forgot the password

The keys are gone. To start again:

1. Close mIRC and make a copy of `blow.ini`, in case you remember the password.
2. In `blow.ini`, delete the line that starts with `master=` in the `[FiSH]` section, and every
   line that starts with `key=+MP1` or `aead_key=+MP1`. Your settings stay.
3. Start mIRC and set up new keys.

A backup made while you knew the password opens with that password.

## If somebody changes the file

ReefCrypt notices a protected key that was changed, and blocks messages to that contact. It does
**not** notice when somebody who can write to `blow.ini` swaps the protected keys of two contacts,
or puts back an older protected key. After a swap, a message to one contact is encrypted with the
key of the other, who could read it. Keep other people from writing to the file. If you suspect a
swap, compare the codes of `/FiSH.aeadverify` with your contacts again. Do not rely on the verified
mark: it is stored in the same file.

## Backups and other programs

- A copy of `blow.ini` contains everything that is needed, except the password. Make one after
  you set or changed the password.
- ReefCrypt writes a new file called `blow.ini.reefcrypt-….tmp`, checks it, and only then puts it in
  the place of `blow.ini`. If this fails, `blow.ini` stays as it was. If mIRC is interrupted, the next
  start deletes such a file, except when it has protected keys and `blow.ini` has no master password.
  You can delete it then, if the keys in `blow.ini` work.
- Several mIRC on the same computer can use the same `blow.ini`. Only one of them writes to it at a
  time. If another one takes too long, ReefCrypt says that nothing was changed: try again. This does
  not work between **computers**, nor when one mIRC uses the local path (`C:\...`) and another one a
  network path (`\\server\...`) to the same file. Close the other mIRC before you change the master
  password then, and also when an older version or an editor uses the file.
- A key that you add to `blow.ini` by hand is protected at the next unlock.

## If the `master=` line is lost

Without this line in the `[FiSH]` section, no password opens the protected keys. ReefCrypt lists the
contacts that are affected and sends nothing to them. Keys that are not protected still work, but no
new key can be saved. There are two ways out:

- **Restore the line** from a backup of `blow.ini` that you made after the password was last changed.
  The keys work again. Do not delete them before you have looked for a backup.
- **Remove the affected keys** with `/FiSH.removekey` and `/FiSH.removeaeadkey`, then set up new ones.

If the line is there but damaged, ReefCrypt blocks all contacts with a key until you restore it.

## Older versions

!!! warning "Remove the master password before you go back to an older version"
    Versions before 1.3 and FiSH 10 cannot read protected keys.

An older version leaves the protected keys in `blow.ini` as they are, but it cannot use them:

- It takes a protected Blowfish key for the text of a key, and encrypts with that wrong key.
  Nobody can read these messages.
- 1.1 and 1.2 block messages to contacts with an AEAD key. 1.0 and FiSH 10 do not know AEAD keys.
- After a **nick change**, 1.1 and 1.2 do not copy a protected AEAD key to the new nick. With 1.1.0 to
  1.2.0, messages to the new nick can then go out in plain text. 1.2.1 does not send them.
- Setting a new key or doing a key exchange replaces the protected key of that contact.

## Requirements

The password is processed with Argon2id, which needs OpenSSL 3.2 or later. ReefCrypt uses the
OpenSSL library that mIRC loaded. `/fishdebug` shows whether Argon2id is available. Without it, a
master password cannot be set, and a protected file stays locked. If this happens after you
replaced the OpenSSL files, put the ones of the ReefCrypt release back.
