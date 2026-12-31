# Diagnostics

## `/fishdebug`

```text
/fishdebug
```

prints a lot of useful information in the status window. To also copy it to the clipboard, so
you can paste it into a bug report:

```text
/fishdebug copy
```

In the menu, use *ReefCrypt > Show diagnostics* and *Copy diagnostics*.

## What it shows

- The mIRC version, Windows version, folders, `mirc.exe` and `mirc.ini` paths, and whether
  mIRC is portable.
- Whether ReefCrypt has initialised (`Startup initialized`).
- The path to `blow.ini` and whether it exists.
- The paths of `fish_10.dll` and `fish_inject.dll` and whether they exist.
- The MD5 sums of `fish_10.dll`, `fish_inject.dll` and `fish_10.mrc`.
- SSL status: `SSL ready`, `SSL mode` and `SSL version`.
- The current connection status and network.
- The ReefCrypt version.
- Sockets and active networks known to ReefCrypt.
- The state of the [master password](../usage/master-password.md), and whether Argon2id is
  available. While the keys are locked, the self-test below is not run.
- A self-test: ReefCrypt writes a temporary key to `blow.ini`, reads it back, deletes it, and
  reports `Test result passed` or `FAILED`.

!!! tip "What good output looks like"
    `Startup initialized` is `yes`, `SSL ready` is `$true`, `SSL mode` is `1`, and
    `Test result` is `passed`.

## Check key storage by hand

```text
/FiSH.setkey #fish-test test-key
/FiSH.showkey #fish-test
/FiSH.removekey #fish-test
```

Run these on a connected network. They store, show and remove a test key.

## Before you report a bug

Include the output of `/fishdebug copy`, your mIRC version, and the exact message you see. Do
**not** include your keys or your `blow.ini`.
