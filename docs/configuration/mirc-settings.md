# mIRC settings

Some ReefCrypt settings live in mIRC rather than in `blow.ini`.

## `mirc.ini`: SSL loading

ReefCrypt hooks mIRC's OpenSSL, which mIRC loads only at startup when `[ssl]` has `load=1`:

```ini
[ssl]
load=1
```

The installer sets this. `fish_10.mrc` also sets it on first start if it is missing, and then
asks you to restart mIRC.

Check it with `/fishdebug`: `SSL ready` should be `$true` and `SSL mode` should be `1`.

## mIRC variables

These variables are set by the script or by the ReefCrypt menu. They hold either `On` or `Off`.

| Variable | Set by menu entry | Meaning |
| --- | --- | --- |
| `%NickTrack` | NickTracker | Copy keys to a contact's new nick. Set to `On` at start when it is not set yet. When it is off, messages to the new nick are [not sent](../usage/nick-changes.md#if-the-key-was-not-copied) until you decide. |
| `%autokeyx` | Auto-KeyXchange | Start a key exchange when a query opens with a nick that has no key. Off when not set. |
| `%autoset_localip` | Set local IP after connecting | After connecting, set mIRC's local IP to your public IP. |
| `%mark_outgoing` | Outgoing marker | Show a marker on your own messages in your window. |
| `%mark_style` | Outgoing marker > After / Before / Bold nickname | 1 = after the message, 2 = before it, 3 = bold nickname. |
| `%simple_menu` | Simple menu | Show the short [menu](../usage/commands.md#simple-menu). Off when not set. |
| `%blow_ini` | (script) | Path to the `blow.ini` that ReefCrypt uses. Print it with `//echo %blow_ini`. |
| `%FiSH_dll` | (script) | Quoted path to `fish_10.dll`. |

Change these, except `%blow_ini` and `%FiSH_dll`, with the menu: *ReefCrypt > Preferences*. The
[simple menu](../usage/commands.md#simple-menu) only offers `%simple_menu`.

## Connections

`fish_10.mrc` must be loaded before any connection is made. Connections opened earlier are not
hooked, so nothing on them is encrypted. If the script is loaded while connected, the status
window says so. Reconnect to each server.

If you use a connect-on-startup script, you may have to turn that off or add a timer.
