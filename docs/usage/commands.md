# Commands and menus

## Commands

`<target>` is a channel or a nick. Commands act on the network of the window you use them in.

| Command | What it does |
| --- | --- |
| `/FiSH.setkey <target> <key>` | Sets the key for a target. Legacy format (Windows ANSI code page). |
| `/FiSH.setkey_utf8 <target> <key>` | Sets the key and passes the key bytes through as supplied. |
| `/FiSH.showkey [target]` | Shows the key in the `@FiSH-Key` window. |
| `/FiSH.removekey [target]` | Removes the key. |
| `/FiSH.allowplain <target> [off]` | Allows plain text to a target that only has a key [on another network](multi-network.md#the-same-name-on-two-networks), or to the [new nick](nick-changes.md#if-the-key-was-not-copied) of a contact with a key (1.2.1 or later). |
| `/FiSH.usechankey <target> <source>` | Makes `<target>` use the key (and CBC mode) of `<source>`. |
| `/keyx [nick]` | Starts a DH1080 key exchange with a nick. Without a nick it uses the current query. |
| `/FiSH.DH1080_INIT [nick]` | Same as `/keyx`. |
| `/FiSH.dhaccept [nick]` | Accepts a DH1080 key exchange that [replaces a key](key-exchange.md#when-you-already-have-a-key) (1.2.1 or later). |
| `/FiSH.dhdecline [nick]` | Declines it. |
| `/FiSH.setaeadkey [target]` | Asks for an AEAD key (64 hexadecimal characters) in a masked prompt and stores it. |
| `/FiSH.genaeadkey [target]` | Generates a random AEAD key, stores it, and shows it once. |
| `/FiSH.removeaeadkey [target]` | Removes only the AEAD key. |
| `/FiSH.aeadkeyx [nick]` | Starts an AEAD key exchange with a nick. |
| `/FiSH.aeadaccept [nick]` | Accepts a waiting AEAD key exchange request. |
| `/FiSH.aeaddecline [nick]` | Declines it. |
| `/FiSH.aeadcancel [nick]` | Cancels a running AEAD key exchange. |
| `/FiSH.aeadverify [target] [confirm]` | Shows the verification code of an AEAD key. With `confirm`, marks the key as verified. |
| `/FiSH.verify` | Same as `/FiSH.aeadverify`. |
| `/FiSH.prefix [prefix]` | Shows the plaintext prefix, or sets it. |
| `/FiSH.showmyip` | Shows your public IP address, using the `MyIP_service` setting. |
| `/FiSH.checkupdate` | Checks whether a newer version of ReefCrypt is available (1.2.1 or later). |
| `/fishdebug [copy]` | Prints diagnostics. With `copy`, also copies them to the clipboard. |

For `showkey`, `removekey`, `setaeadkey`, `genaeadkey` and `removeaeadkey`, ReefCrypt uses the
active query or channel when you leave out the target.

Examples:

```text
/FiSH.setkey #channel cbc:a-long-random-secret
/FiSH.showkey #channel
/FiSH.usechankey #copy #channel
/keyx SomeNick
/FiSH.genaeadkey #channel
/FiSH.prefix PLAIN
/fishdebug copy
```

## Menu

Right-click a status window, channel, query or nick, and open **ReefCrypt**. Entries that
need a target only appear when there is a valid one.

### Contact entries

| Entry | What it does |
| --- | --- |
| Set key (UTF-8) | Prompts for a key and runs `/FiSH.setkey_utf8`. Start the key with `cbc:` for CBC. |
| Set key (ANSI) | Prompts for a key and runs `/FiSH.setkey`. |
| Show the key | `/FiSH.showkey` |
| Remove the key | `/FiSH.removekey` |
| Use another contact's key | Asks for a channel or nick, then runs `/FiSH.usechankey`. |
| Allow plain text here [On/Off] | `/FiSH.allowplain`. Appears only when the key for this name belongs to another network, or when a contact with a key changed nick to it. |
| AEAD > Set AEAD key / Generate AEAD key / Remove AEAD key | The three AEAD commands. |
| AEAD > Start / Accept / Decline / Cancel AEAD key exchange | The AEAD key exchange commands. Entries appear only when they apply. |
| AEAD > Verify AEAD key | `/FiSH.aeadverify` |
| AEAD > Mark AEAD key as verified | Asks whether the codes match, then marks the key as verified. |
| Start key exchange | `/keyx` (nicks and queries only). |
| Accept / Decline key exchange | `/FiSH.dhaccept` and `/FiSH.dhdecline`. Appear only while a request waits. |
| CBC key exchange [On/Off] | Toggles whether you offer CBC when you start a key exchange with this contact. |
| Topic encryption [On/Off] | Toggles `encrypt_topic` for the channel (channel menu only). |
| Incoming marker for this contact [On/Off] | Toggles `mark_encrypted` for this contact. |

### Preferences

| Entry | What it does |
| --- | --- |
| Decrypt incoming [On/Off] | Toggles `process_incoming`. |
| Encrypt outgoing [On/Off] | Toggles `process_outgoing`. |
| Encrypt ACTION [On/Off] | Toggles `encrypt_action`. |
| Encrypt NOTICE [On/Off] | Toggles `encrypt_notice`. |
| Auto-KeyXchange [On/Off] | Starts a key exchange when a query opens with a nick that has no key. |
| NickTracker [On/Off] | Moves keys to a contact's new nick. See [Nick changes](nick-changes.md). |
| Set local IP after connecting [On/Off] | After connecting, sets mIRC's local IP to your public IP (looked up with `MyIP_service`). |
| Set plaintext prefix | Prompts for the prefix. |
| Disable plaintext prefix | Turns the prefix off. |
| Set encryption marker | Prompts for the crypt mark (`mark_encrypted`). |
| Incoming marker > After message / Before message / Off | Sets `mark_position` to 1, 2 or 0. |
| Outgoing marker > After message / Before message / Bold nickname / Off | Adds a marker to your own messages in your local window. Display only. |

The `[On]` and `[Off]` labels show the current state.

### Other entries

| Entry | What it does |
| --- | --- |
| Show public IP | `/FiSH.showmyip` |
| Open blow.ini | Opens `blow.ini`. |
| Show diagnostics | `/fishdebug` |
| Copy diagnostics | `/fishdebug copy` |
| Check for a new version | `/FiSH.checkupdate` (1.2.1 or later) |
| About ReefCrypt | Opens the ReefCrypt website in your browser. |

!!! note "The outgoing marker"
    The outgoing marker changes how your **own** message is echoed in your window. It does
    not change what is sent.

!!! tip "Settings and what they do"
    Most of these entries change an option in `blow.ini`. Others are stored as mIRC
    variables. Both are listed in the [Configuration](../configuration/blow-ini.md) pages.
