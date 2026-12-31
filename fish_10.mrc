;**************
;* FiSH 10 mIRC Script - Hugely based on FiSH v1.30 *
;**************
; "FiSH 10" by the way means "FiSH 2" in binary, and the year is 2010, therefore "FiSH 10".
; FiSH 1.30 was written by RXD. FiSH 10 is by flakes: https://github.com/flakes/mirc_fish_10
; This script is derived from the FiSH 10 script and adapted for ReefCrypt.
;
; ReefCrypt mIRC control script. The DLLs handle IRC encryption and decryption.
; The script manages keys, preferences, DH1080 notices and local display.

on *:START:fish10.start

alias -l fish10.start {
  if ($hget(reefcrypt.fish.runtime,initialized)) return
  ; Nick tracking keeps keys with a renamed contact. Without it, messages to the new nick go out in plaintext.
  if (%NickTrack == $null) set %NickTrack On
  ; fish_inject hooks mIRC's OpenSSL, which mIRC only loads at startup with [ssl] load=1.
  if ($readini($mircini,n,ssl,load) != 1) {
    writeini -n $qt($mircini) ssl load 1
    echo -s ReefCrypt enabled OpenSSL loading in mirc.ini. Restart mIRC to start ReefCrypt.
    return
  }
  var %exe.dir = $nofile($mircexe)
  var %engine = %exe.dir $+ fish_inject.dll
  set %FiSH_dll $qt(%exe.dir $+ fish_10.dll)
  set %blow_ini $iif($portable,%exe.dir,$mircdir) $+ blow.ini
  if (!$isfile(%engine)) || (!$isfile($noqt(%FiSH_dll))) {
    echo -s ReefCrypt could not find its DLLs next to mIRC.
    return
  }
  .dll $qt(%engine) _callMe
  .dll %FiSH_dll _callMe
  .dll %FiSH_dll FiSH_SetIniPath %blow_ini
  hadd -m reefcrypt.fish.runtime initialized 1
  fish10.kx.warn.openssl
  fish10.warn.connected
  fish10.master.start
}

; Connections opened before the DLLs were loaded are not hooked, so nothing on them is encrypted.
alias -l fish10.warn.connected {
  var %i = 1, %open = 0
  while (%i <= $scon(0)) {
    if ($scon(%i).status != disconnected) inc %open
    inc %i
  }
  if (%open > 0) echo -s ReefCrypt was loaded while connected. Reconnect to each server to encrypt messages on it.
}

on *:UNLOAD:{
  if ($hget(reefcrypt.fish.runtime,initialized)) {
    .dll %FiSH_dll FiSH_AeadKx_Reset all
    .dll %FiSH_dll FiSH_AeadShare_Reset all
  }
  .timerfish10aeadkx.* off
  .timerfish10aeadshare.* off
  if ($hget(reefcrypt.fish.share)) hfree reefcrypt.fish.share
  .timerfish10master off
  if ($hget(reefcrypt.fish.kx)) hfree reefcrypt.fish.kx
  if ($hget(reefcrypt.fish.reminded)) hfree reefcrypt.fish.reminded
  if ($hget(reefcrypt.fish.shown)) hfree reefcrypt.fish.shown
  if ($hget(reefcrypt.fish.runtime)) hfree reefcrypt.fish.runtime
  .timerfish10dhask.* off
  if ($hget(reefcrypt.fish.pending)) hfree reefcrypt.fish.pending
  if ($hget(reefcrypt.fish.dhask)) hfree reefcrypt.fish.dhask
  if ($hget(reefcrypt.fish.dhshown)) hfree reefcrypt.fish.dhshown
  if ($window(@FiSH-Key)) window -c @FiSH-Key
  if ($window(@FiSH-Keys)) window -c @FiSH-Keys
}

; Use the same NETWORK token as the DLL when mIRC normalizes its display name.
raw 005:*:{
  var %entry = $wildtok($1-,NETWORK=*,1,32)
  if ($len(%entry) > 8) hadd -m reefcrypt.fish.runtime $+(network.,$cid) $mid(%entry,9)
}

; The DLL allows plain text for a contact with a key elsewhere (/FiSH.allowplain) only on the server
; where the user allowed it. It finds the connection by the nick and the source of this line.
raw 001:*:{
  if ($hget(reefcrypt.fish.runtime,initialized)) && ($nick != $null) && ($servertarget != $null) .dll %FiSH_dll FiSH_ReportServer10 $1 $nick $servertarget
}

on *:DISCONNECT:{
  if ($hget(reefcrypt.fish.runtime,initialized)) {
    .dll %FiSH_dll FiSH_AeadKx_Reset $cid
    .dll %FiSH_dll FiSH_AeadShare_Reset $cid
  }
  .timerfish10aeadkx. $+ $cid $+ .* off
  .timerfish10aeadshare. $+ $cid $+ .* off
  if ($hget(reefcrypt.fish.share)) hdel -w reefcrypt.fish.share $+($cid,.*)
  if ($hget(reefcrypt.fish.kx)) hdel -w reefcrypt.fish.kx $+($cid,.*)
  if ($hget(reefcrypt.fish.reminded)) hdel -w reefcrypt.fish.reminded $+($cid,.*)
  if ($hget(reefcrypt.fish.shown)) hdel -w reefcrypt.fish.shown $+($cid,.*)
  if ($hget(reefcrypt.fish.runtime)) hdel reefcrypt.fish.runtime $+(network.,$cid)
  if ($hget(reefcrypt.fish.pending)) hdel -w reefcrypt.fish.pending $+($cid,:*)
  .timerfish10dhask. $+ $cid $+ .* off
  if ($hget(reefcrypt.fish.dhask)) hdel -w reefcrypt.fish.dhask $+($cid,:*)
}

alias -l fish10.network {
  var %name = $hget(reefcrypt.fish.runtime,$+(network.,$cid))
  return $iif(%name != $null,%name,$network)
}

alias -l fish10.ready {
  if ($hget(reefcrypt.fish.runtime,initialized)) && ($fish10.network != $null) return $true
  echo -a ReefCrypt requires its DLLs and an IRC network name for this operation.
  return $false
}

alias -l fish10.context {
  if ($1 != $null) && ($1 != /query) return $1
  if ($query($active)) return $active
  if ($1 == $null) && ($chan($active)) return $active
}

alias -l fish10.target.valid {
  if ($1 == $null) return $false
  return $iif($regex($1,/^[^\x00-\x20\x7f\x2c:]+$/),$true,$false)
}

alias -l fish10.contact.key {
  ; Only asks whether there is a key, so that mIRC gets no copy of it.
  if ($1 != $null) return $dll(%FiSH_dll,FiSH_GetKey10,$fish10.network $1 exists)
}

; Master password. It is typed in a dialog of the DLL only: never put it in a variable, a parameter
; or $input. The DLL blocks every line to a contact with a key while the keys are locked. The checks
; in this script only explain it.

; off, locked, unlocked, damaged, unavailable, or orphaned: protected keys without a master line
alias -l fish10.master.status {
  if ($hget(reefcrypt.fish.runtime,initialized)) return $dll(%FiSH_dll,FiSH_Master_Status,$null)
}

alias -l fish10.locked {
  return $istok(locked damaged unavailable,$fish10.master.status,32)
}

; No key can be saved now. Without the master line, keys that are not protected still work.
alias -l fish10.readonly {
  return $istok(locked damaged unavailable orphaned,$fish10.master.status,32)
}

alias -l fish10.locked.reason {
  var %status = $fish10.master.status
  if (%status == damaged) return blow.ini cannot be read, or its master line is damaged. Restore that line from a backup.
  if (%status == orphaned) return blow.ini has protected keys but no master line. Restore that line from a backup, or remove these keys and set new ones.
  if (%status == unavailable) return the keys are locked, and the OpenSSL library loaded by mIRC has no Argon2id (3.2 or later) to unlock them.
  return the keys are locked. Type /FiSH.unlock.
}

; Tells the user why a command cannot work now.
alias -l fish10.locked.told {
  if (!$fish10.locked) return $false
  echo -a ReefCrypt cannot do this now: $fish10.locked.reason
  return $true
}

; The same for commands that save a key.
alias -l fish10.readonly.told {
  if (!$fish10.readonly) return $false
  echo -a ReefCrypt cannot do this now: $fish10.locked.reason
  return $true
}

; Anybody can ask for a key exchange, so this shows at most one line a minute. $1 nick, $2- what came
alias -l fish10.locked.peer {
  var %item = locked.told. $+ $iif($2 != $null,share,kx)
  if ($hget(reefcrypt.fish.runtime,%item)) return
  hadd -mu60 reefcrypt.fish.runtime %item 1
  echo -a ReefCrypt did not answer $iif($2 != $null,$2-,a key exchange message) from $1 $+ : $fish10.locked.reason
}

alias -l fish10.master.start {
  var %status = $fish10.master.status
  if (%status == locked) fish10.master.open unlock
  elseif (%status == damaged) || (%status == unavailable) echo -s ReefCrypt: $fish10.locked.reason
  elseif (%status == orphaned) fish10.master.orphaned -s
}

; The contacts whose keys need the missing master line. $1 is the switch for /echo.
alias -l fish10.master.orphaned {
  echo $1 ReefCrypt: $fish10.locked.reason
  var %count = $dll(%FiSH_dll,FiSH_ListKeys10,count)
  if (%count !isnum) return
  var %i = 1, %names, %more = 0
  while (%i <= %count) {
    tokenize 32 $1 $dll(%FiSH_dll,FiSH_ListKeys10,%i)
    if ($istok($4-5,unreadable,32)) {
      if ($numtok(%names,32) < 20) var %names = %names $+($3,@,$2)
      else inc %more
    }
    inc %i
  }
  if (%names != $null) echo $1 ReefCrypt: affected contacts (contact@network): %names $iif(%more,and %more more)
  echo $1 ReefCrypt: nothing is sent to them, and no key can be saved until then. Other keys still work. /FiSH.removekey and /FiSH.removeaeadkey remove a key.
}

; mIRC does not allow a modal dialog inside an event, so a timer opens it.
alias -l fish10.master.open {
  .timerfish10master -o 1 1 fish10.master.dialog $1
}

alias -l fish10.master.dialog {
  if (!$istok(unlock set change remove,$1,32)) || (!$hget(reefcrypt.fish.runtime,initialized)) return
  var %mode = $1
  tokenize 32 $dll(%FiSH_dll,FiSH_Master_Dialog,%mode)
  if ($1 == cancelled) {
    if (%mode == unlock) && ($fish10.locked) echo -a ReefCrypt: the keys stay locked. Nothing is sent to contacts that have a key. Type /FiSH.unlock to unlock them.
    return
  }
  if ($1 != ok) {
    fish10.master.error %mode $2
    return
  }
  if (%mode == unlock) {
    echo -a ReefCrypt unlocked the keys.
    if ($2 > 0) echo -a ReefCrypt protected $2 $iif($2 == 1,key that was,keys that were) stored without the master password.
  }
  elseif (%mode == set) {
    echo -a ReefCrypt set the master password and protected $2 $iif($2 == 1,key,keys) $+ .
    echo -a Delete older copies and backups of blow.ini: anybody can read the keys in them. Deleted files may still be found on the disk.
  }
  elseif (%mode == change) echo -a ReefCrypt changed the master password. The old password still opens older copies of blow.ini.
  else echo -a ReefCrypt removed the master password. The keys in blow.ini are stored as before.
  if ($3 > 0) echo -a ReefCrypt could not protect $3 $iif($3 == 1,key,keys) in blow.ini. Set these keys again or check that the file is writable. /FiSH.listkeys shows keys that cannot be read.
}

alias -l fish10.master.error {
  var %what = $iif($1 == unlock,unlock the keys,$1 the master password)
  if ($2 == busy) echo -a ReefCrypt: the password dialog is already open.
  elseif ($2 == state) echo -a ReefCrypt cannot %what $+ : $iif($fish10.master.status == off,no master password is set.,$iif($1 == set,there is one already.,the keys are not locked.))
  elseif ($2 == damaged) echo -a ReefCrypt: $fish10.locked.reason
  elseif ($2 == orphaned) fish10.master.orphaned -a
  elseif ($2 == inuse) echo -a ReefCrypt could not %what $+ : another mIRC is writing to blow.ini. Nothing was changed. Try again.
  elseif ($2 == argon2) echo -a ReefCrypt cannot %what $+ : the OpenSSL library loaded by mIRC has no Argon2id (3.2 or later).
  elseif ($2 == file) echo -a ReefCrypt could not %what $+ . Nothing was changed. Check that blow.ini is writable, that no other program uses it and that the disk is not full.
  elseif ($2 == changed) echo -a ReefCrypt could not %what because another program changed blow.ini at the same time. Try again.
  elseif ($2 == unreadable) echo -a ReefCrypt did not remove the master password: a key in blow.ini cannot be read and would be lost. Find it with /FiSH.listkeys and set it again or remove it first.
  else echo -a ReefCrypt could not %what $+ . Nothing was changed.
}

; Somebody may type the password behind the command. It must not be used then.
alias -l fish10.master.typed {
  if ($1 == $null) return $false
  echo -a ReefCrypt: do not type a password here. It is now in the history of this window and maybe in a log. If it was your master password, choose another one. ReefCrypt only asks for it in its own window.
  return $true
}

alias FiSH.unlock {
  if ($fish10.master.typed($1)) return
  if (!$hget(reefcrypt.fish.runtime,initialized)) {
    echo -a ReefCrypt is not loaded.
    return
  }
  fish10.master.open unlock
}

alias FiSH.lock {
  if ($fish10.master.typed($1)) return
  var %status = $fish10.master.status
  if (%status != unlocked) {
    if ($fish10.readonly) echo -a ReefCrypt: $fish10.locked.reason
    else echo -a ReefCrypt has no master password. Type /FiSH.masterpassword set
    return
  }
  .dll %FiSH_dll FiSH_Master_Lock
  ; Running key exchanges end here: their keys could not be stored.
  if ($hget(reefcrypt.fish.pending)) hfree reefcrypt.fish.pending
  if ($hget(reefcrypt.fish.kx)) hfree reefcrypt.fish.kx
  if ($hget(reefcrypt.fish.shown)) hfree reefcrypt.fish.shown
  .timerfish10dh.* off
  .timerfish10aeadkx.* off
  .timerfish10aeadshare.* off
  if ($hget(reefcrypt.fish.share)) hfree reefcrypt.fish.share
  if ($window(@FiSH-Key)) window -c @FiSH-Key
  echo -a ReefCrypt locked the keys. Type /FiSH.unlock to unlock them.
}

; /FiSH.masterpassword [set|change|remove]
alias FiSH.masterpassword {
  if (!$hget(reefcrypt.fish.runtime,initialized)) {
    echo -a ReefCrypt is not loaded.
    return
  }
  if ($0 == 1) && ($istok(set change remove,$1,32)) {
    fish10.master.open $lower($1)
    return
  }
  if ($fish10.master.typed($1)) return
  if ($fish10.master.status == off) fish10.master.open set
  else echo -a Usage $+ $chr(58) /FiSH.masterpassword <set|change|remove>. Current state: $fish10.master.status $+ .
}

alias FiSH.setkey {
  if ($1 == $null) || ($2 == $null) {
    echo -a Usage $+ $chr(58) /FiSH.setkey <target> <key>
    return
  }
  var %target = $fish10.context($1)
  if ($fish10.target.valid(%target)) fish10.store.manual decode_utf8 %target $2-
}

alias FiSH.setkey_utf8 {
  if ($1 == $null) || ($2 == $null) {
    echo -a Usage $+ $chr(58) /FiSH.setkey_utf8 <target> <key>
    return
  }
  var %target = $fish10.context($1)
  if ($fish10.target.valid(%target)) fish10.store.manual raw_bytes %target $2-
}

alias -l fish10.store.manual {
  if (!$fish10.target.valid($2)) || ($3 == $null) return
  if (!$fish10.ready) || ($fish10.readonly.told) return
  if ($dll(%FiSH_dll,FiSH_WriteKey10,$1 $fish10.network $2 $3-) == ok) {
    echo -a ReefCrypt saved the key for $2 $+ .
  }
  else echo -a ReefCrypt could not save the key for $2 $+ .
}

alias FiSH.showkey {
  var %target = $fish10.context($1)
  if (!$fish10.target.valid(%target)) || (!$fish10.ready) || ($fish10.locked.told) return
  if (!$fish10.contact.key(%target)) {
    echo -a ReefCrypt has no key for %target $+ .
    return
  }
  var %key = $dll(%FiSH_dll,FiSH_GetKey10,$fish10.network %target)
  if (!$window(@FiSH-Key)) window @FiSH-Key
  clear @FiSH-Key
  echo -g @FiSH-Key Key for %target on $fish10.network
  echo -g @FiSH-Key %key
  window -a @FiSH-Key
}

; Lists the contacts that have a key in blow.ini. The DLL never returns key material here.
alias FiSH.listkeys {
  if (!$hget(reefcrypt.fish.runtime,initialized)) {
    echo -a ReefCrypt is not loaded.
    return
  }
  var %count = $dll(%FiSH_dll,FiSH_ListKeys10,count)
  if (%count !isnum) {
    echo -a ReefCrypt could not read blow.ini.
    return
  }
  if (!$window(@FiSH-Keys)) window @FiSH-Keys
  clear @FiSH-Keys
  if (%count == 0) aline @FiSH-Keys ReefCrypt has no key in blow.ini.
  else aline @FiSH-Keys Network $chr(124) Contact $chr(124) Mode $+($chr(40),%count,$chr(41))
  var %i = 1
  while (%i <= %count) {
    fish10.listkeys.line $dll(%FiSH_dll,FiSH_ListKeys10,%i)
    inc %i
  }
  window -a @FiSH-Keys
}

; $1 network, $2 contact, $3 Blowfish mode, $4 AEAD state, $5 Alias= contact ("-" when none).
alias -l fish10.listkeys.line {
  var %network = $1
  if ($1 == *) var %network = (any network)
  elseif ($1 == ?) var %network = (unknown network)
  var %mode, %legacy = $3
  if ($4 == verified) var %mode = AEAD (verified)
  elseif ($4 == unverified) var %mode = AEAD (not verified)
  elseif ($4 == unreadable) var %mode = AEAD (unreadable key)
  elseif ($4 == locked) var %mode = AEAD (locked)
  if ($3 == unreadable) var %legacy = unreadable key
  elseif ($3 == locked) var %legacy = Blowfish (locked)
  elseif ($3 == broken) var %legacy = no key
  if ($5 != -) var %legacy = %legacy (alias of $5 $+ )
  if ($3 != -) var %mode = $iif(%mode != $null,%mode $+ $chr(44)) %legacy
  aline @FiSH-Keys %network $chr(124) $2 $chr(124) %mode
}

alias FiSH.removekey {
  var %target = $fish10.context($1)
  if (!$fish10.target.valid(%target)) || (!$fish10.ready) || ($fish10.locked.told) return
  ; The result of the deletion counts: a key that cannot be read looks like no key.
  if ($dll(%FiSH_dll,FiSH_DelKey10,$fish10.network %target) == ok) {
    if ($window(@FiSH-Key)) window -c @FiSH-Key
    echo -a ReefCrypt has no key for %target $+ .
    if ($fish10.plain.state(%target) == blocked) echo -a There is still a key for %target on another network $+ $chr(44) or a contact with a key changed nick to it $+ $chr(44) so messages here are not sent. To allow plain text here $+ $chr(44) type /FiSH.allowplain %target
  }
  else echo -a ReefCrypt could not remove the key for %target $+ .
}

; $1 contact, $2 on, off or nothing. Uses the NETWORK token of the server like the DLL does, if there is one.
alias -l fish10.plain.state {
  if (!$fish10.target.valid($1)) || (!$hget(reefcrypt.fish.runtime,initialized)) || ($servertarget == $null) return
  return $dll(%FiSH_dll,FiSH_AllowPlain10,$iif($2 != $null,$2,status) $1 $servertarget $hget(reefcrypt.fish.runtime,$+(network.,$cid)))
}

; Plain text for a contact that has a key on another network, for example the same channel name.
alias FiSH.allowplain {
  var %off = $iif($1 == off || $2 == off,1,0)
  var %target = $fish10.context($iif($1 != off,$1))
  if ($status != connected) || (!$fish10.target.valid(%target)) {
    echo -a Usage $+ $chr(58) /FiSH.allowplain <target> [off] $+ $chr(44) while connected to the network
    return
  }
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  var %result = $fish10.plain.state(%target,$iif(%off,off,on))
  if (%result == allowed) echo -a ReefCrypt sends plain text to %target on this network when you connect to $servertarget $+ . To block it again $+ $chr(44) type /FiSH.allowplain %target off
  elseif (%result == has_key) echo -a ReefCrypt has a key for %target on this network. Remove it first with /FiSH.removekey %target
  elseif (%result == aead) echo -a ReefCrypt has an AEAD key for %target $+ . Plain text cannot be allowed for this name.
  elseif (%off) && ($istok(none blocked,%result,32)) echo -a ReefCrypt no longer sends plain text to %target on this network if there is a key for it elsewhere $+ $chr(44) or if a contact with a key changed nick to it.
  else echo -a ReefCrypt could not change this for %target $+ . Check that blow.ini is writable.
}

alias FiSH.usechankey {
  var %target = $fish10.context($1)
  var %source = $fish10.context($2)
  if ($2 == $null) || (!$fish10.target.valid(%target)) || (!$fish10.target.valid(%source)) {
    echo -a Usage $+ $chr(58) /FiSH.usechankey <target> <source>
    return
  }
  if (!$fish10.ready) || ($fish10.readonly.told) return
  var %result = $dll(%FiSH_dll,FiSH_WriteAlias10,$fish10.network %target %source)
  if (%result == ok) echo -a ReefCrypt linked the key for %target to %source $+ .
  elseif (%result == no_key) echo -a ReefCrypt could not find a key for %source $+ .
  else echo -a ReefCrypt could not link %target to %source $+ .
}

; AEAD keys are stored per network as mIRC reports it ($network), like the DLL expects.
alias -l fish10.aead.ready {
  if ($hget(reefcrypt.fish.runtime,initialized)) && ($network != $null) && ($fish10.target.valid($1)) return $true
  echo -a Usage $+ $chr(58) /FiSH. $+ $2 <channel or nick> (on the intended IRC network)
  return $false
}

alias FiSH.setaeadkey {
  var %target = $fish10.context($1)
  if (!$fish10.aead.ready(%target,setaeadkey)) || ($fish10.readonly.told) return
  var %aead_key = $input(Enter the 64 hexadecimal characters of the shared AEAD key.,ep,$active,ReefCrypt)
  if (%aead_key == $null) return
  var %result = $dll(%FiSH_dll,FiSH_WriteAeadKey10,$network %target %aead_key)
  unset %aead_key
  if (%result == ok) {
    fish10.kx.forget %target
    echo -a ReefCrypt saved the AEAD key for %target on $network $+ .
  }
  else echo -a ReefCrypt could not save the AEAD key for %target $+ . It needs 64 hexadecimal characters and a writable blow.ini.
}

alias FiSH.genaeadkey {
  var %target = $fish10.context($1)
  if (!$fish10.aead.ready(%target,genaeadkey)) || ($fish10.readonly.told) return
  var %aead_key = $dll(%FiSH_dll,FiSH_GenAeadKey10,$network %target)
  if ($len(%aead_key) != 64) {
    unset %aead_key
    echo -a ReefCrypt could not generate an AEAD key for %target $+ . Check that blow.ini is writable.
    return
  }
  fish10.kx.forget %target
  echo -ag ReefCrypt generated a new AEAD key for %target on $network $+ : %aead_key
  echo -ag Give this key to the other participants over a separate secure channel. It is not shown again.
  unset %aead_key
}

alias FiSH.removeaeadkey {
  var %target = $fish10.context($1)
  if (!$fish10.aead.ready(%target,removeaeadkey)) || ($fish10.locked.told) return
  if ($dll(%FiSH_dll,FiSH_DelAeadKey10,$network %target) == ok) {
    fish10.kx.forget %target
    echo -a ReefCrypt removed the AEAD key for %target on $network $+ .
  }
  else echo -a ReefCrypt could not remove the AEAD key for %target $+ .
}

; Settings in blow.ini are written by the DLL. /writeini would convert an ANSI file to UTF-8,
; which breaks the encryption marker and the sections of contacts with accented names.
alias -l fish10.ini.set {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  if ($dll(%FiSH_dll,INI_SetString,$1-) != ok) echo -a ReefCrypt could not save $1 $+ . Check that blow.ini is writable and that Windows can store these characters.
}

alias -l fish10.plain.prefix {
  ; The DLL knows the default, and tells a missing entry from an empty one.
  return $noqt($dll(%FiSH_dll,FiSH_GetPlainPrefix,$null))
}

alias FiSH.prefix {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  if ($1 == $null) {
    echo -a ReefCrypt plaintext prefix is $qt($fish10.plain.prefix) $+ .
    return
  }
  ; Quote the value so Windows' INI API preserves the trailing separator.
  fish10.ini.set plain_prefix $qt($noqt($1-) $+ $chr(32))
}

alias FiSH.showmyip {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  var %public.ip = $dll(%FiSH_dll,FiSH_GetMyIP,$null)
  if (%public.ip != $null) echo -a ReefCrypt public IP $+ $chr(58) %public.ip
  else echo -a ReefCrypt could not look up the public IP. Check MyIP_service in blow.ini.
}

alias -l fish10.enabled {
  return $iif($remove($1,$chr(91),$chr(93)) == On,$true,$false)
}

on *:CONNECT:{
  if ($fish10.enabled(%autoset_localip)) && ($hget(reefcrypt.fish.runtime,initialized)) {
    var %public.ip = $dll(%FiSH_dll,FiSH_GetMyIP,$null)
    if (%public.ip != $null) localinfo $iif($host != $null,$host,%public.ip) %public.ip
  }
}

alias -l fish10.pending.item {
  return $+($cid,:,$sha256($lower($1)))
}

alias -l fish10.cbc.offer {
  return $dll(%FiSH_dll,INI_GetSectionBool,$fish10.network $1 dh1080_cbc 1)
}

alias -l fish10.dh.public.valid {
  if ($len($1) == 181) && ($right($1,1) !== A) return $false
  if ($len($1) != 180) && ($len($1) != 181) return $false
  return $iif($regex($1,/^[A-Za-z0-9+\/]+$/),$true,$false)
}

alias -l fish10.dh.peer.valid {
  if (($1 == $me) || ($1 == $null)) return $false
  var %types = $iif($chantypes != $null,$chantypes,$chr(35) $+ $chr(38))
  if ($left($1,1) isin %types) return $false
  return $iif($regex($1,/^[^!@=+%~#&$:\x2c*?\x00-\x20\x7f]+$/),$true,$false)
}

alias -l fish10.dh.timer {
  return $+(fish10dh.,$cid,.,$sha256($lower($1)))
}

alias -l fish10.dh.expire {
  if ($hget(reefcrypt.fish.pending,$1)) return
  echo -a ReefCrypt key exchange with $2 timed out.
}

; none, other, renamed, or "<cbc|ecb|locked|unreadable> <stored contact> <network|global|both>".
alias -l fish10.key.state {
  return $dll(%FiSH_dll,FiSH_KeyState10,$fish10.network $1)
}

; A request to replace a key waits in memory for the user, for a little less than the 120 seconds
; of the peer: "<what the user was asked> <mode> <public key> <user@host> <nick>". The mode is 0 for ECB,
; 1 for CBC, or _cbc if the peer is Mircryption, which needs another answer. What the user was asked
; is compared on accept, so that neither the request nor the key can change behind the question.
; $1 mode, $2 public key, $3 user@host, $4 nick
alias -l fish10.dh.asked {
  tokenize 32 $1-
  return $sha256($1- $fish10.key.state($4) $fish10.contact.key($4))
}
; user@host comes from IRC: keep a safe subset only.
alias -l fish10.dh.address {
  return $iif($address != $null,$left($regsubex($address,/[^A-Za-z0-9.:_~@\/-]/g,?),100),?)
}

alias -l fish10.dh.waiting {
  if (!$fish10.dh.peer.valid($1)) return
  return $hget(reefcrypt.fish.dhask,$fish10.pending.item($1))
}

; $1 nick, $2 public key, $3 mode
alias -l fish10.dh.ask {
  var %item = $fish10.pending.item($1), %old = $hget(reefcrypt.fish.dhask,%item), %asked = $gettok(%old,1,32)
  var %request = $3 $2 $fish10.dh.address $1
  ; A new request of the same contact replaces the old one without another question, but it is shown
  ; before it is accepted: it can come from somebody else who took the nick. Not more than one question
  ; for a contact and five on a connection are shown in ten minutes.
  if (%old == $null) {
    if ($hget(reefcrypt.fish.dhask)) && ($hfind(reefcrypt.fish.dhask,$+($cid,:*),0,w) >= 20) return
    var %asked = -, %shown = 0
    if ($hget(reefcrypt.fish.dhshown)) var %shown = $hfind(reefcrypt.fish.dhshown,$+($cid,:*),0,w)
    if (!$hget(reefcrypt.fish.dhshown,%item)) && (%shown < 5) {
      hadd -mu600 reefcrypt.fish.dhshown %item 1
      var %asked = $fish10.dh.asked(%request)
      fish10.dh.question %request
    }
  }
  hadd -mu115 reefcrypt.fish.dhask %item %asked %request
  ; Only the item: a timer evaluates its command again, and the nick comes from IRC.
  .timerfish10dhask. $+ $replace(%item,:,.) 1 110 fish10.dh.ask.expire %item
}

; $1 mode, $2 public key, $3 address, $4 nick
alias -l fish10.dh.question {
  var %state = $fish10.key.state($4), %name = $gettok(%state,2,32), %scope = $gettok(%state,3,32)
  if (%name == $null) {
    echo -a ReefCrypt: $4 wants to set up a Blowfish key with you on $fish10.network by DH1080 key exchange. The request came from $3 $+ .
    if (%state == renamed) echo -a A contact with a key changed nick to $4 $+ $chr(44) and the key was not copied. The server may have changed its network name.
    elseif (%state != none) echo -a You have a key for this name $+ $chr(44) or a similar one $+ $chr(44) on another network. If you expected that key to be used here $+ $chr(44) the server may have changed its network name.
  }
  else {
    echo -a ReefCrypt: $4 wants to replace a Blowfish key that you already have by DH1080 key exchange. The request came from $3 $+ .
    echo -a This replaces the key stored for %name $iif(%scope == global,on all networks,on $fish10.network) $+ .
    if (%scope == both) echo -a It also replaces the key for %name that is used on every network without its own key.
    if (%name != $4) echo -a blow.ini uses one entry for nicks that differ only in $chr(91) $+ $chr(44) $chr(93) and ~ $+ $chr(44) so this key may belong to somebody else.
    if ($gettok(%state,1,32) == cbc) && ($1 == 0) echo -a The new key would use ECB. Your current key uses CBC $+ $chr(44) which is stronger.
  }
  echo -a Type /FiSH.dhaccept $4 to accept or /FiSH.dhdecline $4 to decline. Accept only if $4 confirms it in another way. Until then nothing changes.
}

alias -l fish10.dh.ask.drop {
  .timerfish10dhask. $+ $replace($1,:,.) off
  if ($hget(reefcrypt.fish.dhask)) hdel reefcrypt.fish.dhask $1
}

alias -l fish10.dh.ask.expire {
  var %entry = $hget(reefcrypt.fish.dhask,$1)
  fish10.dh.ask.drop $1
  if (%entry != $null) && ($gettok(%entry,1,32) != -) echo -a ReefCrypt DH1080 key exchange request from $gettok(%entry,5,32) expired. Nothing was changed.
}

alias -l fish10.dh.answer {
  if ($status != connected) || (!$fish10.dh.peer.valid($1)) {
    echo -a Usage $+ $chr(58) /FiSH. $+ $2 <nick> or /FiSH. $+ $2 in a connected query
    return $false
  }
  if (!$fish10.ready) return $false
  if ($fish10.dh.waiting($1) != $null) return $true
  echo -a No DH1080 key exchange request from $1 is waiting.
  return $false
}

alias FiSH.dhaccept {
  var %peer = $fish10.context($1)
  if (!$fish10.dh.answer(%peer,dhaccept)) || ($fish10.readonly.told) return
  var %item = $fish10.pending.item(%peer), %entry = $fish10.dh.waiting(%peer)
  var %request = $gettok(%entry,2-,32), %asked = $fish10.dh.asked(%request)
  if ($gettok(%entry,1,32) !== %asked) {
    ; The request or the key is not the one that the user saw.
    hadd -mu115 reefcrypt.fish.dhask %item %asked %request
    echo -a ReefCrypt: you have not seen this request yet, or your key changed. Please check it and accept it again.
    fish10.dh.question %request
    return
  }
  fish10.dh.ask.drop %item
  if ($hget(reefcrypt.fish.dhshown)) hdel reefcrypt.fish.dhshown %item
  var %mode = $gettok(%entry,2,32)
  fish10.dh.receive %peer DH1080_INIT $gettok(%entry,3,32) $iif(%mode == 0,0,1) $iif(%mode == _cbc,_cbc) accepted
}

alias FiSH.dhdecline {
  var %peer = $fish10.context($1)
  if (!$fish10.dh.answer(%peer,dhdecline)) return
  fish10.dh.ask.drop $fish10.pending.item(%peer)
  echo -a ReefCrypt declined the DH1080 key exchange with %peer $+ . Nothing was changed.
}

alias keyx FiSH.DH1080_INIT $1

alias FiSH.DH1080_INIT {
  var %peer = $fish10.context($1)
  if ($status != connected) || (!$fish10.dh.peer.valid(%peer)) {
    echo -a Usage $+ $chr(58) /keyx <nick> or /keyx in a connected query
    return
  }
  if (!$fish10.ready) || ($fish10.readonly.told) return
  var %item = $fish10.pending.item(%peer)
  if ($hget(reefcrypt.fish.pending,%item)) {
    echo -a ReefCrypt already has an exchange pending with %peer $+ .
    return
  }
  if ($fish10.dh.waiting(%peer) != $null) {
    echo -a %peer already asked for a DH1080 key exchange. Type /FiSH.dhaccept %peer or /FiSH.dhdecline %peer $+ .
    return
  }
  var %pair = $dll(%FiSH_dll,DH1080_gen,$null)
  if (!$fish10.dh.public.valid($gettok(%pair,2,32))) {
    echo -a ReefCrypt could not generate a DH1080 key pair.
    return
  }
  var %cbc = $fish10.cbc.offer(%peer)
  ; Pending private keys live for 120 seconds in memory and are never written to disk.
  hadd -mu120 reefcrypt.fish.pending %item $gettok(%pair,1,32) %cbc
  .timer $+ $fish10.dh.timer(%peer) 1 121 fish10.dh.expire %item %peer
  .notice %peer DH1080_INIT $gettok(%pair,2,32) $iif(%cbc == 1,CBC)
  echo -a ReefCrypt started a key exchange with %peer $+ .
}

on ^*:NOTICE:DH1080_*:?:{
  if (($1 !== DH1080_INIT) && ($1 !== DH1080_FINISH) && ($1 !== DH1080_INIT_cbc)) return
  if (!$fish10.dh.peer.valid($nick)) return
  if (!$regex($1-,/^DH1080_(?:(?:INIT|FINISH) [A-Za-z0-9+\/]+(?: CBC)?|INIT_cbc [A-Za-z0-9+\/]+)\z/)) || (!$fish10.dh.public.valid($2)) {
    echo -a ReefCrypt ignored an invalid DH1080 public key from $nick $+ .
    return
  }
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($fish10.network == $null) return
  haltdef
  if ($fish10.readonly) {
    fish10.locked.peer $nick
    return
  }
  ; Mircryption asks for CBC with DH1080_INIT_cbc and only understands DH1080_FINISH_cbc as the answer.
  if ($1 === DH1080_INIT_cbc) fish10.dh.receive $nick DH1080_INIT $2 1 _cbc
  else fish10.dh.receive $nick $1 $2 $iif($3 === CBC,1,0)
}

; $1 nick, $2 command, $3 public key, $4 cbc, then _cbc for Mircryption, and accepted if the user accepts it
alias -l fish10.dh.receive {
  var %item = $fish10.pending.item($1), %mircryption = $istok($5-,_cbc,32)
  var %pending = $hget(reefcrypt.fish.pending,%item)
  if ($2 === DH1080_FINISH) {
    if (%pending == $null) {
      echo -a ReefCrypt ignored an unexpected DH1080 reply from $1 $+ .
      return
    }
    if ($4 == 1) && ($gettok(%pending,2,32) != 1) {
      echo -a ReefCrypt ignored a DH1080 reply from $1 $+ : unexpected CBC mode.
      return
    }
    var %private = $gettok(%pending,1,32)
  }
  else {
    ; If both peers initiated, the attempt from the first sorted nick wins.
    if (%pending != $null) && ($gettok($sorttok($me $1,32),1,32) == $me) return
    ; Nobody but the user replaces a key. An exchange that the user started needs no question.
    if (%pending == $null) && (!$istok($5-,accepted,32)) && ($fish10.key.state($1) != none) {
      fish10.dh.ask $1 $3 $iif(%mircryption,_cbc,$4)
      return
    }
    var %pair = $dll(%FiSH_dll,DH1080_gen,$null)
    var %private = $gettok(%pair,1,32), %public = $gettok(%pair,2,32)
    if (!$fish10.dh.public.valid(%public)) return
  }
  var %secret = $dll(%FiSH_dll,DH1080_comp,%private $3)
  if (%secret == $null) {
    echo -a ReefCrypt could not complete the key exchange with $1 $+ : invalid public key.
    return
  }
  var %key = $iif($4 == 1,cbc:) $+ %secret, %old = $fish10.key.state($1)
  if ($dll(%FiSH_dll,FiSH_WriteKey10,raw_bytes $fish10.network $1 %key) != ok) {
    echo -a ReefCrypt could not save the exchanged key for $1 $+ .
    return
  }
  if (%pending != $null) hdel reefcrypt.fish.pending %item
  .timer $+ $fish10.dh.timer($1) off
  if ($2 === DH1080_INIT) {
    if (%mircryption) .notice $1 DH1080_FINISH_cbc %public
    else .notice $1 DH1080_FINISH %public $iif($4 == 1,CBC)
  }
  echo -a ReefCrypt established an $iif($4 == 1,CBC,ECB) key with $1 $+ .
  if ($gettok(%old,2,32) != $null) && ($gettok(%old,2,32) != $1) echo -a It replaced the key stored for $gettok(%old,2,32) $+ .
  if ($gettok(%old,1,32) == cbc) && ($4 != 1) echo -a The key before it used CBC $+ $chr(44) which is stronger than ECB.
}

; AEAD key exchange (FiSH-AEAD-KX1 and KX2). The DLL keeps every key and secret and answers
; "<event> <detail> [<notice text>]". The script only sends the notice text to the peer
; and tells the user what happened. Keys are stored per network as mIRC reports it ($network).
; mIRC evaluates timer commands a second time, so timers get the item below and never a nick.
; The table reefcrypt.fish.kx holds the nick of each item.

alias -l fish10.kx.ready {
  if ($hget(reefcrypt.fish.runtime,initialized)) && ($network != $null) return $true
  echo -a ReefCrypt requires its DLLs and an IRC network name for the AEAD key exchange.
  return $false
}

alias -l fish10.kx.peer {
  if ($status != connected) || (!$fish10.dh.peer.valid($1)) {
    echo -a Usage $+ $chr(58) /FiSH. $+ $2 <nick> or /FiSH. $+ $2 in a connected query
    return $false
  }
  return $true
}

; Nicks are folded like the DLL does (RFC 1459: []\~ equal {}|^).
alias -l fish10.kx.item {
  return $+($cid,.,$sha256($replacecs($lower($1),$chr(91),$chr(123),$chr(93),$chr(125),$chr(92),$chr(124),$chr(126),$chr(94))))
}

alias -l fish10.kx.timer {
  return $+(fish10aeadkx.,$fish10.kx.item($1))
}

; The hybrid parts leave one by one through this timer.
alias -l fish10.kx.parts.timer {
  return $+($fish10.kx.timer($1),.parts)
}

alias -l fish10.kx.nick {
  return $hget(reefcrypt.fish.kx,$1)
}

alias -l fish10.kx.openssl {
  return The OpenSSL library loaded by mIRC ( $+ $1 $+ ) has no ML-KEM.
}

; Told once at start: key exchanges still work, but only with X25519.
alias -l fish10.kx.warn.openssl {
  tokenize 32 $dll(%FiSH_dll,FiSH_AeadKx_Hybrid,$null)
  if ($1 == unavailable) && ($2 != off) echo -s ReefCrypt: AEAD key exchanges are not post-quantum. $fish10.kx.openssl($3)
}

alias -l fish10.kx.code {
  return $mid($1,1,3) $mid($1,4,3) $mid($1,7,3) $mid($1,10,3)
}

alias -l fish10.kx.signal {
  .signal -n reefcrypt.aeadkx $1-
}

alias -l fish10.kx.status {
  if (!$hget(reefcrypt.fish.runtime,initialized)) || (!$fish10.dh.peer.valid($1)) || ($status != connected) return none
  return $dll(%FiSH_dll,FiSH_AeadKx_Status,$cid $1)
}

; Arms the timer that reports the expiry of a running exchange.
alias -l fish10.kx.arm {
  var %state = $dll(%FiSH_dll,FiSH_AeadKx_Expired,$cid $1)
  if ($gettok(%state,1,32) == running) {
    hadd -m reefcrypt.fish.kx $fish10.kx.item($1) $1
    .timer $+ $fish10.kx.timer($1) 1 $calc($gettok(%state,2,32) + 1) fish10.kx.expired $fish10.kx.item($1)
  }
  elseif ($gettok(%state,1,32) == expired) fish10.kx.expired.report $1 %state
}

alias -l fish10.kx.expired {
  var %peer = $fish10.kx.nick($1)
  if (!$hget(reefcrypt.fish.runtime,initialized)) || (%peer == $null) return
  fish10.kx.arm %peer
}

; Sends one part of the ML-KEM key or ciphertext, then the next one 2 seconds later. $1 item.
alias -l fish10.kx.parts {
  var %peer = $fish10.kx.nick($1)
  if (!$hget(reefcrypt.fish.runtime,initialized)) || (%peer == $null) || ($status != connected) return
  var %result = $dll(%FiSH_dll,FiSH_AeadKx_Next,$cid %peer)
  if ($gettok(%result,1,32) == none) return
  if ($gettok(%result,1,32) != part) {
    fish10.kx.handle %peer %result
    return
  }
  .notice %peer $gettok(%result,3-,32)
  if ($gettok(%result,2,32) > 0) .timer $+ $fish10.kx.parts.timer(%peer) 1 2 fish10.kx.parts $1
}

alias -l fish10.kx.expired.report {
  ; $1 peer, $2 expired, $3 state, $4- ABORT text
  fish10.kx.stop $1
  if ($5 != $null) && ($status == connected) .notice $1 $4-
  if ($3 == wait_reply) echo -a ReefCrypt AEAD key exchange with $1 timed out without an answer. $1 may use a client without AEAD key exchange. No key was installed.
  elseif ($3 == wait_confirm) echo -a ReefCrypt AEAD key exchange with $1 timed out before the final confirmation. No key was installed here, but $1 may have saved the new key. Run /FiSH.aeadkeyx $1 again.
  elseif ($3 == wait_ct) || ($3 == wait_ek) echo -a ReefCrypt AEAD key exchange with $1 timed out because a part of the post-quantum keys is missing. No key was installed. Run /FiSH.aeadkeyx $1 again.
  elseif ($3 == wait_accept) echo -a ReefCrypt AEAD key exchange request from $1 expired. No key was installed.
  else echo -a ReefCrypt AEAD key exchange with $1 timed out. No key was installed.
  fish10.kx.signal timeout $1 $3
}

alias -l fish10.kx.stop {
  .timer $+ $fish10.kx.timer($1) off
  .timer $+ $fish10.kx.parts.timer($1) off
  if ($hget(reefcrypt.fish.kx)) hdel reefcrypt.fish.kx $fish10.kx.item($1)
}

alias -l fish10.kx.reason {
  if ($1 == declined) return declined the exchange
  if ($1 == busy) return is busy with another exchange
  if ($1 == confirmation_failed) return reported that the confirmation did not match
  if ($1 == unsupported_version) return does not support this exchange version
  if ($1 == timeout) return reported a timeout
  if ($1 == cancelled) return cancelled the exchange
  if ($1 == key_conflict) return kept a key that changed during the exchange
  return ended the exchange
}

; Which exchange produced the key. It describes the exchange, not the client of the peer.
alias -l fish10.kx.method {
  var %peer = $1
  tokenize 32 $dll(%FiSH_dll,FiSH_AeadKx_Method,$cid %peer)
  if ($1 == hybrid) echo -a Key exchange used: X25519 + ML-KEM-768 (post-quantum).
  elseif ($2 == peer) echo -a Key exchange used: X25519 only. %peer $+ 's client did not offer the post-quantum exchange.
  elseif ($2 == openssl) echo -a Key exchange used: X25519 only. $fish10.kx.openssl($3)
  elseif ($2 == off) echo -a Key exchange used: X25519 only. The post-quantum exchange is turned off here (aead_keyx_hybrid).
}

alias -l fish10.kx.required {
  ; $1 peer, $2 peer or openssl
  fish10.kx.stop $1
  if ($2 == openssl) echo -a ReefCrypt AEAD key exchange with $1 stopped: aead_keyx_hybrid requires the post-quantum exchange. $fish10.kx.openssl($gettok($dll(%FiSH_dll,FiSH_AeadKx_Hybrid,$null),3,32)) No key was installed.
  else echo -a ReefCrypt AEAD key exchange with $1 stopped: $1 $+ 's client did not offer the post-quantum exchange, and aead_keyx_hybrid requires it. No key was installed.
}

alias -l fish10.kx.installed {
  ; $1 peer, $2 verification code
  fish10.kx.stop $1
  if ($hget(reefcrypt.fish.reminded)) hadd reefcrypt.fish.reminded $fish10.kx.item($1) 1
  else hadd -m reefcrypt.fish.reminded $fish10.kx.item($1) 1
  echo -a ReefCrypt established an AEAD key with $1 on $network $+ . Private messages with $1 are now protected by AEAD.
  fish10.kx.method $1
  echo -a ReefCrypt verification code for $1 $+ $chr(58) $fish10.kx.code($2)
  ; You may be comparing the code of the key before this one. Then "confirm" alone must not count for
  ; the new key.
  var %before = $fish10.kx.shown($network,$1)
  if (%before == $null) fish10.kx.show $network $1-2
  elseif (%before != $2) fish10.kx.show $network $1 changed
  echo -a Compare this code with $1 by voice or another trusted channel. If it matches $+ $chr(44) type /FiSH.aeadverify $1 confirm $iif(%before != $null && %before != $2,$2)
  fish10.kx.signal installed $1 $2
}

alias -l fish10.kx.failed {
  ; $1 peer, $2 detail
  fish10.kx.stop $1
  if ($2 == confirmation_failed) echo -a ReefCrypt AEAD key exchange with $1 failed: the confirmation did not match. The messages may have been changed on the way. No key was installed.
  elseif ($2 == key_conflict) echo -a ReefCrypt AEAD key exchange with $1 stopped: the AEAD key for $1 changed during the exchange. The newer key was kept.
  elseif ($2 == busy) echo -a ReefCrypt AEAD key exchange with $1 stopped: two post-quantum exchanges are already sending on this connection. No key was installed. Try again in a moment.
  elseif ($2 == store) echo -a ReefCrypt AEAD key exchange with $1 failed: the key could not be saved. Check that blow.ini is writable.
  else echo -a ReefCrypt AEAD key exchange with $1 failed. No key was installed.
  fish10.kx.signal failed $1 $2
}

; Handles the answer of FiSH_AeadKx_Receive.
alias -l fish10.kx.handle {
  var %peer = $1, %event = $2, %detail = $3
  if ($4 != $null) .notice %peer $4-
  if (%event == ignore) return
  if (%event == locked) {
    fish10.locked.peer %peer
    return
  }
  if (%event == invalid) echo -a ReefCrypt ignored an invalid AEAD key exchange message from %peer $+ .
  elseif (%event == unsupported) echo -a ReefCrypt declined an AEAD key exchange from %peer $+ : unsupported version.
  elseif (%event == busy) {
    if (%detail == shown) echo -a ReefCrypt declined an AEAD key exchange from %peer because another exchange is running.
  }
  elseif (%event == refused) echo -a ReefCrypt ignored an AEAD key exchange request from %peer (aead_keyx_accept is off).
  elseif (%event == ask) {
    echo -a ReefCrypt: %peer wants to set up an AEAD key with you on $network by key exchange.
    if (%detail == aead) echo -a This replaces your current AEAD key for %peer $+ .
    elseif (%detail == legacy) echo -a You already have a Blowfish key for %peer $+ . After the exchange $+ $chr(44) private messages use AEAD.
    elseif (%detail == other) echo -a You have a key for this name on another network $+ $chr(44) or a contact with a key changed nick to it. If you expected that key to be used here $+ $chr(44) the server may have changed its network name.
    echo -a Type /FiSH.aeadaccept %peer to accept or /FiSH.aeaddecline %peer to decline.
    fish10.kx.arm %peer
  }
  elseif (%event == reply) {
    if (%detail == simultaneous) echo -a ReefCrypt: %peer started an AEAD key exchange at the same time. ReefCrypt continues with the exchange of %peer $+ .
    else echo -a ReefCrypt is answering an AEAD key exchange from %peer $+ .
    if ($fish10.kx.status(%peer) == wait_ek) echo -a The post-quantum exchange takes about 25 seconds.
    fish10.kx.arm %peer
  }
  elseif (%event == parts) {
    if ($fish10.kx.status(%peer) == wait_ct) echo -a ReefCrypt is exchanging post-quantum keys with %peer $+ . This takes about 25 seconds.
    fish10.kx.arm %peer
    fish10.kx.parts $fish10.kx.item(%peer)
  }
  elseif (%event == received) return
  elseif (%event == reveal) fish10.kx.arm %peer
  elseif (%event == installed) fish10.kx.installed %peer %detail
  elseif (%event == other_client) {
    fish10.kx.stop %peer
    echo -a ReefCrypt: %peer completed the AEAD key exchange with another client using the same nick. No key was installed.
  }
  elseif (%event == hybrid_required) fish10.kx.required %peer %detail
  elseif (%event == downgraded) {
    fish10.kx.stop %peer
    if (%detail == changed) echo -a ReefCrypt AEAD key exchange with %peer failed: the post-quantum offer was removed on the way. Someone may be interfering. No key was installed.
    else echo -a ReefCrypt AEAD key exchange with %peer stopped: the post-quantum offer may have been removed on the way, or another client using your nick answered. No key was installed.
  }
  elseif (%event == failed) fish10.kx.failed %peer %detail
  elseif (%event == peer_abort) {
    fish10.kx.stop %peer
    echo -a ReefCrypt AEAD key exchange with %peer ended: %peer $fish10.kx.reason(%detail) $+ . This report is not authenticated. No key was installed.
  }
  elseif (%event == peer_abort_installed) {
    echo -a ReefCrypt: %peer reported a failed AEAD key exchange ( $+ %detail $+ ) after ReefCrypt saved the new key.
    echo -a Compare the verification code with /FiSH.aeadverify %peer $+ $chr(44) or run /FiSH.aeadkeyx %peer again.
  }
  else echo -a ReefCrypt could not process an AEAD key exchange message from %peer $+ .
  fish10.kx.signal %event %peer %detail
}

on ^*:NOTICE:DHAEAD?_*:?:{
  if (!$istok(DHAEAD1_ DHAEAD2_,$left($1,8),32)) return
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($network == $null) return
  if (!$fish10.dh.peer.valid($nick)) return
  haltdef
  ; The DLL checks the exact text: take it from the raw line, which keeps every space.
  var %text = $1-
  if ($regex(fish10kx,$rawmsg,/^(?:@\S+ +)?:\S+ +NOTICE +\S+ +:(.*)$/)) var %text = $regml(fish10kx,1)
  fish10.kx.handle $nick $dll(%FiSH_dll,FiSH_AeadKx_Receive,$cid $network $iif($fish10.network != $null,$fish10.network,-) $nick %text)
}

alias FiSH.aeadkeyx {
  var %peer = $fish10.context($1)
  if (!$fish10.kx.peer(%peer,aeadkeyx)) || (!$fish10.kx.ready) || ($fish10.readonly.told) return
  var %result = $dll(%FiSH_dll,FiSH_AeadKx_Start,$cid $network %peer 0)
  if ($gettok(%result,2,32) == has_aead_key) {
    if (!$input(You already have an AEAD key for %peer on $network $+ . Replace it with the key from a new exchange?,yw,$active,ReefCrypt)) {
      echo -a ReefCrypt kept the AEAD key for %peer $+ .
      return
    }
    var %result = $dll(%FiSH_dll,FiSH_AeadKx_Start,$cid $network %peer 1)
  }
  tokenize 32 %result
  if ($1 == send) {
    .notice %peer $3-
    fish10.kx.arm %peer
    echo -a ReefCrypt started an AEAD key exchange with %peer $+ . Waiting for an answer.
    fish10.kx.signal start %peer
  }
  elseif ($2 == pending) echo -a %peer already asked for an AEAD key exchange. Type /FiSH.aeadaccept %peer or /FiSH.aeaddecline %peer $+ .
  elseif ($2 == busy) echo -a An AEAD key exchange with %peer is already running.
  elseif ($2 == full) echo -a Too many AEAD key exchanges are running. Try again later.
  elseif ($2 == engine) echo -a ReefCrypt is not active. Restart mIRC to start ReefCrypt.
  elseif ($2 == no_hybrid) fish10.kx.required %peer openssl
  else echo -a ReefCrypt could not start an AEAD key exchange with %peer $+ .
}

alias FiSH.aeadaccept {
  var %peer = $fish10.context($1)
  if (!$fish10.kx.peer(%peer,aeadaccept)) || (!$fish10.kx.ready) || ($fish10.readonly.told) return
  tokenize 32 $dll(%FiSH_dll,FiSH_AeadKx_Accept,$cid %peer)
  if ($1 == send) {
    .notice %peer $3-
    fish10.kx.arm %peer
    echo -a ReefCrypt accepted the AEAD key exchange with %peer $+ .
    fish10.kx.signal accept %peer
  }
  elseif ($2 == none) echo -a No AEAD key exchange request from %peer is waiting.
  else echo -a ReefCrypt could not accept the AEAD key exchange with %peer $+ .
}

alias FiSH.aeaddecline {
  var %peer = $fish10.context($1)
  if (!$fish10.kx.peer(%peer,aeaddecline)) || (!$fish10.kx.ready) return
  tokenize 32 $dll(%FiSH_dll,FiSH_AeadKx_Decline,$cid %peer)
  if ($1 == send) {
    .notice %peer $3-
    fish10.kx.stop %peer
    echo -a ReefCrypt declined the AEAD key exchange with %peer $+ .
    fish10.kx.signal decline %peer
  }
  else echo -a No AEAD key exchange request from %peer is waiting.
}

alias FiSH.aeadcancel {
  var %peer = $fish10.context($1)
  if (!$fish10.kx.peer(%peer,aeadcancel)) || (!$fish10.kx.ready) return
  tokenize 32 $dll(%FiSH_dll,FiSH_AeadKx_Cancel,$cid %peer cancelled)
  fish10.kx.stop %peer
  if ($1 == send) {
    .notice %peer $3-
    echo -a ReefCrypt cancelled the AEAD key exchange with %peer $+ . No key was installed.
    fish10.kx.signal cancel %peer
  }
  else echo -a No AEAD key exchange with %peer is running.
}

; The verification code that was last shown for a contact. A key exchange can finish at any moment,
; so "confirm" counts for this code and not for the key that is stored by then. Items are per connection.
; $1 network, $2 target, $3 code, or changed after an exchange replaced a key whose code was shown
alias -l fish10.kx.show {
  hadd -m reefcrypt.fish.shown $fish10.kx.item($2) $1-3
}

; $1 network, $2 target
alias -l fish10.kx.shown {
  if (!$hget(reefcrypt.fish.shown)) return
  tokenize 32 $1-2 $hget(reefcrypt.fish.shown,$fish10.kx.item($2))
  if ($1 == $3) && ($2 == $4) return $5
}

; Marks the key as verified if it still has this code. The DLL compares and marks in one step.
; $1 network, $2 target, $3 code. Returns ok, mismatch or failed.
alias -l fish10.kx.mark {
  var %network = $1, %target = $2, %code = $3
  var %result = $dll(%FiSH_dll,FiSH_AeadVerifyMark,%network %target %code)
  if (%result == ok) {
    if ($network == %network) hadd -m reefcrypt.fish.reminded $fish10.kx.item(%target) 1
    echo -a ReefCrypt marked the AEAD key for %target on %network as verified (code $fish10.kx.code(%code) $+ ).
    fish10.kx.signal verified %target %code
    return ok
  }
  fish10.kx.signal unmarked %target %result
  if ($istok(mismatch none,%result,32)) return mismatch
  if (!$fish10.locked.told) echo -a ReefCrypt could not mark the AEAD key for %target as verified. Check that blow.ini is writable.
  return failed
}

; /FiSH.aeadverify [target] [confirm [code]]: shows the verification code of the stored AEAD key.
; With confirm, marks the key with the given code, or with the code that was last shown, as verified.
; Changing or removing the key clears the mark.
alias FiSH.aeadverify {
  var %confirm = $iif($1 == confirm || $2 == confirm,1,0)
  var %target = $fish10.context($iif($1 != confirm || $2 == confirm,$1))
  if (!$fish10.aead.ready(%target,aeadverify)) || ($fish10.locked.told) return
  if (%confirm) {
    var %typed = $remove($iif($2 == confirm,$3-,$2-),$chr(32))
    if (%typed != $null) && (($len(%typed) != 12) || (%typed !isnum)) {
      echo -a The code has 12 digits.
      return
    }
    var %code = $iif(%typed != $null,%typed,$fish10.kx.shown($network,%target))
    if (%code != $null) && (%code != changed) {
      var %marked = $fish10.kx.mark($network,%target,%code)
      if (%marked != mismatch) return
      if (%typed != $null) {
        echo -a ReefCrypt marked nothing: this is not the code of your current AEAD key for %target $+ . Type /FiSH.aeadverify %target to see the code.
        return
      }
      echo -a ReefCrypt marked nothing: the AEAD key for %target has changed since its code was shown.
    }
  }
  var %result = $dll(%FiSH_dll,FiSH_AeadVerify,$network %target)
  if (%result == none) {
    echo -a ReefCrypt has no AEAD key for %target on $network $+ .
    return
  }
  var %code = $gettok(%result,1,32)
  if ($len(%code) != 12) || (%code !isnum) {
    echo -a ReefCrypt could not read the AEAD key for %target $+ .
    return
  }
  fish10.kx.show $network %target %code
  echo -a ReefCrypt AEAD verification code for %target on $network $+ $chr(58) $fish10.kx.code(%code)
  if (%confirm) echo -a Nothing was marked yet. Compare this code with %target by voice or another trusted channel. If it matches $+ $chr(44) type /FiSH.aeadverify %target confirm again.
  elseif ($gettok(%result,2,32) == verified) echo -a You have marked this key as verified.
  else echo -a This key is not verified. Compare the code with %target by voice or another trusted channel. If it matches $+ $chr(44) type /FiSH.aeadverify %target confirm
  fish10.kx.signal code %target %code $gettok(%result,2,32)
}

alias FiSH.verify FiSH.aeadverify $1-

alias -l fish10.menu.aeadverify {
  if (!$fish10.aead.ready($1,aeadverify)) || ($fish10.readonly.told) return
  var %network = $network, %code = $gettok($dll(%FiSH_dll,FiSH_AeadVerify,%network $1),1,32)
  if ($len(%code) != 12) {
    echo -a ReefCrypt has no AEAD key for $1 on %network $+ .
    return
  }
  if (!$input(Does $1 on %network see the verification code $fish10.kx.code(%code) $+ ?,yq,$active,ReefCrypt)) return
  ; The key may have changed while the question was open.
  if ($fish10.kx.mark(%network,$1,%code) == mismatch) echo -a ReefCrypt marked nothing: the AEAD key for $1 has changed while the question was open. Compare the new code from /FiSH.aeadverify $1
}

; A short reminder, once per contact and session, while the AEAD key is not verified.
alias -l fish10.kx.remind {
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($network == $null) || (!$fish10.dh.peer.valid($1)) return
  var %item = $fish10.kx.item($1)
  if ($hget(reefcrypt.fish.reminded,%item)) return
  var %state = $gettok($dll(%FiSH_dll,FiSH_AeadVerify,$network $1),2,32)
  if (%state == $null) return
  hadd -m reefcrypt.fish.reminded %item 1
  if (%state != unverified) return
  echo $color(Info text) $iif($query($1),-t $1,-a) *** ReefCrypt: the AEAD key for $1 is not verified. Type /FiSH.aeadverify $1 to compare the verification code.
  fish10.kx.signal reminder $1
}

; Sharing the AEAD key of a channel (+FISH-AEAD1K). The DLL keeps every key and answers
; "<event> <details>". The script sends the notice text, asks the user and shows what happened.
; Offers leave one every 2 seconds. The table reefcrypt.fish.share holds the queue of each
; connection, so that timers never get a nick or a channel.

alias -l fish10.share.signal {
  .signal -n reefcrypt.aeadshare $1-
}

alias -l fish10.share.timer {
  return $+(fish10aeadshare.,$cid,.,$1)
}

alias -l fish10.share.channel.valid {
  return $iif($regex($1,/^[#&][^\x00-\x20\x7f\x2c:]*$/),$true,$false)
}

; $1 command, $2 channel, $3 first nick
alias -l fish10.share.ready {
  if ($status != connected) || (!$fish10.share.channel.valid($2)) || ($3 == $null) {
    echo -a Usage $+ $chr(58) /FiSH. $+ $1 <#channel> <nick> [nick ...]
    return $false
  }
  if (!$fish10.kx.ready) || ($fish10.readonly.told) return $false
  return $true
}

; The code of the AEAD key of a channel, or none.
alias -l fish10.share.code {
  var %code = $gettok($dll(%FiSH_dll,FiSH_AeadVerify,$network $1),1,32)
  if (%code == none) || (($len(%code) == 12) && (%code isnum)) return %code
}

; Why something is not possible. $1 reason, $2 nick, $3 channel, $4 another nick with the same key
alias -l fish10.share.reason {
  if ($1 == locked) return $fish10.locked.reason
  if ($1 == connection) return ReefCrypt cannot encrypt on this connection. WebSocket addresses (ws: and wss:) are not supported, and a connection made before ReefCrypt was loaded has to be opened again.
  if ($1 == none) return you have no AEAD key for $2 $+ . Type /FiSH.aeadkeyx $2 to set one up.
  if ($istok(unverified unconfirmed,$1,32)) {
    var %why = $iif($1 == unverified,your AEAD key for $2 is not verified.,your AEAD key for $2 was marked as verified by a version before 1.3 $+ $chr(44) which also did this after a nick change.)
    if ($4 != $null) var %why = %why The same key is stored for $4 $+ $chr(44) so $2 may be the same person or somebody else.
    return %why Compare the code from /FiSH.aeadverify $2 with $2 by voice or another trusted channel. If it matches $+ $chr(44) type /FiSH.aeadverify $2 confirm
  }
  if ($1 == reused) return your AEAD key for $2 is also stored for a channel or on another network, so it does not show who sent a key. Type /FiSH.aeadkeyx $2 to set up a new one.
  if ($1 == unreadable) return an AEAD key in blow.ini cannot be read.
  if ($1 == nokey) return you have no AEAD key for $3 $+ .
  if ($1 == changed) return the AEAD key for $3 has changed in the meantime.
  if ($1 == channel) return the name of the channel cannot be used: it has invisible characters $+ $chr(44) it can also mean the operators of another channel $+ $chr(44) or blow.ini cannot store it as it is.
  if ($1 == long) return the names are too long for one IRC line.
  if ($1 == full) return too many offers are waiting.
  if ($1 == invalid) return the message is not authentic, was already received, or is older than 10 minutes.
  if ($1 == old) return it is older than another offer, or than the start of this mIRC. If that is wrong, check the clocks of both computers and ask $2 to share the key again.
  if ($1 == version) return it needs a newer version of ReefCrypt.
  if ($1 == flood) return $2 sends too many of them.
  if ($1 == store) return the key could not be saved. Check that blow.ini is writable and that Windows can store the name of the channel.
  if ($1 == replaced) return your AEAD key for $2 has changed since the offer. Ask $2 to share the key again.
  return an internal error occurred.
}

; /FiSH.aeadsharekey <#channel> <nick> [nick ...]
alias FiSH.aeadsharekey {
  if (!$fish10.share.ready(aeadsharekey,$1,$2)) return
  var %code = $fish10.share.code($1)
  if (%code == none) echo -a ReefCrypt has no AEAD key for $1 on $network $+ . Type /FiSH.genaeadkey $1 to create one.
  elseif (%code == $null) echo -a ReefCrypt could not read the AEAD key for $1 $+ .
  else fish10.share.queue $1 %code $2-
}

; $1 channel, $2 code of its key, $3- nicks
alias -l fish10.share.queue {
  var %i = 3, %last = $calc($hget(reefcrypt.fish.share,$+($cid,.last)) + 0), %sent = $calc($hget(reefcrypt.fish.share,$+($cid,.sent)) + 0)
  if ($calc(%last - %sent + $0 - 2) > 20) {
    echo -a ReefCrypt offers a key to at most 20 nicks at once. Nothing was sent.
    return
  }
  while (%i <= $0) {
    inc %last
    hadd -m reefcrypt.fish.share $+($cid,.,%last) $1-2 $gettok($1-,%i,32)
    inc %i
  }
  hadd -m reefcrypt.fish.share $+($cid,.last) %last
  echo -a ReefCrypt offers the AEAD key for $1 on $network (code $fish10.kx.code($2) $+ ). The others need ReefCrypt 1.3 or later and have to accept it.
  if (!$timer($fish10.share.timer(next))) fish10.share.next
}

; The number of offers in the queue that are not for channel $1.
alias -l fish10.share.queued {
  var %i = $calc($hget(reefcrypt.fish.share,$+($cid,.sent)) + 1), %last = $calc($hget(reefcrypt.fish.share,$+($cid,.last)) + 0), %count = 0
  while (%i <= %last) {
    if ($gettok($hget(reefcrypt.fish.share,$+($cid,.,%i)),1,32) != $1) inc %count
    inc %i
  }
  return %count
}

; Removes the offers for channel $1 from the queue: they are for its old key.
alias -l fish10.share.unqueue {
  var %i = $calc($hget(reefcrypt.fish.share,$+($cid,.sent)) + 1), %last = $calc($hget(reefcrypt.fish.share,$+($cid,.last)) + 0), %n = $calc(%i - 1)
  while (%i <= %last) {
    var %item = $hget(reefcrypt.fish.share,$+($cid,.,%i))
    hdel reefcrypt.fish.share $+($cid,.,%i)
    if ($gettok(%item,1,32) != $1) {
      inc %n
      hadd reefcrypt.fish.share $+($cid,.,%n) %item
    }
    inc %i
  }
  if ($hget(reefcrypt.fish.share,$+($cid,.last)) != $null) hadd reefcrypt.fish.share $+($cid,.last) %n
}

; Empty if $2 offers of a new key for channel $1 can be sent, otherwise the reason.
alias -l fish10.share.noroom {
  var %others = $fish10.share.queued($1)
  if ($calc(%others + $2) > 20) return full
  var %result = $dll(%FiSH_dll,FiSH_AeadShare_Room,$cid $network $1 $calc(%others + $2))
  if (%result != ok) return $gettok(%result,2,32)
}

alias -l fish10.share.next {
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($status != connected) || (!$hget(reefcrypt.fish.share)) return
  var %n = $calc($hget(reefcrypt.fish.share,$+($cid,.sent)) + 1)
  tokenize 32 $hget(reefcrypt.fish.share,$+($cid,.,%n))
  if ($3 == $null) {
    hdel -w reefcrypt.fish.share $+($cid,.*)
    return
  }
  hdel reefcrypt.fish.share $+($cid,.,%n)
  hadd reefcrypt.fish.share $+($cid,.sent) %n
  .timer $+ $fish10.share.timer(next) 1 2 fish10.share.next
  fish10.share.offer $1-3
}

; $1 channel, $2 code, $3 nick
alias -l fish10.share.offer {
  var %result = error invalid
  if ($fish10.dh.peer.valid($3)) var %result = $dll(%FiSH_dll,FiSH_AeadShare_Offer,$cid $network $3 $1 $2)
  if ($gettok(%result,1,32) != offer) {
    var %reason = $gettok(%result,2,32)
    echo -a ReefCrypt did not offer the AEAD key for $1 to $3 $+ : $iif(%reason == invalid,this is not a nick of somebody else.,$fish10.share.reason(%reason,$3,$1,$gettok(%result,3,32)))
    fish10.share.signal refused $3 $1 %reason
    return
  }
  .notice $3 $gettok(%result,2-,32)
  echo -a ReefCrypt offered the AEAD key for $1 to $3 $+ . Waiting for an answer.
  fish10.share.signal offered $3 $1
  fish10.share.wait
}

; Reports offers without an answer, and waits for the next one. The DLL also wipes the received
; offers that have expired.
alias -l fish10.share.wait {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  tokenize 32 $dll(%FiSH_dll,FiSH_AeadShare_Unanswered,$cid)
  while ($1 == late) {
    echo -a $2 has not answered the offer of the AEAD key for $3 $+ . $2 may use a version before 1.3, which shows the offer as unreadable text.
    fish10.share.signal unanswered $2-3
    tokenize 32 $dll(%FiSH_dll,FiSH_AeadShare_Unanswered,$cid)
  }
  if ($1 == wait) .timer $+ $fish10.share.timer(late) 1 $calc($2 + 1) fish10.share.wait
}

on ^*:NOTICE:+FISH-AEAD1K *:?:{
  if ($0 != 2) || (!$hget(reefcrypt.fish.runtime,initialized)) || ($network == $null) return
  if (!$fish10.dh.peer.valid($nick)) return
  haltdef
  fish10.share.handle $nick $dll(%FiSH_dll,FiSH_AeadShare_Receive,$cid $network $nick $1-)
}

; $1 nick, $2- answer of FiSH_AeadShare_Receive
alias -l fish10.share.handle {
  if ($2 == offered) {
    if ($4 == newer) echo -a ReefCrypt: $1 now offers another key for $7 $+ . The code of the earlier offer is no longer accepted.
    fish10.share.question $1 $3 $5-6
    fish10.share.signal offer $1 $3-6
    fish10.share.wait
  }
  elseif ($2 == same) {
    if ($5 != $null) .notice $1 $5-
    echo -a ReefCrypt: $1 offered the AEAD key for $4 on $network that you already have (code $fish10.kx.code($3) $+ ).
    fish10.share.signal same $1 $4 $3
  }
  elseif ($2 == accepted) {
    echo -a ReefCrypt: $1 $iif($4 != $null,(offered to $4 $+ )) accepted the AEAD key for $3 on $network $+ .
    fish10.share.signal accepted $1 $3-4
  }
  elseif ($2 == declined) {
    echo -a ReefCrypt: $1 $iif($4 != $null,(offered to $4 $+ )) declined the AEAD key for $3 on $network $+ .
    fish10.share.signal declined $1 $3-4
  }
  elseif ($2 == error) {
    if ($3 == locked) fish10.locked.peer $1 a channel key message
    else echo -a ReefCrypt ignored a channel key message from $1 $+ : $fish10.share.reason($3,$1,,$4)
    fish10.share.signal error $1 $3
  }
}

; What the user has to know, for the text and for the window of the menu. $1 nick, $2 new, legacy
; or replace, $3 code, $4 channel, $5 number of the line
alias -l fish10.share.text {
  if ($5 == 1) return $1 offers you the AEAD key for $4 on $network (code $fish10.kx.code($3) $+ ). Your AEAD key for $1 is verified. $iif($2 == replace,This REPLACES your current AEAD key for $4 $+ .)
  if ($5 == 2) && ($2 == new) && (($gettok($fish10.key.state($4),1,32) == other) || ($dll(%FiSH_dll,FiSH_HasAeadKey10,$4) == 1)) return You have a key for this name $+ $chr(44) or a similar one $+ $chr(44) on another network. If you expected that key to be used here $+ $chr(44) the server may have changed its network name.
  if ($5 == 2) && ($2 == legacy) return You have a Blowfish key for $4 $+ . It is kept, but messages will use the AEAD key.
  if ($5 == 3) && ($me !ison $4) return You are not in $4 $+ .
  if ($5 == 4) && ($regex($4,/[^\x21-\x7e]/)) return The name $4 has letters that are not plain ASCII. Some look like other letters. Check that this is the channel you mean.
}

alias -l fish10.share.question {
  var %i = 1
  while (%i <= 4) {
    var %line = $fish10.share.text($1,$2,$3,$4,%i)
    if (%line != $null) echo -a %line
    inc %i
  }
  echo -a Type /FiSH.aeadacceptkey $1 $4 $3 $iif($2 == replace,replace) to save the key or /FiSH.aeaddeclinekey $1 $4 to decline.
}

; Shows an offer as it is now. $1 nick, $2 channel
alias -l fish10.share.show {
  var %offer = $dll(%FiSH_dll,FiSH_AeadShare_Pending,$cid $network $1-2)
  if ($gettok(%offer,1,32) != error) fish10.share.question $1 %offer
  else echo -a No offer of an AEAD key for $2 from $1 is waiting.
}

; $1 command, $2 nick, $3 channel
alias -l fish10.share.answer.ready {
  if ($status != connected) || (!$fish10.dh.peer.valid($2)) || (!$fish10.share.channel.valid($3)) {
    echo -a Usage $+ $chr(58) /FiSH. $+ $1 <nick> <#channel> $iif($1 == aeadacceptkey,<code> [replace])
    return $false
  }
  return $fish10.kx.ready
}

; /FiSH.aeadacceptkey <nick> <#channel> <code> [replace]
; The code ties the answer to the key that the question was about.
alias FiSH.aeadacceptkey {
  if (!$fish10.share.answer.ready(aeadacceptkey,$1,$2)) || ($fish10.readonly.told) return
  var %replace = $iif($gettok($3-,-1,32) == replace,1,0)
  var %code = $remove($iif(%replace,$deltok($3-,-1,32),$3-),$chr(32))
  if (%code == $null) {
    fish10.share.show $1-2
    return
  }
  if ($len(%code) != 12) || (%code !isnum) {
    echo -a The code has 12 digits.
    return
  }
  var %result = $dll(%FiSH_dll,FiSH_AeadShare_Accept,$cid $network $1-2 %code %replace)
  var %reason = $gettok(%result,2,32)
  if ($gettok(%result,1,32) == ok) {
    if (%reason != $null) .notice $1 $gettok(%result,2-,32)
    fish10.kx.forget $2
    echo -a ReefCrypt saved the AEAD key for $2 on $network that $1 offered (code $fish10.kx.code(%code) $+ ).
    fish10.share.signal saved $1-2 %code
    return
  }
  if (%reason == exists) echo -a ReefCrypt did not save the key: you already have another AEAD key for $2 $+ . Add the word replace to replace it.
  elseif (%reason == changed) echo -a ReefCrypt did not save the key: $1 has offered another key than the one with this code.
  elseif (%reason == conflict) echo -a ReefCrypt did not save the key: your own AEAD key for $2 has changed since the question.
  elseif (%reason != none) echo -a ReefCrypt did not save the AEAD key for $2 $+ : $fish10.share.reason(%reason,$1,$2,$gettok(%result,3,32))
  if ($istok(none exists changed conflict,%reason,32)) fish10.share.show $1-2
  fish10.share.signal kept $1-2 %reason
}

; /FiSH.aeaddeclinekey <nick> <#channel>
alias FiSH.aeaddeclinekey {
  if (!$fish10.share.answer.ready(aeaddeclinekey,$1,$2)) return
  var %result = $dll(%FiSH_dll,FiSH_AeadShare_Decline,$cid $network $1-2)
  if ($gettok(%result,1,32) != ok) {
    echo -a No offer of an AEAD key for $2 from $1 is waiting.
    return
  }
  if ($gettok(%result,2,32) != $null) .notice $1 $gettok(%result,2-,32)
  echo -a ReefCrypt declined the AEAD key for $2 from $1 $+ .
  fish10.share.signal decline $1-2
}

; The nicks of $2- that can receive a key for channel $1. Tells why the others cannot.
alias -l fish10.share.able {
  tokenize 32 $1-
  var %i = 2, %can
  while (%i <= $0) {
    var %nick = $gettok($1-,%i,32), %result = error invalid
    if ($fish10.dh.peer.valid(%nick)) var %result = $dll(%FiSH_dll,FiSH_AeadShare_Check,$network %nick)
    if (%result == ok) var %can = %can %nick
    else echo -a %nick cannot get the new key: $iif($gettok(%result,2,32) == invalid,this is not a nick of somebody else.,$fish10.share.reason($gettok(%result,2,32),%nick,$1,$gettok(%result,3,32)))
    inc %i
  }
  return %can
}

; $1 channel, $2 reason, $3- what the user reads instead of the usual text
alias -l fish10.share.kept {
  echo -a ReefCrypt kept the AEAD key for $1 $+ : $iif($3 != $null,$3-,$fish10.share.reason($2,-,$1))
  fish10.share.signal kept - $1-2
}

; /FiSH.aeadrekey <#channel> <nick> [nick ...]: a new key for the channel, offered to these nicks.
alias FiSH.aeadrekey {
  if (!$fish10.share.ready(aeadrekey,$1,$2)) return
  if ($0 > 21) {
    echo -a ReefCrypt offers a key to at most 20 nicks at once. Nothing was changed.
    return
  }
  var %code = $fish10.share.code($1), %network = $network, %cid = $cid
  if (%code == $null) {
    echo -a ReefCrypt could not read the AEAD key for $1 $+ .
    return
  }
  var %can = $fish10.share.able($1-), %cannot = $2-, %i = 1
  if (%can == $null) {
    fish10.share.kept $1 nobody nobody could get the new one.
    return
  }
  while (%i <= $numtok(%can,32)) {
    var %cannot = $remtok(%cannot,$gettok(%can,%i,32),0,32)
    inc %i
  }
  ; A key that cannot be offered to everybody named here would lock them out.
  var %reason = $fish10.share.noroom($1,$numtok(%can,32))
  if (%reason != $null) {
    fish10.share.kept $1 %reason
    return
  }
  if (!$input($iif(%code == none,Create an AEAD key,Replace the AEAD key) for $1 on %network $+ ? The new key is offered to $+ $chr(58) %can $+ . $iif(%cannot != $null,These cannot get it $+ $chr(58) %cannot $+ .) From now on you write with the new key only. Until somebody accepts it $+ $chr(44) you cannot read each other in $1 $+ .,yw,$active,ReefCrypt)) {
    echo -a ReefCrypt kept the AEAD key for $1 $+ .
    return
  }
  ; Everything may have changed while the question was open.
  if ($cid != %cid) || ($network != %network) || ($status != connected) {
    fish10.share.kept $1 network you are no longer connected to %network $+ .
    return
  }
  if ($fish10.share.able($1,%can) != %can) {
    fish10.share.kept $1 receivers not everybody can get the new one any more. Try again.
    return
  }
  var %reason = $fish10.share.noroom($1,$numtok(%can,32))
  if (%reason != $null) {
    fish10.share.kept $1 %reason
    return
  }
  var %result = $dll(%FiSH_dll,FiSH_AeadShare_Rekey,%cid %network $1 %code $calc($fish10.share.queued($1) + $numtok(%can,32)))
  if ($gettok(%result,1,32) != ok) {
    fish10.share.kept $1 $gettok(%result,2,32)
    return
  }
  fish10.share.unqueue $1
  fish10.kx.forget $1
  echo -a ReefCrypt saved a new AEAD key for $1 on %network $+ .
  fish10.share.signal rekeyed - $1 $gettok(%result,2,32)
  fish10.share.queue $1 $gettok(%result,2,32) %can
}

; Somebody left who got the key from here. $1 nick, $2 channel
alias -l fish10.share.left {
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($network == $null) || ($1 == $me) return
  if ($dll(%FiSH_dll,FiSH_AeadShare_Left,$network $1-2) != 1) return
  echo -a $1 left $2 and still has its AEAD key. To replace the key $+ $chr(58) /FiSH.aeadrekey $2 <nicks>
  fish10.share.signal left $1-2
}

on *:PART:#:fish10.share.left $nick $chan
on *:KICK:#:fish10.share.left $knick $chan

; $1 nick, $2 new nick
alias -l fish10.share.nick {
  if ($network == $null) || ($gettok($dll(%FiSH_dll,FiSH_AeadShare_Nick,$cid $network $1-2),1,32) != dropped) return
  echo -a ReefCrypt dropped the channel key offered by $1 because $1 changed nick to $2 $+ . Ask $2 to share it again.
  fish10.share.signal dropped $1-2
}

; The number of offers of a nick that wait, for the menus.
alias -l fish10.share.waiting {
  if (!$hget(reefcrypt.fish.runtime,initialized)) || (!$fish10.dh.peer.valid($1)) || ($network == $null) return 0
  return $dll(%FiSH_dll,FiSH_AeadShare_Pending,$cid $network $1 0)
}

; Asks about each offer of a nick. The answer counts for the key that the question shows.
alias -l fish10.menu.share.answer {
  if ($fish10.readonly.told) return
  var %i = $fish10.share.waiting($1), %channels
  while (%i > 0) {
    var %channels = $dll(%FiSH_dll,FiSH_AeadShare_Pending,$cid $network $1 %i) %channels
    dec %i
  }
  var %i = 1
  while (%i <= $numtok(%channels,32)) {
    var %channel = $gettok(%channels,%i,32), %offer = $dll(%FiSH_dll,FiSH_AeadShare_Pending,$cid $network $1 %channel)
    var %kind = $gettok(%offer,1,32), %code = $gettok(%offer,2,32)
    if (%kind != error) {
      var %n = 1, %text = $null
      while (%n <= 4) {
        var %text = %text $fish10.share.text($1,%kind,%code,%channel,%n)
        inc %n
      }
      if ($input(%text Save this key?,yq,$active,ReefCrypt)) FiSH.aeadacceptkey $1 %channel %code $iif(%kind == replace,replace)
      else echo -a ReefCrypt did not save the key. Type /FiSH.aeaddeclinekey $1 %channel to tell $1 $+ .
    }
    inc %i
  }
}

alias -l fish10.menu.share.query {
  var %network = $network, %channel = $input(Share the AEAD key of which channel with $1 $+ ?,e,$active,ReefCrypt)
  if (%channel != $null) && ($network == %network) FiSH.aeadsharekey %channel $1
}

; $1 command, $2 channel
alias -l fish10.menu.share.nicks {
  var %network = $network, %nicks = $input(Offer the $iif($1 == aeadrekey,new) AEAD key for $2 to which nicks? Separate them with spaces.,e,$active,ReefCrypt)
  if (%nicks != $null) && ($network == %network) FiSH. $+ $1 $2 %nicks
}

; Somebody else can have this nick from now on, so a code that was shown for it no longer counts.
alias -l fish10.kx.unshow {
  if ($hget(reefcrypt.fish.shown)) hdel reefcrypt.fish.shown $fish10.kx.item($1)
}

alias -l fish10.kx.forget {
  if ($hget(reefcrypt.fish.reminded)) hdel reefcrypt.fish.reminded $fish10.kx.item($1)
  fish10.kx.unshow $1
}

on *:OPEN:?:*:{
  if ($fish10.locked) return
  fish10.kx.remind $target
  if (!$fish10.enabled(%autokeyx)) || (!$hget(reefcrypt.fish.runtime,initialized)) return
  if ($fish10.network == $null) || (!$fish10.dh.peer.valid($target)) return
  if ($fish10.key.state($target) == none) && ($fish10.dh.waiting($target) == $null) FiSH.DH1080_INIT $target
}

on ^*:NICK:{
  ; A running AEAD key exchange never follows a nick change.
  if ($hget(reefcrypt.fish.runtime,initialized)) && ($nick != $me) && ($fish10.dh.peer.valid($nick)) {
    tokenize 32 $dll(%FiSH_dll,FiSH_AeadKx_Cancel,$cid $nick cancelled)
    if ($1 == send) {
      fish10.kx.stop $nick
      .notice $newnick $3-
      echo -a ReefCrypt cancelled the AEAD key exchange with $nick because $nick changed nick to $newnick $+ .
      fish10.kx.signal cancel $nick nick
    }
    fish10.share.nick $nick $newnick
  }
  if ($nick != $me) && ($fish10.kx.item($nick) != $fish10.kx.item($newnick)) {
    fish10.kx.unshow $nick
    fish10.kx.unshow $newnick
  }
  ; Neither does a DH1080 request that waits for the user.
  if ($nick != $me) && ($fish10.dh.waiting($nick) != $null) fish10.dh.ask.expire $fish10.pending.item($nick)
  if (%NickTrack != $null) && (!$fish10.enabled(%NickTrack)) return
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($fish10.network == $null) return
  if ($nick == $me) || ($upper($newnick) == $upper($nick)) return
  ; Never replace a key the new nick already has. While the keys are locked, only the DLL can tell.
  if ($fish10.readonly) .dll %FiSH_dll FiSH_WriteAlias10 $fish10.network $newnick $nick nick
  elseif ($fish10.contact.key($nick)) && (!$fish10.contact.key($newnick)) {
    .dll %FiSH_dll FiSH_WriteAlias10 $fish10.network $newnick $nick nick
  }
  if ($network != $null) .dll %FiSH_dll FiSH_CopyAeadKey10 $network $newnick $nick
}

; Somebody else can take the nick after this.
on *:QUIT:{
  fish10.kx.unshow $nick
  if ($fish10.dh.waiting($nick) != $null) fish10.dh.ask.expire $fish10.pending.item($nick)
}

; The optional outgoing marker changes the local echo only. A quiet /msg still
; passes through the DLL's normal outgoing encryption hook.
on *:INPUT:*:{
  if ($fish10.readonly) && ($status == connected) && (($chan($target) != $null) || ($query($target) != $null)) {
    ; Without this, mIRC would show a line that the DLL does not send.
    var %command = $iif($left($1,1) == $comchar && !$ctrlenter,$true,$false)
    if (!%command) || ($istok($+($comchar,me) $+($comchar,say),$1,32)) {
      if ($dll(%FiSH_dll,FiSH_Master_Status,blocked $iif($fish10.network != $null,$fish10.network,-) $target)) && ($fish10.plain.state($target) != allowed) {
        echo $color(Info text) -t $target *** ReefCrypt: message to $target NOT sent: $fish10.locked.reason
        halt
      }
    }
    if ($fish10.locked) return
  }
  if ($query($target)) && ($left($1,1) != $comchar) fish10.kx.remind $target
  if (!$fish10.enabled(%mark_outgoing)) || ($status != connected) || ($1 == $null) return
  if ($left($1,1) == $comchar) || ($ctrlenter) || ($inpaste) return
  if (($chan($target) == $null) && ($query($target) == $null)) return
  if (!$hget(reefcrypt.fish.runtime,initialized)) || ($fish10.network == $null) return
  if (!$dll(%FiSH_dll,INI_GetBool,process_outgoing 1)) || (!$fish10.contact.key($target)) return
  var %prefix = $fish10.plain.prefix
  var %pfx = $fish10.echo.prefix($target)
  var %line
  if (%prefix != $null) && ($left($1-,$len(%prefix)) === %prefix) {
    ; Plain-prefix message: show the text without the prefix, like the original script.
    var %plain = $mid($1-,$calc($len(%prefix) + 1))
    %line = $chr(60) $+ %pfx $+ $me $+ $chr(62) %plain
  }
  else {
    var %mark = $fish10.marker
    if (%mark_style == 1) %line = $chr(60) $+ %pfx $+ $me $+ $chr(62) $1- $+ $chr(32) $+ %mark
    elseif (%mark_style == 3) %line = $+($chr(2),$chr(3),12,$chr(60),$chr(3),$chr(2)) $+ %pfx $+ $me $+ $+($chr(2),$chr(3),12,$chr(62),$chr(3),$chr(2)) $1-
    else %line = $chr(60) $+ %pfx $+ $me $+ $chr(62) $+ %mark $1-
  }
  .msg $target $1-
  echo $color(Own text) -tlbfm $target %line
  halt
}

; Op/voice symbol for the own nick, shown when mIRC's nick prefix option is on.
alias -l fish10.echo.prefix {
  if ($1 !ischan) return
  if (!$gettok($readini($mircini,n,options,n2),30,44)) return
  if ($me isop $1) || ($me isvoice $1) return $left($nick($1,$me).pnick,1)
}

alias -l fish10.marker {
  var %mark = $noqt($readini(%blow_ini,n,FiSH,mark_encrypted))
  ; Expand the documented marker syntax without evaluating arbitrary INI text.
  while ($regex(%mark,/\$chr\(([0-9]+)\)/i)) {
    var %char = $regml(1)
    var %start = $calc($regml(1).pos - 5)
    var %end = $calc($regml(1).pos + $len(%char) + 1)
    var %replacement = $null
    if (%char isnum 1-65535) %replacement = $chr(%char)
    var %mark = $left(%mark,$calc(%start - 1)) $+ %replacement $+ $mid(%mark,%end)
  }
  var %mark = $replace(%mark,$+($chr(36),$chr(43)),$null)
  var %mark = $regsubex(%mark,/^\x20+|\x20+$/g,$null)
  return $iif(%mark != $null,%mark,$+($chr(2),$chr(3),12,$chr(183),$chr(3),$chr(2)))
}

alias -l fish10.debug.line {
  echo -s ReefCrypt $1-
  if ($1- != $null) aline @FiSH-Debug ReefCrypt $1-
}

; Run a DLL debug export (it echoes to the active window) and copy the echoed
; "Sockets"/"Active networks" lines into @FiSH-Debug so that "fishdebug copy" includes them.
; $1 is the export, $2- the quoted DLL path: alias arguments are split on spaces, quotes included.
alias -l fish10.debug.capture {
  var %win = $active, %before = $line(%win,0)
  .dll $2- $1 0
  var %i = $calc(%before + 1), %max = $line(%win,0)
  while (%i <= %max) {
    var %text = $strip($line(%win,%i))
    if (*** Sockets* iswm %text) || (*** Active networks* iswm %text) aline @FiSH-Debug ReefCrypt $remove(%text,***)
    inc %i
  }
}

alias fishdebug {
  if (!$window(@FiSH-Debug)) window -h @FiSH-Debug
  clear @FiSH-Debug
  var %exe.dir = $nofile($mircexe)
  var %f10dll = %exe.dir $+ fish_10.dll
  var %f10inj = %exe.dir $+ fish_inject.dll
  fish10.debug.line mIRC $version on Windows $os
  fish10.debug.line mIRC dir $mircdir
  fish10.debug.line mIRC exe $mircexe
  fish10.debug.line mIRC ini $mircini
  fish10.debug.line Portable $iif($readini($mircini,n,about,portable),$v1,NotFound)
  fish10.debug.line Startup initialized $iif($hget(reefcrypt.fish.runtime,initialized),yes,no)
  fish10.debug.line Configuration %blow_ini - exists $isfile(%blow_ini)
  fish10.debug.line Engine %f10dll - exists $isfile(%f10dll)
  fish10.debug.line Injector %f10inj - exists $isfile(%f10inj)
  fish10.debug.line md5 fish_10.dll $iif($md5(%f10dll,2),$v1,NotFound)
  fish10.debug.line md5 fish_inject.dll $iif($md5(%f10inj,2),$v1,NotFound)
  fish10.debug.line md5 fish_10.mrc $iif($md5($script,2),$v1,NotFound)
  fish10.debug.line Variables blow_ini= $+ %blow_ini FiSH_dll= $+ %FiSH_dll
  fish10.debug.line SSL ready $sslready
  fish10.debug.line SSL mode $iif($readini($mircini,n,ssl,load),$v1,default)
  fish10.debug.line SSL version $sslversion
  fish10.debug.line Connection $status $fish10.network SSL $ssl
  if ($hget(reefcrypt.fish.runtime,initialized)) {
    fish10.debug.line ReefCrypt version $dll(%FiSH_dll,FiSH_GetReleaseVersion,$null)
    fish10.debug.line $dll(%FiSH_dll,FiSH_GetVersion,$null)
    fish10.debug.line $dll($qt(%f10inj),FiSH_GetInjectVersion,$null)
    var %hybrid = $dll(%FiSH_dll,FiSH_AeadKx_Hybrid,$null)
    fish10.debug.line OpenSSL loaded by mIRC $gettok(%hybrid,3,32) $+ $chr(44) ML-KEM-768 $gettok(%hybrid,1,32) $+ $chr(44) aead_keyx_hybrid $gettok(%hybrid,2,32)
    fish10.debug.capture NetworkDebugInfo %FiSH_dll
    fish10.debug.capture InjectDebugInfo $qt(%f10inj)
    fish10.debug.line Master password $fish10.master.status $+ $chr(44) Argon2id $dll(%FiSH_dll,FiSH_Master_Status,argon2id)
    ; "none" is the answer for a nick without a key where sharing is possible.
    var %share = $gettok($dll(%FiSH_dll,FiSH_AeadShare_Check,$iif($network != $null,$network,-) -),2,32)
    fish10.debug.line Channel key sharing on this connection $iif(%share == none,possible,not possible $+($chr(40),%share,$chr(41)))
    if ($fish10.readonly) {
      fish10.debug.line Test result $fish10.master.status $+ $chr(44) no key can be saved in this state
      goto tested
    }
    ; Self-test: write a temporary key to blow.ini, read it back, then delete it.
    var %f1 = fishdebug, %f2 = $rand(0,9999)
    var %written = $dll(%FiSH_dll,FiSH_WriteKey10,NULL %f1 %f2 HelloWorld)
    fish10.debug.line Test write key to blow.ini $iif(%written == ok,ok,failed)
    var %readback = $dll(%FiSH_dll,FiSH_GetKey10,%f1 %f2)
    fish10.debug.line Test read back, expecting HelloWorld $+ $chr(58) $iif(%readback != $null,%readback,NotFound)
    var %removed = $dll(%FiSH_dll,FiSH_DelKey10,%f1 %f2)
    fish10.debug.line Test key removed from blow.ini $iif(%removed == ok,ok,failed)
    fish10.debug.line Test result $iif(%readback == HelloWorld,passed,FAILED)
  }
  :tested
  if ($1 == copy) {
    clipboard -n $line(@FiSH-Debug,1)
    var %i = 2
    while (%i <= $line(@FiSH-Debug,0)) {
      clipboard -an $line(@FiSH-Debug,%i)
      inc %i
    }
  }
  window -c @FiSH-Debug
}

; Asks GitHub for the latest stable release, only when the user asks for it. Nothing is downloaded or installed.
alias FiSH.checkupdate {
  if (!$hget(reefcrypt.fish.runtime,initialized)) {
    echo -a ReefCrypt is not loaded.
    return
  }
  echo -a ReefCrypt is looking for a new version on GitHub.
  if (!$urlget(https://api.github.com/repos/samhan-io/ReefCrypt/releases/latest,gb,&reefcrypt.update,fish10.update.done)) fish10.update.failed
}

alias -l fish10.update.page return https://github.com/samhan-io/ReefCrypt/releases/latest

alias -l fish10.update.failed {
  echo -a ReefCrypt could not look for a new version. Check it yourself: $fish10.update.page
}

; 1.2.3 or 1.2.3-rc1 as a number that can be compared.
alias -l fish10.update.number {
  var %n = $gettok($1,1,45)
  return $calc($gettok(%n,1,46) * 1000000 + $gettok(%n,2,46) * 1000 + $gettok(%n,3,46))
}

alias -l fish10.update.done {
  if ($urlget($1).state != ok) goto failed
  var %pos = $bfind(&reefcrypt.update,1,"tag_name").text
  if (!%pos) goto failed
  ; Only a plain version number is taken from the answer. The link is always our own.
  if (!$regex(reefcrypt.update,$bvar(&reefcrypt.update,%pos,60).text,/^"tag_name":\s*"v(\d\d?\d?\.\d\d?\d?\.\d\d?\d?)"/)) goto failed
  var %latest = $regml(reefcrypt.update,1)
  var %installed = $dll(%FiSH_dll,FiSH_GetReleaseVersion,$null)
  var %new = $fish10.update.number(%latest), %old = $fish10.update.number(%installed)
  if (%old == 0) echo -a This is a development build of ReefCrypt. The latest release is %latest $+ : $fish10.update.page
  elseif (%new > %old) || ((%new == %old) && (- isin %installed)) echo -a ReefCrypt %latest is available, you have %installed $+ . Download: $fish10.update.page
  elseif (%new == %old) echo -a ReefCrypt %installed is up to date.
  else echo -a You have ReefCrypt %installed $+ . The latest stable release is %latest $+ .
  return
  :failed
  fish10.update.failed
}

alias -l fish10.menu.target {
  if ($menu == nicklist) return $1
  if ($menu == channel) return $chan
  ; After a click on a nick in the text, $1 is that nick, also the own one, and not the contact.
  if ($menu == query) && ($menucontext == hotlink) && ($query($active)) return $active
  if ($menu == query) return $fish10.context($1)
}

alias -l fish10.menu.setkey {
  if (!$fish10.target.valid($1)) || ($fish10.readonly.told) return
  var %key = $input(Enter a key. Use cbc: at the beginning for CBC.,ep,$active,ReefCrypt)
  if (%key != $null) FiSH.setkey_utf8 $1 %key
}

alias -l fish10.menu.setkey.ansi {
  if (!$fish10.target.valid($1)) || ($fish10.readonly.told) return
  var %key = $input(Enter a key. Use cbc: at the beginning for CBC.,ep,$active,ReefCrypt)
  if (%key != $null) FiSH.setkey $1 %key
}

alias -l fish10.menu.alias {
  if (!$fish10.target.valid($1)) || ($fish10.readonly.told) return
  var %source = $input(Use the key from which channel or nick?,e,$active,ReefCrypt)
  if (%source != $null) FiSH.usechankey $1 %source
}

alias -l fish10.menu.prefix {
  var %prefix = $input(Enter the plaintext prefix.,e,$active,ReefCrypt,$regsubex($fish10.plain.prefix,/\x20+$/,$null))
  if (%prefix != $null) FiSH.prefix %prefix
}

alias -l fish10.menu.prefix.off {
  fish10.ini.set plain_prefix $qt($null)
}

alias -l fish10.menu.marker {
  var %mark = $input(Enter a marker for encrypted messages.,e,$active,ReefCrypt,$noqt($readini(%blow_ini,n,FiSH,mark_encrypted)))
  if (%mark != $null) fish10.ini.set mark_encrypted $qt(%mark)
}

; [On]/[Off] labels for menu items.
alias -l fish10.flag {
  return $iif($fish10.enabled($1),[On],[Off])
}

alias -l fish10.opt.state {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  return $iif($dll(%FiSH_dll,INI_GetBool,$1 $2) == 1,[On],[Off])
}

alias -l fish10.contact.state {
  if (!$fish10.target.valid($1)) || (!$hget(reefcrypt.fish.runtime,initialized)) return
  if ($fish10.network == $null) return
  return $iif($dll(%FiSH_dll,INI_GetSectionBool,$fish10.network $1 $2 $3) == 1,[On],[Off])
}

alias -l fish10.mark.default {
  return $iif($readini(%blow_ini,n,FiSH,mark_encrypted),1,0)
}

alias -l fish10.option.toggle {
  if (!$hget(reefcrypt.fish.runtime,initialized)) return
  var %current = $dll(%FiSH_dll,INI_GetBool,$1 $2)
  .dll %FiSH_dll INI_SetBool $1 $iif(%current == 1,0,1)
}

alias -l fish10.contact.toggle {
  if (!$fish10.target.valid($1)) || (!$fish10.ready) return
  var %current = $dll(%FiSH_dll,INI_GetSectionBool,$fish10.network $1 $2 $3)
  .dll %FiSH_dll INI_SetSectionBool $fish10.network $1 $2 $iif(%current == 1,0,1)
}

; The simple menu keeps the common entries. It is off unless the user turns it on.
alias -l fish10.menu.simple {
  return $fish10.enabled(%simple_menu)
}

alias -l fish10.menu.aeadkey {
  if (!$fish10.target.valid($1)) || (!$hget(reefcrypt.fish.runtime,initialized)) || ($network == $null) return $false
  return $iif($dll(%FiSH_dll,FiSH_AeadVerify,$network $1) != none,$true,$false)
}

; mIRC hides a submenu whose title is empty, so only one of the two menus below shows.
menu status,channel,query,nicklist {
  $iif($fish10.menu.simple,ReefCrypt)
  .$iif($fish10.dh.peer.valid($fish10.menu.target($1)),Start AEAD key exchange):FiSH.aeadkeyx $fish10.menu.target($1)
  .$iif($fish10.kx.status($fish10.menu.target($1)) == wait_accept,Accept AEAD key exchange):FiSH.aeadaccept $fish10.menu.target($1)
  .$iif($fish10.kx.status($fish10.menu.target($1)) == wait_accept,Decline AEAD key exchange):FiSH.aeaddecline $fish10.menu.target($1)
  .$iif($istok(wait_reply wait_ct wait_confirm wait_ek wait_reveal,$fish10.kx.status($fish10.menu.target($1)),32),Cancel AEAD key exchange):FiSH.aeadcancel $fish10.menu.target($1)
  .$iif($fish10.dh.peer.valid($fish10.menu.target($1)),Start key exchange with an older client):FiSH.DH1080_INIT $fish10.menu.target($1)
  .$iif($fish10.dh.waiting($fish10.menu.target($1)) != $null,Accept key exchange with an older client):FiSH.dhaccept $fish10.menu.target($1)
  .$iif($fish10.dh.waiting($fish10.menu.target($1)) != $null,Decline key exchange with an older client):FiSH.dhdecline $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Verify AEAD key):FiSH.aeadverify $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Mark AEAD key as verified):fish10.menu.aeadverify $fish10.menu.target($1)
  .$iif($istok(blocked allowed,$fish10.plain.state($fish10.menu.target($1)),32),Allow plain text here $iif($fish10.plain.state($fish10.menu.target($1)) == allowed,[On],[Off])):FiSH.allowplain $fish10.menu.target($1) $iif($fish10.plain.state($fish10.menu.target($1)) == allowed,off)
  .$iif($fish10.share.waiting($fish10.menu.target($1)) > 0,Answer an offered channel key):fish10.menu.share.answer $fish10.menu.target($1)
  .$iif($menu == nicklist && $fish10.menu.aeadkey($chan),Share the AEAD key of this channel):FiSH.aeadsharekey $chan $1-
  .$iif($menu == query,Share the AEAD key of a channel):fish10.menu.share.query $fish10.menu.target($1)
  .$iif($menu == channel && $fish10.menu.aeadkey($chan),Share this AEAD key):fish10.menu.share.nicks aeadsharekey $chan
  .$iif($menu == channel,New AEAD key for the members):fish10.menu.share.nicks aeadrekey $chan
  .$iif($fish10.menu.target($1),Show the key):FiSH.showkey $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Remove the key):FiSH.removekey $fish10.menu.target($1)
  .$iif($fish10.menu.aeadkey($fish10.menu.target($1)),Remove AEAD key):FiSH.removeaeadkey $fish10.menu.target($1)
  .List keys:FiSH.listkeys
  .Master password
  ..$iif($fish10.master.status == locked,Unlock the keys):FiSH.unlock
  ..$iif($fish10.master.status == unlocked,Lock the keys):FiSH.lock
  ..$iif($fish10.master.status == off,Set a master password):FiSH.masterpassword set
  ..$iif($istok(locked unlocked,$fish10.master.status,32),Change the master password):FiSH.masterpassword change
  ..$iif($istok(locked unlocked,$fish10.master.status,32),Remove the master password):FiSH.masterpassword remove
  .-
  .Preferences
  ..Simple menu $fish10.flag(%simple_menu):set %simple_menu Off
  .Check for a new version:FiSH.checkupdate
  .About ReefCrypt - based on FiSH 10 by flakes and FiSH 1.30 by RXD:run https://samhan-io.github.io/ReefCrypt/

  $iif($fish10.menu.simple,$null,ReefCrypt)
  .$iif($fish10.menu.target($1),Set key (UTF-8)):fish10.menu.setkey $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Set key (ANSI)):fish10.menu.setkey.ansi $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Show the key):FiSH.showkey $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Remove the key):FiSH.removekey $fish10.menu.target($1)
  .$iif($fish10.menu.target($1),Use another contact's key):fish10.menu.alias $fish10.menu.target($1)
  .$iif($istok(blocked allowed,$fish10.plain.state($fish10.menu.target($1)),32),Allow plain text here $iif($fish10.plain.state($fish10.menu.target($1)) == allowed,[On],[Off])):FiSH.allowplain $fish10.menu.target($1) $iif($fish10.plain.state($fish10.menu.target($1)) == allowed,off)
  .$iif($fish10.menu.target($1),AEAD)
  ..Set AEAD key:FiSH.setaeadkey $fish10.menu.target($1)
  ..Generate AEAD key:FiSH.genaeadkey $fish10.menu.target($1)
  ..Remove AEAD key:FiSH.removeaeadkey $fish10.menu.target($1)
  ..-
  ..$iif($fish10.dh.peer.valid($fish10.menu.target($1)),Start AEAD key exchange):FiSH.aeadkeyx $fish10.menu.target($1)
  ..$iif($fish10.kx.status($fish10.menu.target($1)) == wait_accept,Accept AEAD key exchange):FiSH.aeadaccept $fish10.menu.target($1)
  ..$iif($fish10.kx.status($fish10.menu.target($1)) == wait_accept,Decline AEAD key exchange):FiSH.aeaddecline $fish10.menu.target($1)
  ..$iif($istok(wait_reply wait_ct wait_confirm wait_ek wait_reveal,$fish10.kx.status($fish10.menu.target($1)),32),Cancel AEAD key exchange):FiSH.aeadcancel $fish10.menu.target($1)
  ..Verify AEAD key:FiSH.aeadverify $fish10.menu.target($1)
  ..Mark AEAD key as verified:fish10.menu.aeadverify $fish10.menu.target($1)
  ..-
  ..$iif($fish10.share.waiting($fish10.menu.target($1)) > 0,Answer an offered channel key):fish10.menu.share.answer $fish10.menu.target($1)
  ..$iif($menu == nicklist && $fish10.menu.aeadkey($chan),Share the AEAD key of this channel):FiSH.aeadsharekey $chan $1-
  ..$iif($menu == query,Share the AEAD key of a channel):fish10.menu.share.query $fish10.menu.target($1)
  ..$iif($menu == channel && $fish10.menu.aeadkey($chan),Share this AEAD key):fish10.menu.share.nicks aeadsharekey $chan
  ..$iif($menu == channel,New AEAD key for the members):fish10.menu.share.nicks aeadrekey $chan
  .$iif($fish10.dh.peer.valid($fish10.menu.target($1)),Start key exchange):keyx $fish10.menu.target($1)
  .$iif($fish10.dh.waiting($fish10.menu.target($1)) != $null,Accept key exchange):FiSH.dhaccept $fish10.menu.target($1)
  .$iif($fish10.dh.waiting($fish10.menu.target($1)) != $null,Decline key exchange):FiSH.dhdecline $fish10.menu.target($1)
  .$iif($fish10.dh.peer.valid($fish10.menu.target($1)),CBC key exchange $fish10.contact.state($fish10.menu.target($1),dh1080_cbc,1)):fish10.contact.toggle $fish10.menu.target($1) dh1080_cbc 1
  .$iif($menu == channel,Topic encryption $fish10.contact.state($fish10.menu.target($1),encrypt_topic,0)):fish10.contact.toggle $fish10.menu.target($1) encrypt_topic 0
  .$iif($fish10.menu.target($1),Incoming marker for this contact $fish10.contact.state($fish10.menu.target($1),mark_encrypted,$fish10.mark.default)):fish10.contact.toggle $fish10.menu.target($1) mark_encrypted $fish10.mark.default
  .List keys:FiSH.listkeys
  .Master password
  ..$iif($fish10.master.status == locked,Unlock the keys):FiSH.unlock
  ..$iif($fish10.master.status == unlocked,Lock the keys):FiSH.lock
  ..$iif($fish10.master.status == off,Set a master password):FiSH.masterpassword set
  ..$iif($istok(locked unlocked,$fish10.master.status,32),Change the master password):FiSH.masterpassword change
  ..$iif($istok(locked unlocked,$fish10.master.status,32),Remove the master password):FiSH.masterpassword remove
  .Preferences
  ..Simple menu $fish10.flag(%simple_menu):set %simple_menu On
  ..-
  ..Decrypt incoming $fish10.opt.state(process_incoming,1):fish10.option.toggle process_incoming 1
  ..Encrypt outgoing $fish10.opt.state(process_outgoing,1):fish10.option.toggle process_outgoing 1
  ..Encrypt ACTION $fish10.opt.state(encrypt_action,0):fish10.option.toggle encrypt_action 0
  ..Encrypt NOTICE $fish10.opt.state(encrypt_notice,0):fish10.option.toggle encrypt_notice 0
  ..Auto-KeyXchange $fish10.flag(%autokeyx):set %autokeyx $iif($fish10.enabled(%autokeyx),Off,On)
  ..NickTracker $fish10.flag(%NickTrack):set %NickTrack $iif($fish10.enabled(%NickTrack),Off,On)
  ..Set local IP after connecting $fish10.flag(%autoset_localip):set %autoset_localip $iif($fish10.enabled(%autoset_localip),Off,On)
  ..Set plaintext prefix:fish10.menu.prefix
  ..Disable plaintext prefix:fish10.menu.prefix.off
  ..Set encryption marker:fish10.menu.marker
  ..Incoming marker
  ...After message:fish10.ini.set mark_position 1
  ...Before message:fish10.ini.set mark_position 2
  ...Off:fish10.ini.set mark_position 0
  ..Outgoing marker $fish10.flag(%mark_outgoing)
  ...After message:set %mark_outgoing On | set %mark_style 1
  ...Before message:set %mark_outgoing On | set %mark_style 2
  ...Bold nickname:set %mark_outgoing On | set %mark_style 3
  ...Off:set %mark_outgoing Off
  .Show public IP:FiSH.showmyip
  .Open blow.ini:run $qt(%blow_ini)
  .Show diagnostics:fishdebug
  .Copy diagnostics:fishdebug copy
  .-
  .Check for a new version:FiSH.checkupdate
  .About ReefCrypt - based on FiSH 10 by flakes and FiSH 1.30 by RXD:run https://samhan-io.github.io/ReefCrypt/
}
