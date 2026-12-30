; Test instrumentation: records what this mIRC instance sees, after ReefCrypt
; decryption, in events.log next to mirc.exe. Loaded by run-mirc-e2e.ps1.
alias -l tlog write $qt($mircdir $+ events.log) $asctime(HH:nn:ss) $1-

on *:CONNECT:{ tlog CONNECT $me $network }
on *:TEXT:*:*:{ tlog TEXT $nick $iif($chan,$chan,query) $1- }
on *:ACTION:*:*:{ tlog ACTION $nick $iif($chan,$chan,query) $1- }
on *:NOTICE:*:*:{ tlog NOTICE $nick $1- }
on *:TOPIC:#:{ tlog TOPIC $nick $chan $1- }
raw 332:*:{ tlog N332 $2- }
raw 322:*:{ tlog N322 $2- }
on *:NICK:{ tlog NICK $nick $newnick }
on *:SIGNAL:reefcrypt.aeadkx:{ tlog AEADKX $1- }
on *:SIGNAL:reefcrypt.aeadshare:{ tlog AEADSHARE $1- }
