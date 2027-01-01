"""Minimal IRC server for ReefCrypt end-to-end tests.

Single network "TestNet" on 127.0.0.1 (default port 6667). Supports enough of RFC 1459 for mIRC:
registration, PING/PONG, JOIN/PART/KICK/QUIT, PRIVMSG/NOTICE to nicks and channels,
NICK changes, TOPIC (cut at TOPICLEN), and stubs for MODE/WHO/USERHOST/ISON.
Every raw line received or sent is appended to the log file (default wire.log), so
tests can check what actually travelled over the network.

An optional filter file (<logfile>.filter), read for every message to a nick, plays a hostile
server. Each line is "<drop|tamper|delay|downgrade> <text prefix> [n]": drop loses the message,
tamper changes one character near its end, delay delivers it 3 seconds late, downgrade turns a
DHAEAD2_ message into its DHAEAD1_ form. With n, only the n-th matching message is concerned,
counted since the file was written.

A play file (<logfile>.play) makes the server send lines of its own, like a bouncer that plays
back old messages. Each line is "<nick> <raw line>". The file is deleted once it is read, so write
it under another name and rename it.

A play file (<logfile>.play) makes the server send lines of its own. Each line is
"<nick> <raw line>". The file is deleted once it is read, so write it under another name and
rename it.

Usage: python ircd.py [logfile] [--port N]
"""
import argparse
import base64
import os
import socket
import threading
import time

_ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
_ap.add_argument("log", nargs="?", default="wire.log")
_ap.add_argument("--port", type=int, default=6667)
_args = _ap.parse_args()

HOST, PORT, NET, SRV = "127.0.0.1", _args.port, "TestNet", "irc.test"
TOPICLEN = 307
LOG = _args.log
lock = threading.RLock()
clients = {}      # nick.lower() -> Client
channels = {}     # chan.lower() -> {"name":..., "members": set(nick.lower()), "topic": str}


def log(direction, who, line):
    with lock, open(LOG, "a", encoding="utf-8", errors="replace") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {direction} {who}: {line}\n")


filter_counts = {}


def filter_action(text):
    try:
        stamp = os.stat(LOG + ".filter").st_mtime_ns
        with open(LOG + ".filter", encoding="ascii") as f:
            rules = [line.split() for line in f]
    except OSError:
        return None
    for r in rules:
        if len(r) not in (2, 3) or not text.startswith(r[1]):
            continue
        if len(r) == 3:
            key = (stamp, *r)
            filter_counts[key] = filter_counts.get(key, 0) + 1
            if filter_counts[key] != int(r[2]):
                continue
        return r[0]
    return None


def downgrade(msg):
    """DHAEAD2_X <body> -> DHAEAD1_X <body with version 1>."""
    head, payload = msg.replace(":DHAEAD2_", ":DHAEAD1_", 1).rsplit(" ", 1)
    body = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    return head + " " + base64.urlsafe_b64encode(b"\x01" + body[1:]).decode().rstrip("=")


def play():
    """Sends the lines of the play file, once."""
    while True:
        time.sleep(0.1)
        try:
            with open(LOG + ".play", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
                lines = f.read().split("\n")
            os.remove(LOG + ".play")
        except OSError:
            continue
        for line in lines:
            nick, _, raw = line.rstrip("\r").partition(" ")
            with lock:
                peer = clients.get(nick.lower())
            if peer and raw:
                peer.send(raw)


class Client(threading.Thread):
    def __init__(self, sock):
        super().__init__(daemon=True)
        self.sock, self.nick, self.user, self.registered = sock, None, None, False
        self.buf = b""

    def prefix(self):
        return f"{self.nick}!{self.user or 'u'}@127.0.0.1"

    def send(self, line):
        log("<<", self.nick or "?", line)
        try:
            self.sock.sendall(line.encode("utf-8", "surrogateescape") + b"\r\n")
        except OSError:
            pass

    def num(self, code, *args):
        self.send(f":{SRV} {code} {self.nick or '*'} " + " ".join(args))

    def run(self):
        try:
            while True:
                data = self.sock.recv(4096)
                if not data:
                    break
                self.buf += data
                while b"\n" in self.buf:
                    raw, self.buf = self.buf.split(b"\n", 1)
                    line = raw.rstrip(b"\r").decode("utf-8", "surrogateescape")
                    if line:
                        log(">>", self.nick or "?", line)
                        self.handle(line)
        except OSError:
            pass
        finally:
            self.quit("Connection closed")

    def handle(self, line):
        if line.startswith("@"):
            line = line.split(" ", 1)[1] if " " in line else ""
        trailing = None
        if " :" in line:
            line, trailing = line.split(" :", 1)
        parts = line.split()
        if not parts:
            return
        cmd, args = parts[0].upper(), parts[1:]
        if trailing is not None:
            args.append(trailing)
        getattr(self, "c_" + cmd, self.c_unknown)(args)

    def c_unknown(self, args):
        pass

    def c_CAP(self, args):
        if args and args[0].upper() == "LS":
            self.send(f":{SRV} CAP * LS :")

    def c_PASS(self, args):
        pass

    def c_NICK(self, args):
        if not args:
            return
        new = args[0]
        with lock:
            if new.lower() in clients and clients[new.lower()] is not self:
                self.num("433", new, ":Nickname is already in use")
                return
            old = self.nick
            if old:
                clients.pop(old.lower(), None)
            clients[new.lower()] = self
            if old and self.registered:
                msg = f":{old}!{self.user}@127.0.0.1 NICK :{new}"
                seen = {self}
                for ch in channels.values():
                    if old.lower() in ch["members"]:
                        ch["members"].discard(old.lower())
                        ch["members"].add(new.lower())
                        for m in ch["members"]:
                            seen.add(clients[m])
                for c in seen:
                    c.send(msg)
            self.nick = new
        self.try_register()

    def c_USER(self, args):
        self.user = args[0] if args else "u"
        self.try_register()

    def try_register(self):
        if self.registered or not self.nick or not self.user:
            return
        self.registered = True
        self.num("001", f":Welcome to {NET} {self.prefix()}")
        self.num("002", f":Your host is {SRV}")
        self.num("003", ":This server was created today")
        self.num("004", SRV, "test", "io", "ntk")
        self.num("005", f"NETWORK={NET}", "CHANTYPES=#&", "PREFIX=(ov)@+", "STATUSMSG=@+", "CASEMAPPING=ascii",
                 ":are supported by this server")
        self.num("005", f"TOPICLEN={TOPICLEN}", ":are supported by this server")
        self.num("422", ":MOTD File is missing")

    def c_PING(self, args):
        self.send(f":{SRV} PONG {SRV} :{args[0] if args else ''}")

    def c_PONG(self, args):
        pass

    def c_JOIN(self, args):
        for name in (args[0] if args else "").split(","):
            if not name or name[0] not in "#&":
                continue
            with lock:
                ch = channels.setdefault(name.lower(), {"name": name, "members": set(), "topic": ""})
                first = not ch["members"]
                ch["members"].add(self.nick.lower())
                msg = f":{self.prefix()} JOIN :{ch['name']}"
                for m in ch["members"]:
                    clients[m].send(msg)
                if ch["topic"]:
                    self.num("332", ch["name"], ":" + ch["topic"])
                names = " ".join(("@" if first and m == self.nick.lower() else "") + clients[m].nick
                                 for m in ch["members"])
            self.num("353", "=", ch["name"], ":" + names)
            self.num("366", ch["name"], ":End of /NAMES list.")

    def c_PART(self, args):
        if not args:
            return
        with lock:
            ch = channels.get(args[0].lower())
            if ch and self.nick.lower() in ch["members"]:
                msg = f":{self.prefix()} PART {ch['name']}"
                for m in ch["members"]:
                    clients[m].send(msg)
                ch["members"].discard(self.nick.lower())

    def c_KICK(self, args):
        # Everybody may kick.
        with lock:
            ch = channels.get(args[0].lower()) if len(args) >= 2 else None
            if ch and args[1].lower() in ch["members"]:
                msg = f":{self.prefix()} KICK {ch['name']} {args[1]} :{args[2] if len(args) > 2 else self.nick}"
                for m in ch["members"]:
                    clients[m].send(msg)
                ch["members"].discard(args[1].lower())

    def relay(self, cmd, args):
        if len(args) < 2:
            return
        for target in args[0].split(","):
            msg = f":{self.prefix()} {cmd} {target} :{args[1]}"
            with lock:
                if target[:1] in "#&@+":
                    # @#chan and +#chan (STATUSMSG) reach everybody here, not only operators.
                    ch = channels.get(target.lower().lstrip("@+"))
                    if ch:
                        for m in ch["members"]:
                            if m != self.nick.lower():
                                clients[m].send(msg)
                elif target.lower() in clients:
                    peer, action = clients[target.lower()], filter_action(args[1])
                    if action == "drop":
                        log("--", "filter", "dropped " + msg)
                    elif action == "downgrade":
                        peer.send(downgrade(msg))
                    elif action == "delay":
                        threading.Timer(3, peer.send, [msg]).start()
                    elif action == "tamper":
                        # Not the last character, whose unused bits must stay zero.
                        peer.send(msg[:-5] + ("B" if msg[-5] == "A" else "A") + msg[-4:])
                    else:
                        peer.send(msg)
                elif cmd == "PRIVMSG":
                    self.num("401", target, ":No such nick/channel")

    def c_PRIVMSG(self, args):
        self.relay("PRIVMSG", args)

    def c_NOTICE(self, args):
        self.relay("NOTICE", args)

    # "CPRIVMSG nick #channel :text" of an operator arrives as an ordinary message.
    def c_CPRIVMSG(self, args):
        if len(args) == 3:
            self.relay("PRIVMSG", [args[0], args[2]])

    def c_CNOTICE(self, args):
        if len(args) == 3:
            self.relay("NOTICE", [args[0], args[2]])

    def c_TOPIC(self, args):
        if len(args) < 2:
            ch = channels.get(args[0].lower()) if args else None
            if ch and ch["topic"]:
                self.num("332", ch["name"], ":" + ch["topic"])
            elif ch:
                self.num("331", ch["name"], ":No topic is set")
            return
        with lock:
            ch = channels.get(args[0].lower())
            if ch:
                ch["topic"] = args[1].encode("utf-8", "surrogateescape")[:TOPICLEN].decode("utf-8", "surrogateescape")
                msg = f":{self.prefix()} TOPIC {ch['name']} :{ch['topic']}"
                for m in ch["members"]:
                    clients[m].send(msg)

    def c_MODE(self, args):
        if not args or args[0][:1] not in "#&":
            return
        if len(args) == 1:
            self.num("324", args[0], "+nt")
            return
        # Any mode change is announced and nothing is checked or stored.
        with lock:
            ch = channels.get(args[0].lower())
            if ch:
                for m in ch["members"]:
                    clients[m].send(f":{self.prefix()} MODE {ch['name']} {' '.join(args[1:])}")

    def c_WHO(self, args):
        self.num("315", args[0] if args else "*", ":End of /WHO list.")

    def c_USERHOST(self, args):
        self.num("302", ":" + " ".join(f"{n}=+u@127.0.0.1" for n in args if n.lower() in clients))

    def c_ISON(self, args):
        self.num("303", ":" + " ".join(n for n in " ".join(args).split() if n.lower() in clients))

    def c_QUIT(self, args):
        self.quit(args[0] if args else "Quit")

    def quit(self, reason):
        with lock:
            if not self.nick or clients.get(self.nick.lower()) is not self:
                return
            clients.pop(self.nick.lower(), None)
            msg = f":{self.prefix()} QUIT :{reason}"
            seen = set()
            for ch in channels.values():
                if self.nick.lower() in ch["members"]:
                    ch["members"].discard(self.nick.lower())
                    seen.update(clients[m] for m in ch["members"])
            for c in seen:
                c.send(msg)
        try:
            self.sock.close()
        except OSError:
            pass


def play():
    """Sends the lines of the play file, once."""
    while True:
        time.sleep(0.1)
        try:
            with open(LOG + ".play", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
                lines = f.read().split("\n")
            os.remove(LOG + ".play")
        except OSError:
            continue
        for line in lines:
            nick, _, raw = line.rstrip("\r").partition(" ")
            with lock:
                peer = clients.get(nick.lower())
            if peer and raw:
                peer.send(raw)


def main():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen()
    threading.Thread(target=play, daemon=True).start()
    log("--", "server", f"listening on {HOST}:{PORT}")
    while True:
        s, _ = srv.accept()
        Client(s).start()


if __name__ == "__main__":
    main()
