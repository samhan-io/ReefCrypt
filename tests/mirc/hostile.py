"""Test server for the recognition of IRC connections (S37 to S39 and S48 of run-mirc-e2e.ps1).

Every --serve NAME:PORT opens a port on 127.0.0.1 whose connections behave as NAME says. NAME is one or
more words joined by "+":

  tls        TLS from the start (TLS 1.2, the greeting follows the handshake in the same packet)
  tls13      TLS 1.3 from the start
  starttls   offers STARTTLS in plain text, and floods before it accepts
  nostarttls offers STARTTLS, floods, and refuses it
  socks4, socks5, http    a proxy that answers in single bytes and plays the IRC server itself
  longproxy  with one of the proxies: a long answer in one packet, with the greeting behind it
  splitproxy with one of the proxies: the usual answer in two parts, with a pause between them
  ws         IRC over WebSocket, also with TLS
  flood      sends more than 8 KB as soon as the connection is open
  ping       sends PING, like an HTTP request and with NUL, as soon as the connection is open
  early      sends a message with a false mark as soon as the connection is open
  half       sends half a line as soon as the connection is open, and the rest after the first data
  other      the network is called OtherNet
  unnamed    the server sends no network name
  echo       not IRC: returns every byte
  web        not IRC: answers every HTTP request with the file --body

The rest is a small IRC server that announces the network TestNet, or what NAME says, lets everybody
join and answers nobody. Every line that a client sends is written to the log as "NAME >> line".

Usage: python hostile.py LOG [--cert PEM] [--body FILE] --serve NAME:PORT ...
"""
import argparse
import base64
import hashlib
import select
import socket
import ssl
import struct
import threading
import time

ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
ap.add_argument("log")
ap.add_argument("--cert")
ap.add_argument("--body")
ap.add_argument("--serve", action="append", required=True)
args = ap.parse_args()
SRV = "irc.test"
FLOOD = b"".join(b":%s NOTICE * :*** welcome %04d %s\r\n" % (SRV.encode(), i, b"x" * 60) for i in range(100))
lock = threading.Lock()


def log(name, mark, text):
    with lock, open(args.log, "a", encoding="utf-8", errors="replace") as f:
        f.write(f"{name} {mark} {text}\n")


class Tls:
    """A TLS server on a socket. extra is sent in the packet that ends the handshake."""

    def __init__(self, sock, version, extra=b""):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert)
        ctx.minimum_version = ctx.maximum_version = version
        self.sock, self.rx, self.tx = sock, ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.rx, self.tx, server_side=True)
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                self.fill()
        self.sendall(extra)

    def flush(self):
        data = self.tx.read()
        if data:
            self.sock.sendall(data)

    def fill(self):
        data = self.sock.recv(65536)
        if not data:
            raise OSError("closed")
        self.rx.write(data)

    def sendall(self, data):
        if data:
            self.tls.write(data)
        self.flush()

    def recv(self, size):
        while True:
            try:
                return self.tls.read(size)
            except ssl.SSLWantReadError:
                self.flush()
                self.fill()

    def close(self):
        self.sock.close()


class WebSocket:
    def __init__(self, sock):
        self.sock, self.buf = sock, b""
        # One line in each frame, without its end. mIRC asks for binary frames first.
        head = read_until(sock, b"\r\n\r\n").decode("latin-1")
        fields = {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in head.split("\r\n")[1:])}
        accept = base64.b64encode(hashlib.sha1((fields["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        protocol = fields.get("sec-websocket-protocol", "").split(",")[0].strip()
        sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                     + accept + (b"\r\nSec-WebSocket-Protocol: " + protocol.encode() if protocol else b"") + b"\r\n\r\n")

    def sendall(self, data):
        for line in data.split(b"\r\n"):
            if line:
                self.sock.sendall(b"\x82" + (bytes([len(line)]) if len(line) < 126 else b"\x7e" + struct.pack(">H", len(line))) + line)

    def exact(self, n):
        while len(self.buf) < n:
            data = self.sock.recv(65536)
            if not data:
                raise OSError("closed")
            self.buf += data
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self, _size):
        first, size = self.exact(2)
        size &= 127
        if size == 126:
            size = struct.unpack(">H", self.exact(2))[0]
        mask = self.exact(4)
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.exact(size)))
        return b"" if first & 15 == 8 else data.rstrip(b"\r\n") + b"\n"

    def close(self):
        self.sock.close()


def read_until(sock, end):
    data = b""
    while not data.endswith(end):
        more = sock.recv(1)
        if not more:
            raise OSError("closed")
        data += more
    return data


def trickle(sock, data):
    for b in data:
        sock.sendall(bytes([b]))
        time.sleep(0.02)


def proxy(sock, kind, long, split, extra):
    """Answers like a proxy. extra follows the last answer in the same packet if long is set."""
    def answer(data, last=False):
        if split:
            # In front of the empty line of HTTP, and after 4 bytes of the 10 of SOCKS5 and the 8 of SOCKS4.
            size = len(data) - 2 if kind == "http" else 4
            sock.sendall(data[:size])
            time.sleep(0.5)
            if data[size:]:
                sock.sendall(data[size:])
        elif long:
            sock.sendall(data + (extra if last else b""))
        else:
            trickle(sock, data)

    if kind == "http":
        request = read_until(sock, b"\r\n\r\n")
        log("proxy", "--", repr(request))
        answer(b"HTTP/1.1 200 Connection established\r\n" + (b"X-Filler: " + b"y" * 3000 + b"\r\n" if long else b"") + b"\r\n", True)
    elif kind == "socks4":
        request = sock.recv(8)
        request += read_until(sock, b"\0")
        log("proxy", "--", repr(request))
        answer(b"\0\x5a" + b"\0" * 6, True)
    else:
        greeting = sock.recv(2)
        greeting += sock.recv(greeting[1])
        log("proxy", "--", repr(greeting))
        answer(b"\5\0")
        request = sock.recv(4)
        size = {1: 4, 4: 16}.get(request[3])
        request += sock.recv(1 if size is None else size)
        if size is None:
            request += sock.recv(request[4])
        request += sock.recv(2)
        log("proxy", "--", repr(request))
        # The longest answers have a domain name or an IPv6 address.
        address = b"\x03\xff" + b"p" * 255 if long else b"\x01" + b"\0" * 4 if split else b"\x04" + b"\0" * 16
        answer(b"\5\0\0" + address + b"\0\0", True)


def serve(sock, name):
    words = name.split("+")
    greeting = b""
    if "flood" in words:
        greeting += FLOOD
    if "ping" in words:
        greeting += b"PING :early HTTP/1.1\r\nPING :with\0nul\r\n"
    if "early" in words:
        greeting += b":Bob!b@127.0.0.1 PRIVMSG Alice :[AEAD] early forgery\r\n"
    if "half" in words:
        greeting += b":%s NOTICE * :*** half a " % SRV.encode()
    nick = "*"
    try:
        kind = next((w for w in words if w in ("socks4", "socks5", "http")), None)
        if kind:
            proxy(sock, kind, "longproxy" in words, "splitproxy" in words, greeting if "tls" not in words else b"")
            if "longproxy" in words and "tls" not in words:
                greeting = b""
        conn = sock
        if "tls" in words or "tls13" in words:
            conn = Tls(sock, ssl.TLSVersion.TLSv1_3 if "tls13" in words else ssl.TLSVersion.TLSv1_2, greeting if "ws" not in words else b"")
        elif greeting and "ws" not in words:
            conn.sendall(greeting)
        if "ws" in words:
            conn = WebSocket(conn)
            conn.sendall(greeting)
        if "web" in words:
            request = b""
            while b"\r\n\r\n" not in request:
                request += conn.recv(65536) or b"\r\n\r\n"
            with open(args.body, "rb") as f:
                body = f.read()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            time.sleep(1)
            return
        buf, registered, user = b"", False, False
        while True:
            data = conn.recv(65536)
            if not data:
                return
            if "echo" in words:
                conn.sendall(data)
                continue
            log(name, "::", repr(data[:200]))
            if "half" in words:
                words.remove("half")
                conn.sendall(b"line\r\n")
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                line = raw.rstrip(b"\r").decode("utf-8", "surrogateescape")
                log(name, ">>", line)
                cmd, _, rest = line.partition(" ")
                cmd = cmd.upper()

                def reply(text):
                    conn.sendall(text.encode("utf-8", "surrogateescape") + b"\r\n")

                if cmd == "CAP" and rest.startswith("LS"):
                    reply(f":{SRV} CAP * LS :" + ("tls" if "starttls" in words or "nostarttls" in words else ""))
                elif cmd == "CAP" and rest.startswith("REQ"):
                    reply(f":{SRV} CAP * ACK {rest[4:]}")
                elif cmd == "STARTTLS":
                    conn.sendall(FLOOD)
                    if "nostarttls" in words:
                        reply(f":{SRV} 691 * :STARTTLS failed")
                    else:
                        reply(f":{SRV} 670 * :STARTTLS successful, go ahead with TLS handshake")
                        conn, buf = Tls(conn, ssl.TLSVersion.TLSv1_2, FLOOD), b""
                        words.remove("starttls")
                elif cmd == "NICK":
                    nick = rest.lstrip(":")
                elif cmd == "USER":
                    user = True
                elif cmd == "PING":
                    reply(f":{SRV} PONG {SRV} {rest}")
                elif cmd == "JOIN":
                    for chan in rest.split(" ")[0].split(","):
                        reply(f":{nick}!u@127.0.0.1 JOIN :{chan}")
                        reply(f":{SRV} 353 {nick} = {chan} :{nick}")
                        reply(f":{SRV} 366 {nick} {chan} :End of /NAMES list.")
                elif cmd == "QUIT":
                    return
                if user and nick != "*" and not registered:
                    registered = True
                    reply(f":{SRV} 001 {nick} :Welcome")
                    network = "" if "unnamed" in words else "NETWORK=OtherNet " if "other" in words else "NETWORK=TestNet "
                    reply(f":{SRV} 005 {nick} {network}CHANTYPES=# :are supported by this server")
                    reply(f":{SRV} 422 {nick} :MOTD File is missing")
    except (OSError, ssl.SSLError, IndexError, KeyError) as e:
        log(name, "--", f"closed: {e!r}")
    finally:
        sock.close()


def main():
    names = {}
    for item in args.serve:
        name, port = item.rsplit(":", 1)
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", int(port)))
        listener.listen()
        names[listener] = name
    log("server", "--", "listening")
    while True:
        for listener in select.select(list(names), [], [])[0]:
            sock, _ = listener.accept()
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=serve, args=(sock, names[listener]), daemon=True).start()


if __name__ == "__main__":
    main()
