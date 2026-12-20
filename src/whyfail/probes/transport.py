import base64
import ipaddress
import socket
import ssl
import time
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from threading import Thread
from urllib.parse import unquote, urlsplit

from .dns import read_exact


def remaining(deadline):
    left = deadline - time.perf_counter()
    if left <= 0:
        raise TimeoutError
    return left


def bounded_call(deadline, fn, *args):
    # getaddrinfo and multi-address connect may outlive a socket timeout.
    result = Future()

    def worker():
        try:
            value = fn(*args)
        except Exception as exc:
            result.set_exception(exc)
        else:
            result.set_result(value)

    Thread(target=worker, daemon=True).start()
    try:
        return result.result(timeout=remaining(deadline))
    except (TimeoutError, FutureTimeout):

        def close_late(f):
            if f.exception() is None and isinstance(f.result(), socket.SocketType):
                f.result().close()

        result.add_done_callback(close_late)
        raise TimeoutError from None


class TimedStream:
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline

    def recv(self, n):
        self.sock.settimeout(remaining(self.deadline))
        return self.sock.recv(n)

    def sendall(self, data):
        self.sock.settimeout(remaining(self.deadline))
        self.sock.sendall(data)


def parse(value):
    p = urlsplit(value if "://" in value else "http://" + value)
    if (
        not p.hostname
        or p.port == 0
        or p.scheme not in ("http", "https", "socks5", "socks5h")
        or p.path not in ("", "/")
        or p.query
        or p.fragment
        or any(c.isspace() for c in p.hostname)
    ):
        raise ValueError
    return p


def port(p):
    return p.port or {"http": 80, "https": 443}.get(p.scheme, 1080)


def socks(s, p, host):
    user = unquote(p.username or "").encode()
    password = unquote(p.password or "").encode()
    if max(len(user), len(password)) > 255:
        raise ValueError
    method = 2 if p.username is not None or p.password is not None else 0
    s.sendall(bytes([5, 1, method]))
    if read_exact(s, 2) != bytes([5, method]):
        raise PermissionError
    if method:
        s.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
        if read_exact(s, 2) != b"\x01\x00":
            raise PermissionError
    if p.scheme == "socks5h":
        addr = bytes([3, len(host)]) + host.encode()
    else:
        lookup = (
            bounded_call(s.deadline, socket.getaddrinfo, host, 443)
            if isinstance(s, TimedStream)
            else socket.getaddrinfo(host, 443)
        )
        ip = ipaddress.ip_address(lookup[0][4][0])
        addr = bytes([1 if ip.version == 4 else 4]) + ip.packed
    s.sendall(b"\x05\x01\x00" + addr + b"\x01\xbb")
    reply = read_exact(s, 4)
    if reply[:3] != b"\x05\0\0":
        raise ConnectionError
    size = read_exact(s, 1)[0] if reply[3] == 3 else {1: 4, 4: 16}[reply[3]]
    read_exact(s, size + 2)


def status(data):
    proto, num, *_ = data.split()
    if not proto.startswith(b"HTTP/"):
        raise ValueError
    return int(num)


def tunnel(s, p, host):
    if p.scheme.startswith("socks"):
        return socks(s, p, host)
    auth = ""
    if p.username is not None or p.password is not None:
        raw = unquote(p.username or "") + ":" + unquote(p.password or "")
        auth = (
            "Proxy-Authorization: Basic "
            + base64.b64encode(raw.encode()).decode()
            + "\r\n"
        )
    s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n{auth}\r\n".encode())
    buf = bytearray()
    while b"\r\n\r\n" not in buf and b"\n\n" not in buf:
        block = s.recv(4096)
        if not block:
            raise EOFError
        buf.extend(block)
        if len(buf) > 16384:
            raise ValueError
    code = status(buf)
    if code == 407:
        raise PermissionError
    if not 200 <= code < 300:
        raise ConnectionError(code)


def request(s, host, details):
    # Memory BIO also supports TLS inside an HTTPS proxy tunnel.
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(
        incoming, outgoing, server_hostname=host
    )

    def exchange(fn, *args):
        while True:
            try:
                return fn(*args)
            except ssl.SSLWantWriteError:
                if isinstance(s, TimedStream):
                    remaining(s.deadline)
                continue
            except ssl.SSLWantReadError:
                pass
            finally:
                if outgoing.pending:
                    s.sendall(outgoing.read())
            data = s.recv(16384)
            if not data:
                raise EOFError
            incoming.write(data)

    exchange(tls.do_handshake)
    details["stage"] = "http"
    path = (
        "/v2/"
        if host.startswith("registry-")
        else "/simple/"
        if host == "pypi.org"
        else "/"
    )
    exchange(
        tls.write,
        f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: whyfail\r\nConnection: close\r\n\r\n".encode(),
    )
    return read_response(lambda n: exchange(tls.read, n), details)


def read_response(read, details):
    buf = b""
    while len(buf) < 4096 and b"\r\n\r\n" not in buf and b"\n\n" not in buf:
        data = read(4096 - len(buf))
        if not data:
            break
        buf += data
    lines = buf.splitlines()
    if not lines:
        raise EOFError
    allowed = {
        b"x-ratelimit-remaining": "ratelimit_remaining",
        b"retry-after": "retry_after",
    }
    for line in lines[1:]:
        if not line:
            break
        name, _, value = line.partition(b":")
        key = allowed.get(name.lower())
        if key and value.strip().isdigit() and len(value.strip()) <= 12:
            details[key] = int(value)
    return status(lines[0])


def probe(host, proxy, timeout):
    start = time.perf_counter()
    deadline = start + timeout
    d = {"stage": "tcp", "ok": False}
    try:
        address = (proxy.hostname, port(proxy)) if proxy else (host, 443)
        with bounded_call(
            deadline, socket.create_connection, address, remaining(deadline)
        ) as raw:
            raw.settimeout(remaining(deadline))
            s = raw
            if host and proxy and proxy.scheme == "https":
                d["stage"] = "proxy_tls"
                s = ssl.create_default_context().wrap_socket(
                    raw, server_hostname=proxy.hostname
                )
            with s:
                s = TimedStream(s, deadline)
                if host and proxy:
                    d["stage"] = "proxy_handshake"
                    tunnel(s, proxy, host)
                if host:
                    d["stage"] = "tls"
                    code = request(s, host, d)
                    d["http_status"] = code
                    d["ok"] = 200 <= code < 400 or (
                        host.startswith("registry-") and code == 401
                    )
                else:
                    d["ok"] = True
    except (OSError, EOFError, ValueError, KeyError) as e:
        if isinstance(e, ssl.SSLError):
            d["ssl_reason"] = getattr(e, "reason", None)
        d["error"] = type(e).__name__
        if type(e) is ConnectionError and e.args:
            d["proxy_status"] = e.args[0]
    d["ms"] = round((time.perf_counter() - start) * 1000, 2)
    return d
