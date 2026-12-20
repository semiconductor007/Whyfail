import ipaddress
import json
import secrets
import socket
import struct
import sys
import time

from .process import run


def read_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        b = sock.recv(n - len(data))
        if not b:
            raise EOFError
        data.extend(b)
    return bytes(data)


def skip_name(buf, i):
    while buf[i]:
        if buf[i] & 192 == 192:
            return i + 2
        if buf[i] > 63:
            raise ValueError
        i += 1 + buf[i]
    return i + 1


def query(host, server, qtype, timeout):
    ident = secrets.token_bytes(2)
    question = (
        b"".join(bytes([len(s)]) + s.encode() for s in host.split("."))
        + b"\0"
        + struct.pack("!HH", qtype, 1)
    )
    packet = ident + struct.pack("!5H", 256, 1, 0, 0, 0) + question
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        with socket.socket(family, kind) as sock:
            sock.settimeout(timeout)
            sock.connect((server, 53))
            if kind == socket.SOCK_DGRAM:
                sock.send(packet)
                buf = sock.recv(4096)
            else:
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                buf = read_exact(sock, int.from_bytes(read_exact(sock, 2), "big"))
        flags, qd, count = struct.unpack_from("!HHH", buf, 2)
        if (
            buf[:2] != ident
            or not flags & 32768
            or qd != 1
            or buf[12 : 12 + len(question)].lower() != question
        ):
            raise ValueError
        if flags & 512:
            continue
        if flags & 15:
            raise OSError("DNS RCODE " + str(flags & 15))
        i = 12 + len(question)
        out = []
        for _ in range(count):
            i = skip_name(buf, i)
            t, c, ttl, n = struct.unpack_from("!HHIH", buf, i)
            i += 10
            if i + n > len(buf):
                raise ValueError
            if t == qtype and c == 1 and n == (4 if t == 1 else 16):
                out.append(str(ipaddress.ip_address(buf[i : i + n])))
            i += n
        return out
    raise ValueError


def resolve(host, server, timeout):
    start = time.perf_counter()
    result = {"addresses": [], "errors": []}
    if server:
        for t in (1, 28):
            try:
                result["addresses"].extend(query(host, server, t, timeout))
            except (OSError, ValueError, struct.error, IndexError, EOFError) as e:
                result["errors"].append(
                    str(e) if str(e).startswith("DNS RCODE") else type(e).__name__
                )
    else:
        code, out = run(
            sys.executable,
            "-I",
            "-c",
            "import socket,json,sys;print(json.dumps(sorted({r[4][0] for r in socket.getaddrinfo(sys.argv[1],443)})))",
            host,
            timeout=timeout,
        )
        if code:
            result["errors"].append("timeout" if code == 124 else "resolution failed")
        else:
            result["addresses"] = json.loads(out)
    result["ms"] = round((time.perf_counter() - start) * 1000, 2)
    return result
