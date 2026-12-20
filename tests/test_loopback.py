import socket
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest

from whyfail.probes import transport as tr
from whyfail.probes.dns import read_exact

pytestmark = pytest.mark.loopback


@contextmanager
def server(handler):
    with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(2)

        def serve():
            with listener.accept()[0] as conn:
                conn.settimeout(2)
                handler(conn)

        job = pool.submit(serve)
        yield listener.getsockname()
        job.result()


def test_tarpit():
    def slow(c):
        c.recv(4096)
        for _ in range(20):
            try:
                c.sendall(b"h")
            except OSError:
                break
            time.sleep(0.2)

    with server(slow) as addr:
        start = time.monotonic()
        d = tr.probe("github.com", tr.parse(f"http://127.0.0.1:{addr[1]}"), 0.4)
        assert (
            time.monotonic() - start < 0.9
            and d["error"] == "TimeoutError"
            and not d["ok"]
        )


@pytest.mark.parametrize("scheme", ["http", "socks5h"])
def test_password(scheme):
    def answer(c):
        if scheme == "http":
            assert b"Basic OnRva2Vu" in c.recv(4096)
            c.sendall(b"HTTP/1.1 201")
            time.sleep(0.01)
            c.sendall(b" Established\r\n\r\n")
        else:
            assert read_exact(c, 3) == b"\5\1\2"
            c.sendall(b"\5\2")
            assert read_exact(c, 8) == b"\1\0\5token"
            c.sendall(b"\1\0")
            assert b"github.com" in read_exact(c, 17)
            c.sendall(b"\5\0\0\1" + bytes(6))

    with server(answer) as addr, socket.create_connection(addr, 2) as sock:
        tr.tunnel(
            sock, tr.parse(f"{scheme}://:token@127.0.0.1:{addr[1]}"), "github.com"
        )


@pytest.mark.parametrize("status", [403, 429])
def test_headers(status):
    def response(c):
        c.sendall(
            f"HTTP/1.1 {status} test\r\nRetry-after: 8\r\nX-RateLimit-Remaining: 0\r\nSet-Cookie: private\r\n\r\n".encode()
        )

    with server(response) as addr, socket.create_connection(addr, 2) as sock:
        details = {}
        assert tr.read_response(sock.recv, details) == status
        assert details == dict(retry_after=8, ratelimit_remaining=0)
        from whyfail.core.models import CheckResult
        from whyfail.diagnosis.network import analyze

        details.update(ok=False, http_status=status, stage="http")
        assert (
            analyze(
                [
                    CheckResult(
                        "net.endpoint.github.com",
                        "INFO",
                        "",
                        dict(route="direct", direct=details),
                    )
                ]
            )[0].issue_code
            == "NET_HTTP_RATE_LIMITED"
        )


def test_plain_proxy():
    from whyfail.core.models import CheckResult
    from whyfail.diagnosis.network import analyze

    def plain(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    with server(plain) as addr:
        d = tr.probe("github.com", tr.parse(f"https://127.0.0.1:{addr[1]}"), 2)
    finding = analyze(
        [
            CheckResult(
                "net.endpoint.github.com", "INFO", "", dict(route="proxy", proxy=d)
            )
        ]
    )[0]
    assert (
        finding.issue_code == "NET_PROXY_SCHEME_MISMATCH"
        and finding.confidence == "likely"
    )


def test_dns_fallback():
    import struct

    from whyfail.probes.dns import query

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(2)
        with socket.socket() as tcp, ThreadPoolExecutor(1) as pool:
            tcp.bind(udp.getsockname())
            tcp.listen()
            tcp.settimeout(2)

            def respond():
                data, addr = udp.recvfrom(2048)
                udp.sendto(data[:2] + b"\x83\x80" + data[4:], addr)
                with tcp.accept()[0] as c:
                    c.settimeout(2)
                    q = read_exact(c, int.from_bytes(read_exact(c, 2), "big"))
                    assert b"\x06github\x03com\0" in q
                    cname = b"\x03www\xc0\x0c"
                    out = q[:2] + struct.pack("!5H", 0x8180, 1, 2, 0, 0) + q[12:]
                    out += (
                        b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 30, len(cname)) + cname
                    )
                    out += (
                        cname + struct.pack("!HHIH", 1, 1, 30, 4) + bytes([1, 2, 3, 4])
                    )
                    c.sendall(len(out).to_bytes(2, "big") + out)

            job = pool.submit(respond)
            assert query("GitHub.COM.", "127.0.0.1", 1, 2, udp.getsockname()[1]) == [
                "1.2.3.4"
            ]
            job.result()


def test_407_real_fallback(ctx):
    from unittest.mock import patch

    from whyfail.checks.network import endpoints, proxy_env
    from whyfail.diagnosis.network import analyze

    def reply(c):
        assert c.recv(4096).startswith(b"CONNECT ")
        c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")

    with server(reply) as addr:
        ctx.env = {
            "HTTPS_PROXY": "bad host",
            "ALL_PROXY": f"http://127.0.0.1:{addr[1]}",
        }
        with patch.object(proxy_env, "probe", return_value={"ok": True}):
            rows = proxy_env.check(ctx)

        def request(host, p, timeout):
            return tr.probe(host, p, timeout) if p else {"ok": True}

        with (
            patch.object(endpoints, "ENDPOINTS", ["github.com"]),
            patch.object(endpoints, "probe", side_effect=request),
        ):
            rows.extend(endpoints.check(ctx))
        assert rows[0].issue_code == "NET_PROXY_INVALID"
        assert analyze(rows)[0].issue_code == "NET_PROXY_AUTH_REQUIRED"


def test_local_guard():
    with pytest.raises(AssertionError):
        socket.getaddrinfo("example.invalid", 0)


def test_plain_listener_proxy_tls(ctx):
    from whyfail.core.models import CheckResult
    from whyfail.diagnosis.network import analyze

    def reply(c):
        assert c.recv(4096).startswith(b"\x16")
        c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    with server(reply) as addr:
        path = tr.probe("github.com", tr.parse(f"https://127.0.0.1:{addr[1]}"), 1)
    assert path["stage"] == "proxy_tls" and path["error"] == "SSLError"
    row = CheckResult(
        "net.endpoint.github.com",
        "INFO",
        "",
        dict(route="proxy", proxy=path, proxy_key="https"),
    )
    finding = analyze([row])[0]
    assert finding.issue_code == "NET_PROXY_SCHEME_MISMATCH"
    from whyfail.remediation.catalog import resolve

    ctx.proxies["https"] = tr.parse(f"https://127.0.0.1:{addr[1]}")
    assert f"--proxy http://127.0.0.1:{addr[1]}" in resolve(finding, ctx).commands[0]
