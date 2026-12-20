import ssl
import struct
import sys
from unittest.mock import MagicMock, Mock, patch

import pytest

from whyfail.checks.network import endpoints, proxy_env
from whyfail.core.models import CheckResult as R
from whyfail.diagnosis.network import analyze
from whyfail.probes import dns
from whyfail.probes import transport as tr


@pytest.mark.parametrize(
    "url",
    [
        "http://:123",
        "http://localhost:65536",
        "http://local:0",
        "socks4://localhost",
        "bad port",
        "http://[::1",
        "http://a:bad",
    ],
)
def test_invalid(url):
    with pytest.raises(ValueError):
        tr.parse(url)


def stream(data):
    s = Mock()
    buf = bytearray(data)

    def recv(n):
        part = bytes(buf[:n])
        del buf[:n]
        return part

    s.recv.side_effect = recv
    return s


@pytest.mark.parametrize("scheme", ["socks5", "socks5h"])
@pytest.mark.parametrize("auth", [False, True])
def test_socks_without_pysocks(scheme, auth):
    s = stream((b"\5\2\1\0" if auth else b"\5\0") + b"\5\0\0\1" + bytes(6))
    p = tr.parse(scheme + "://" + ("me:pw@" if auth else "") + "[::1]:1080")
    with (
        patch.dict(sys.modules, {"socks": None}),
        patch(
            "socket.getaddrinfo", return_value=[(0, 0, 0, 0, ("::1", 443))]
        ) as lookup,
    ):
        tr.tunnel(s, p, "github.com")
        assert lookup.called == (scheme == "socks5")
        assert (b"github.com" in s.sendall.call_args.args[0]) == (scheme == "socks5h")


@pytest.mark.parametrize(
    "reply,error",
    [(b"", EOFError), (b"\5\xff", PermissionError), (b"\5\0\5\1\0\1", ConnectionError)],
)
def test_bad_socks(reply, error):
    with pytest.raises(error):
        tr.socks(stream(reply), tr.parse("socks5h://localhost"), "github.com")


@pytest.mark.parametrize("code,error", [(407, PermissionError), (403, ConnectionError)])
def test_http_auth(code, error):
    s = stream(f"HTTP/1.1 {code} test\r\n\r\n".encode())
    with pytest.raises(error):
        tr.tunnel(s, tr.parse("http://u:p@localhost"), "github.com")
    assert b"Basic dTpw" in s.sendall.call_args.args[0]


def test_port_only():
    with (
        patch("socket.create_connection", return_value=MagicMock()),
        patch.object(tr, "tunnel") as tunnel,
    ):
        assert tr.probe(None, tr.parse("https://localhost"), 1)["ok"]
        tunnel.assert_not_called()


@pytest.mark.parametrize(
    "host,code,ok",
    [
        ("registry-1.docker.io", 401, True),
        ("github.com", 401, False),
        ("pypi.org", 302, True),
    ],
)
def test_http_status(host, code, ok):
    with (
        patch("socket.create_connection", return_value=MagicMock()),
        patch.object(tr, "request", return_value=code),
    ):
        assert tr.probe(host, None, 1)["ok"] == ok


def test_cert():
    with (
        patch("socket.create_connection", return_value=MagicMock()),
        patch.object(tr, "request", side_effect=ssl.SSLCertVerificationError),
    ):
        assert tr.probe("github.com", None, 1)["error"] == "SSLCertVerificationError"


def test_conflict(ctx):
    ctx.env = {
        "https_proxy": "http://bob:pw@localhost:7890",
        "HTTPS_PROXY": "localhost:7891",
    }
    with patch.object(proxy_env, "probe", return_value={"ok": False}):
        rows = proxy_env.check(ctx)
    assert ctx.proxies["https"].port == 7890
    assert [r.status for r in rows] == ["FAIL", "WARN"]
    assert "pw" not in repr(rows)


def test_bypass(ctx):
    ctx.bypass = ".github.com"
    ctx.proxies["all"] = tr.parse("localhost:7890")
    with patch.object(endpoints, "probe", return_value={"ok": True}):
        rows = endpoints.check(ctx)
    assert [r.details["route"] for r in rows] == [
        "direct",
        "direct",
        "proxy",
        "proxy",
        "proxy",
    ]


def test_dns_wire():
    sock = MagicMock()
    sock.__enter__.return_value = sock

    def reply(_):
        query = sock.send.call_args.args[0]
        return (
            query[:2]
            + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
            + query[12:]
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 42, 4)
            + bytes([1, 2, 3, 4])
        )

    sock.recv.side_effect = reply
    with patch("socket.socket", return_value=sock):
        assert dns.query("github.com", "1.1.1.1", 1, 1) == ["1.2.3.4"]


@pytest.mark.parametrize("bad", [b"", b"garbage", bytes(300)])
def test_dns_malformed(bad):
    with patch("socket.socket") as s:
        s.return_value.__enter__.return_value.recv.return_value = bad
        assert len(dns.resolve("github.com", "8.8.8.8", 1)["errors"]) == 2


@pytest.mark.parametrize(
    "addresses,ok,expected",
    [
        (["198.18.0.2"], True, None),
        (["198.18.0.2"], False, "NET_DNS_FAKE_IP_ROUTING"),
        (["8.8.8.8"], True, None),
        ([], True, "NET_DNS_SYSTEM_FAILED"),
        (["127.0.0.1"], False, "NET_DNS_SUSPICIOUS_IP"),
    ],
)
def test_dns_inference(addresses, ok, expected):
    issues = analyze(
        [
            R(
                "net.dns.github.com",
                "INFO",
                "github.com",
                {
                    "system": {"addresses": addresses},
                    "public": {"addresses": ["1.1.1.1"]},
                },
            ),
            R(
                "net.endpoint.github.com",
                "INFO",
                "github.com",
                {"direct": {"ok": ok, "stage": "tcp"}, "route": "direct"},
            ),
        ]
    )
    assert (issues[0].issue_code if issues else None) == expected


def test_memory_bio():
    s = Mock()
    tls = Mock()
    tls.do_handshake.side_effect = [ssl.SSLWantReadError(), None]
    tls.read.side_effect = [b"HTTP/1.1 20", b"0 OK\r\n"]
    s.recv.return_value = b"record"
    with patch.object(ssl, "create_default_context") as factory:
        factory.return_value.wrap_bio.return_value = tls
        assert tr.request(s, "github.com", {}) == 200


def test_system_and_git(ctx):
    ctx.env = {"NO_PROXY": "localhost", "ALL_PROXY": "bad host"}
    with (
        patch.object(
            proxy_env, "system_proxies", return_value={"http": "localhost:1234"}
        ),
        patch.object(proxy_env, "run", return_value=(0, "localhost:4321")),
        patch.object(proxy_env, "probe", return_value={"ok": True, "stage": "http"}),
    ):
        rows = proxy_env.check(ctx)
    assert {"net.proxy.git", "net.proxy.all", "net.tunnel.http"} <= {
        r.check_id for r in rows
    }
