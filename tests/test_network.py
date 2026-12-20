import ssl
import struct
import sys
from unittest.mock import MagicMock, Mock, patch

import pytest

from whyfail.checks.network import endpoints, proxy_env
from whyfail.checks.network.proxy_env import system_proxies as real_system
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
    tls.read.side_effect = [b"HTTP/1.1 20", b"0 OK\r\n\r\n"]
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


def test_os_sources(ctx):
    ctx.os_name = "Darwin"
    sc = Mock()
    sc._get_proxies.return_value = {"socks": "socks://localhost:8000"}
    sc._get_proxy_settings.return_value = {"exceptions": ["x", "y"]}
    with patch.dict(sys.modules, {"_scproxy": sc}):
        result = real_system(ctx)
        assert result["all"] == "socks5://localhost:8000" and result["no"] == "x,y"
    ctx.os_name = "Windows"
    with patch(
        "urllib.request.getproxies_registry",
        create=True,
        return_value={"override": "a;b"},
    ):
        assert real_system(ctx)["no"] == "a,b"
    ctx.os_name = "Linux"
    assert real_system(ctx) == {}


@pytest.mark.parametrize("value", ["", "  ", "http://u:secret@[::1]:7890"])
def test_override(ctx, value):
    ctx.env = {"HTTPS_PROXY": value}
    with (
        patch.object(
            proxy_env, "system_proxies", return_value={"https": "localhost:8888"}
        ),
        patch.object(proxy_env, "probe", return_value={"ok": True}),
    ):
        rows = proxy_env.check(ctx)
    assert len(rows) == 1 and "secret" not in repr(rows)
    if value.strip():
        assert rows[0].details["sources"] == {
            "HTTPS_PROXY": "http://[::1]:7890",
            "system": "http://localhost:8888",
        }
    else:
        assert rows[0].status == "INFO" and not ctx.proxies


def test_http_only_auth(ctx):
    ctx.env = {"HTTP_PROXY": "localhost:8080"}
    with (
        patch.object(proxy_env, "system_proxies", side_effect=OSError),
        patch.object(
            proxy_env,
            "probe",
            side_effect=[
                {"ok": True},
                {"ok": False, "stage": "proxy_handshake", "error": "PermissionError"},
            ],
        ),
    ):
        assert proxy_env.check(ctx)[-1].issue_code == "NET_PROXY_AUTH_REQUIRED"


def test_all_attribution(ctx):
    ctx.env = {"HTTPS_PROXY": "bad host", "ALL_PROXY": "localhost:8888"}
    with (
        patch.object(proxy_env, "probe", return_value={"ok": True}),
        patch.object(
            endpoints,
            "probe",
            return_value={
                "ok": False,
                "stage": "proxy_handshake",
                "error": "PermissionError",
            },
        ),
    ):
        rows = proxy_env.check(ctx) + endpoints.check(ctx)
    assert rows[0].issue_code == "NET_PROXY_INVALID"
    f = analyze(rows)
    assert len(f) == 5 and all(
        r.issue_code == "NET_PROXY_AUTH_REQUIRED" and "net.proxy.all" in r.evidence_ids
        for r in f
    )


@pytest.mark.parametrize(
    "status,code",
    [
        (403, "NET_HTTP_RATE_LIMITED"),
        (429, "NET_HTTP_RATE_LIMITED"),
        (503, "NET_HTTP_SERVER_ERROR"),
    ],
)
def test_rate(status, code):
    path = dict(ok=False, stage="http", http_status=status, ratelimit_remaining=0)
    f = analyze(
        [R("net.endpoint.github.com", "INFO", "", dict(route="direct", direct=path))]
    )[0]
    assert f.status == "WARN" and f.issue_code == code


@pytest.mark.parametrize(
    "host,expected",
    [
        ("10.1.2.3", True),
        ("github.com", True),
        ("pypi.org", False),
        ("fd00::1", True),
        ("badgithub.com", False),
        ("a.corp.local", True),
    ],
)
def test_cidr(host, expected):
    assert (
        endpoints.should_bypass(
            host, "10.0.0.0/8, 127.0.0.1, .corp.local:443, github.com:443,fc00::/7"
        )
        == expected
    )
    assert not endpoints.should_bypass("github.com", "github.com:443", 80)


def test_reference_failure():
    from whyfail.config import ENDPOINTS

    rows = [
        R(
            "net.dns." + h,
            "INFO",
            h,
            {"public": {"addresses": [], "errors": ["TimeoutError"]}},
        )
        for h in ENDPOINTS
    ]
    assert [r.check_id for r in analyze(rows)] == ["net.dns.reference_unreachable"]
    for packet in (b"", b"\xc0", b"\x01a"):
        with pytest.raises(ValueError):
            dns.skip_name(packet, 0)


def test_slow_connect():
    import time

    def slow(*args):
        time.sleep(0.25)

    with patch("socket.create_connection", side_effect=slow):
        start = time.monotonic()
        assert tr.probe("github.com", None, 0.05)["error"] == "TimeoutError"
        assert time.monotonic() - start < 0.2


def test_windows_registry_bypass(ctx):
    ctx.os_name = "Windows"
    registry = MagicMock()
    registry.QueryValueEx.return_value = ("localhost;example.org", 1)
    with (
        patch.dict(sys.modules, {"winreg": registry}),
        patch("urllib.request.getproxies_registry", create=True, return_value={}),
    ):
        assert real_system(ctx)["no"] == "localhost,example.org"
