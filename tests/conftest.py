import socket
from unittest.mock import patch

import pytest

from whyfail.core.context import DiagnosticContext


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch, request):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("WHYFAIL_SNAPSHOT_DIR", str(tmp_path / "cache"))
    if request.node.get_closest_marker("loopback"):
        allowed = ("127.0.0.1", "::1", "localhost")
        resolve = socket.getaddrinfo

        def local(host, *args, **kwargs):
            assert host in allowed
            return resolve(host, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", local)

        def guard(method):
            def call(sock, *args):
                assert args[-1][0] in allowed
                return method(sock, *args)

            return call

        for method in ("connect", "connect_ex", "sendto", "bind"):
            monkeypatch.setattr(
                socket.socket, method, guard(getattr(socket.socket, method))
            )
    else:
        from unittest.mock import Mock

        monkeypatch.setattr(
            socket, "getaddrinfo", Mock(side_effect=AssertionError("real DNS"))
        )
        monkeypatch.setattr(
            socket, "socket", Mock(side_effect=AssertionError("real network"))
        )
    with (
        patch("subprocess.run", side_effect=FileNotFoundError),
        patch("whyfail.checks.network.proxy_env.system_proxies", return_value={}),
    ):
        yield


@pytest.fixture
def ctx():
    return DiagnosticContext("python", env={}, os_name="Linux")
