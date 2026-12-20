import socket
from unittest.mock import patch

import pytest

from whyfail.core.context import DiagnosticContext


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with (
        patch.object(socket, "getaddrinfo", side_effect=AssertionError("real DNS")),
        patch.object(socket, "socket", side_effect=AssertionError("real network")),
        patch("subprocess.run", side_effect=FileNotFoundError),
        patch("whyfail.checks.network.proxy_env.system_proxies", return_value={}),
    ):
        yield


@pytest.fixture
def ctx():
    return DiagnosticContext("python", env={}, os_name="Linux")
