import socket
import threading

import pytest

from app.core.scope import ScopeError, ensure_in_scope, expand_targets, host_in_scope, parse_ports
from app.services.port_scanner.service import identify_service, scan_host


def test_allowlist_accepts_and_refuses():
    assert host_in_scope("127.0.0.1")
    assert host_in_scope("localhost")
    assert not host_in_scope("8.8.8.8")
    with pytest.raises(ScopeError):
        ensure_in_scope("8.8.8.8")


def test_cidr_must_be_inside_allowlist_and_small():
    assert expand_targets("127.0.0.1/32") == ["127.0.0.1"]
    with pytest.raises(ScopeError):
        expand_targets("10.0.0.0/8")
    with pytest.raises(ScopeError):
        expand_targets("192.168.1.0/24")


def test_port_spec_limits():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    with pytest.raises(ScopeError):
        parse_ports("1-65535")
    with pytest.raises(ValueError):
        parse_ports("0")


@pytest.fixture()
def banner_server():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def run():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                c.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n")
                c.close()
            except OSError:
                continue

    t = threading.Thread(target=run, daemon=True)
    t.start()
    yield port
    stop.set()
    srv.close()


def test_tcp_scan_finds_open_port_and_banner(banner_server):
    closed = banner_server + 1 if banner_server < 65535 else banner_server - 1
    rep = scan_host("127.0.0.1", [banner_server, closed])
    states = {r.port: r for r in rep.results}
    assert states[banner_server].state == "open"
    assert states[banner_server].service == "ssh"
    assert states[banner_server].product == "OpenSSH"
    assert states[closed].state in ("closed", "filtered")


def test_scan_refuses_out_of_scope_target():
    with pytest.raises(ScopeError):
        scan_host("1.1.1.1", [80])


def test_identify_service_from_http_banner():
    assert identify_service(8080, "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n") == ("http", "nginx", "1.24.0")
