import sys

import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.listener import ListenerArgs, ListenerWrapper


def test_build_command_uses_python_helper():
    args = ListenerArgs(lport=4444)
    cmd = ListenerWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[0] == sys.executable
    assert cmd[1:3] == ["-m", "pentk_runner.listener_helper"]
    assert cmd[3] == "4444"


def test_build_command_default_port():
    args = ListenerArgs()
    cmd = ListenerWrapper().build_command(args, egress="direct", proxy=None)
    assert cmd[-1] == "4444"


def test_lport_out_of_range_rejected():
    with pytest.raises(ValueError):
        ListenerArgs(lport=0)
    with pytest.raises(ValueError):
        ListenerArgs(lport=65536)


def test_parse_output_emits_listener_session_finding():
    args = ListenerArgs(lport=4444)
    output = (
        "LISTENING_ON 4444\n"
        "CLIENT_CONNECTED 10.0.0.99:54321\n"
        "SESSION_END duration_seconds=12.5\n"
    )
    findings = ListenerWrapper().parse_output(output, "", _args=args)
    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "listener_session"
    assert f.data["lport"] == 4444
    assert f.data["client_addr"] == "10.0.0.99:54321"
    assert f.data["duration_seconds"] == 12.5


def test_parse_output_no_connection_returns_empty():
    """If no client connected, the listener was never useful — no finding."""
    args = ListenerArgs(lport=4444)
    output = "LISTENING_ON 4444\n"
    findings = ListenerWrapper().parse_output(output, "", _args=args)
    assert findings == []


def test_parse_output_without_args_returns_empty():
    findings = ListenerWrapper().parse_output("", "")
    assert findings == []
