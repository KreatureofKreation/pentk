import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.hydra import HydraArgs, HydraWrapper


def test_build_ssh_single_creds():
    cmd = HydraWrapper().build_command(
        HydraArgs(service="ssh", host="10.0.0.5", username="root", password="toor"),
        egress="direct", proxy=None)
    assert cmd[0] == "hydra"
    assert cmd[cmd.index("-l") + 1] == "root"
    assert cmd[cmd.index("-p") + 1] == "toor"
    for flag in ("-t", "-f", "-I"):
        assert flag in cmd
    assert cmd[-2] == "10.0.0.5" and cmd[-1] == "ssh"


def test_build_ftp_with_port():
    cmd = HydraWrapper().build_command(
        HydraArgs(service="ftp", host="10.0.0.5", port=2121, username="a", password="b"),
        egress="direct", proxy=None)
    assert cmd[cmd.index("-s") + 1] == "2121"
    assert cmd[-2] == "10.0.0.5" and cmd[-1] == "ftp"


def test_build_with_wordlists(tmp_home):
    wd = tmp_home / "wordlists"
    wd.mkdir()
    (wd / "u.txt").write_text("admin\n")
    (wd / "p.txt").write_text("password\n")
    cmd = HydraWrapper().build_command(
        HydraArgs(service="ssh", host="10.0.0.5",
                  userlist=str(wd / "u.txt"), passlist=str(wd / "p.txt")),
        egress="direct", proxy=None)
    assert cmd[cmd.index("-L") + 1] == str(wd / "u.txt")
    assert cmd[cmd.index("-P") + 1] == str(wd / "p.txt")


def test_build_http_post_form():
    cmd = HydraWrapper().build_command(
        HydraArgs(service="http-post-form", host="dvwa",
                  username="admin", password="password",
                  form_path="/login.php",
                  form_body="username=^USER^&password=^PASS^&Login=Login",
                  form_fail="Login failed"),
        egress="direct", proxy=None)
    assert cmd[-3] == "dvwa" and cmd[-2] == "http-post-form"
    assert cmd[-1] == "/login.php:username=^USER^&password=^PASS^&Login=Login:F=Login failed"


def test_build_http_get_form_with_cookie():
    cmd = HydraWrapper().build_command(
        HydraArgs(service="http-get-form", host="dvwa",
                  username="admin", password="password",
                  form_path="/vulnerabilities/brute/",
                  form_body="username=^USER^&password=^PASS^&Login=Login",
                  form_fail="incorrect",
                  cookie="PHPSESSID=abc; security=low"),
        egress="direct", proxy=None)
    assert cmd[-2] == "http-get-form"
    # condition F= must be LAST; optional H= header comes before it.
    assert cmd[-1] == ("/vulnerabilities/brute/:username=^USER^&password=^PASS^&Login=Login"
                       ":H=Cookie\\: PHPSESSID=abc; security=low:F=incorrect")


def test_build_privado_proxychains():
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = HydraWrapper().build_command(
        HydraArgs(service="ssh", host="10.0.0.5", username="a", password="b"),
        egress="privado", proxy=p)
    assert cmd[:3] == ["proxychains4", "-q", "hydra"]


def test_rejects_no_user_source():
    with pytest.raises(ValueError):
        HydraWrapper().build_command(
            HydraArgs(service="ssh", host="10.0.0.5", password="b"),
            egress="direct", proxy=None)


def test_rejects_both_user_sources(tmp_home):
    wd = tmp_home / "wordlists"
    wd.mkdir()
    (wd / "u.txt").write_text("a\n")
    with pytest.raises(ValueError):
        HydraWrapper().build_command(
            HydraArgs(service="ssh", host="10.0.0.5", username="a",
                      userlist=str(wd / "u.txt"), password="b"),
            egress="direct", proxy=None)


def test_rejects_http_form_missing_fields():
    with pytest.raises(ValueError):
        HydraWrapper().build_command(
            HydraArgs(service="http-post-form", host="dvwa", username="a", password="b"),
            egress="direct", proxy=None)


def test_rejects_bad_service():
    with pytest.raises(ValueError):
        HydraWrapper().build_command(
            HydraArgs(service="telnet", host="x", username="a", password="b"),
            egress="direct", proxy=None)


def test_parse_extracts_credential():
    raw = "[22][ssh] host: 10.0.0.5   login: root   password: toor\n"
    findings = HydraWrapper().parse_output(raw, "")
    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "credential"
    assert f.data == {"service": "ssh", "host": "10.0.0.5", "port": 22,
                      "username": "root", "password": "toor"}
    assert f.host_address == "10.0.0.5"


def test_parse_http_form_hit_with_misc():
    # http-form hits carry a "misc: <modstring>" field between host and login.
    raw = ("[80][http-get-form] host: dvwa   misc: /vulnerabilities/brute/:"
           "username=^USER^&password=^PASS^&Login=Login:H=Cookie\\: "
           "PHPSESSID=abc; security=low:F=incorrect   login: admin   password: password\n")
    findings = HydraWrapper().parse_output(raw, "")
    assert len(findings) == 1
    d = findings[0].data
    assert d["service"] == "http-get-form"
    assert d["host"] == "dvwa"
    assert d["port"] == 80
    assert d["username"] == "admin"
    assert d["password"] == "password"


def test_parse_empty_and_nonhit():
    assert HydraWrapper().parse_output("", "") == []
    assert HydraWrapper().parse_output("[ERROR] could not connect\n", "") == []
