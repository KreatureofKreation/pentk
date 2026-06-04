import pytest

from pentk_core.proxy import ProxyConfig
from pentk_runner.tools.sqlmap import SqlmapArgs, SqlmapWrapper

URL = "http://dvwa/vulnerabilities/sqli/?id=1&Submit=Submit"


def test_build_command_basic(tmp_home):
    cmd = SqlmapWrapper().build_command(
        SqlmapArgs(target_url=URL), egress="direct", proxy=None)
    assert cmd[0] == "sqlmap"
    assert cmd[1] == "-u" and cmd[2] == URL
    for flag in ("--batch", "--flush-session", "--banner", "--current-user",
                 "--current-db", "--dbs", "--tables"):
        assert flag in cmd
    # enumeration baseline only -- no dump, no data, no cookie
    assert "--dump" not in cmd
    assert "--data" not in cmd
    assert "--cookie" not in cmd
    # output dir under PENTK_HOME
    i = cmd.index("--output-dir")
    assert cmd[i + 1].endswith("/sqlmap")


def test_build_command_with_data_cookie_dump(tmp_home):
    cmd = SqlmapWrapper().build_command(
        SqlmapArgs(target_url=URL, data="id=1&Submit=Submit",
                   cookie="PHPSESSID=abc; security=low", dump=True),
        egress="direct", proxy=None)
    assert cmd[cmd.index("--data") + 1] == "id=1&Submit=Submit"
    assert cmd[cmd.index("--cookie") + 1] == "PHPSESSID=abc; security=low"
    assert "--dump" in cmd


def test_build_command_privado_uses_proxychains(tmp_home):
    p = ProxyConfig("127.0.0.1", 9050, None, None)
    cmd = SqlmapWrapper().build_command(
        SqlmapArgs(target_url=URL), egress="privado", proxy=p)
    assert cmd[0] == "proxychains4" and cmd[1] == "-q" and cmd[2] == "sqlmap"


def test_build_command_rejects_bad_url(tmp_home):
    with pytest.raises(ValueError):
        SqlmapWrapper().build_command(
            SqlmapArgs(target_url="ftp://x"), egress="direct", proxy=None)


def test_build_command_rejects_control_chars_in_cookie(tmp_home):
    with pytest.raises(ValueError):
        SqlmapWrapper().build_command(
            SqlmapArgs(target_url=URL, cookie="a\nb"), egress="direct", proxy=None)


SAMPLE = """\
[12:00:01] [INFO] testing connection to the target URL
sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1234=1234&Submit=Submit

    Type: time-based blind
    Title: MySQL >= 5.0.12 time-based blind
    Payload: id=1 AND SLEEP(5)&Submit=Submit

    Type: UNION query
    Title: Generic UNION query (NULL) - 2 columns
    Payload: id=1 UNION ALL SELECT NULL,CONCAT(0x71,0x76)
---
[12:00:05] [INFO] the back-end DBMS is MySQL
back-end DBMS: MySQL >= 5.0.12
[12:00:06] [INFO] fetching database names
available databases [2]:
[*] dvwa
[*] information_schema

Database: dvwa
Table: users
[5 entries]
+----+-------+
| id | user  |
+----+-------+
| 1  | admin |
+----+-------+
"""


def test_parse_output_extracts_injection():
    findings = SqlmapWrapper().parse_output(SAMPLE, "")
    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "sql_injection"
    assert f.data["param"] == "id"
    assert f.data["place"] == "GET"
    assert f.data["types"] == ["boolean-based blind", "time-based blind", "UNION query"]
    assert f.data["dbms"] == "MySQL >= 5.0.12"
    assert f.data["dbs"] == ["dvwa", "information_schema"]
    assert f.data["dumped"] == ["dvwa.users (5 rows)"]


def test_parse_output_no_injection():
    raw = "[12:00:05] [WARNING] all tested parameters do not appear to be injectable.\n"
    assert SqlmapWrapper().parse_output(raw, "") == []


def test_parse_output_empty():
    assert SqlmapWrapper().parse_output("", "") == []
