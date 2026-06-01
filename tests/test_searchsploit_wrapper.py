import pytest

from pentk_runner.tools.searchsploit import SearchsploitArgs, SearchsploitWrapper


def test_build_command_basic():
    cmd = SearchsploitWrapper().build_command(
        SearchsploitArgs(query="OpenSSH 9.1"), egress="direct", proxy=None)
    assert cmd[:3] == ["searchsploit", "--json", "--"]
    assert "OpenSSH" in cmd and "9.1" in cmd


def test_build_command_forces_direct_even_when_privado():
    # No proxychains wrapping — searchsploit is offline.
    cmd = SearchsploitWrapper().build_command(
        SearchsploitArgs(query="apache"), egress="privado", proxy=None)
    assert cmd[0] == "searchsploit"


@pytest.mark.parametrize("bad", ["", "   ", "a; rm -rf /", "x`whoami`", "a|b"])
def test_build_command_rejects_bad_query(bad):
    with pytest.raises(ValueError):
        SearchsploitWrapper().build_command(
            SearchsploitArgs(query=bad), egress="direct", proxy=None)


def test_parse_output_extracts_exploits():
    raw = (
        '{"RESULTS_EXPLOIT": ['
        '{"Title": "OpenSSH 9.1 RCE", "EDB-ID": "51234", "Path": "/x/51234.py"},'
        '{"Title": "OpenSSH DoS", "EDB-ID": "40888", "Path": "/x/40888.txt"}'
        ']}'
    )
    findings = SearchsploitWrapper().parse_output(raw, "")
    assert len(findings) == 2
    assert findings[0].kind == "exploit_ref"
    assert findings[0].data["edb_id"] == "51234"
    assert findings[0].data["title"] == "OpenSSH 9.1 RCE"


def test_parse_output_handles_empty_and_garbage():
    assert SearchsploitWrapper().parse_output("", "") == []
    assert SearchsploitWrapper().parse_output("not json", "") == []
    assert SearchsploitWrapper().parse_output('{"x": 1}', "") == []
