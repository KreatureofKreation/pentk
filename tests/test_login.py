import httpx
import pytest
import respx

from pentk_runner.login import do_login


@respx.mock
def test_do_login_with_csrf_captures_cookie_and_sends_token():
    respx.get("http://dvwa/login.php").mock(
        return_value=httpx.Response(200, html="<input name='user_token' value='abc123' />"))
    seen = {}

    def _post(request):
        seen["body"] = request.content.decode()
        return httpx.Response(200, headers={"set-cookie": "PHPSESSID=sess1; path=/"})

    respx.post("http://dvwa/login.php").mock(side_effect=_post)

    res = do_login(login_url="http://dvwa/login.php", username="admin", password="password",
                   csrf_field="user_token", extra="Login=Login", egress="direct")
    assert res.ok is True
    assert "PHPSESSID=sess1" in res.cookie
    assert "user_token=abc123" in seen["body"]
    assert "Login=Login" in seen["body"]
    assert "username=admin" in seen["body"]


@respx.mock
def test_do_login_no_cookie_is_not_ok():
    respx.post("http://dvwa/login.php").mock(return_value=httpx.Response(200))
    res = do_login(login_url="http://dvwa/login.php", username="a", password="b", egress="direct")
    assert res.ok is False
    assert res.cookie == ""


@respx.mock
def test_do_login_network_error():
    respx.post("http://dvwa/login.php").mock(side_effect=httpx.ConnectError("boom"))
    res = do_login(login_url="http://dvwa/login.php", username="a", password="b", egress="direct")
    assert res.ok is False and res.error


def test_do_login_rejects_bad_url():
    with pytest.raises(ValueError):
        do_login(login_url="ftp://x", username="a", password="b", egress="direct")
