import pytest

from pentk_runner.tools._url_guard import (
    ALLOWED_URL_SCHEMES,
    URL_BLOCKED_CHARS,
    validate_http_url,
)


@pytest.mark.parametrize("url", [
    "http://10.0.0.1/",
    "https://example.com/path",
    "http://10.0.0.1/FUZZ",
    "HTTP://EXAMPLE.COM/",   # case-insensitive scheme
])
def test_validate_http_url_accepts(url):
    assert validate_http_url(url) == url


@pytest.mark.parametrize("url", [
    "http://10.0.0.1/\n",
    "http://10.0.0.1/\r",
    "http://10.0.0.1/\t",
    "http://10.0.0.1/\x00",
    "http://10.0.0.1/;rm",
    "http://10.0.0.1/&id",
    "http://10.0.0.1/|cat",
    "http://10.0.0.1/`id`",
    "http://10.0.0.1/$x",
    "http://10.0.0.1/<x>",
    "http://10.0.0.1/\"",
    "http://10.0.0.1/'",
    "http://10.0.0.1/\\",
    "http://10.0.0.1/ x",       # space
])
def test_validate_http_url_rejects_blocked_chars(url):
    with pytest.raises(ValueError):
        validate_http_url(url)


@pytest.mark.parametrize("url", [
    "ftp://example.com",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "//example.com/relative",
    "no-scheme.example.com",
])
def test_validate_http_url_rejects_disallowed_scheme(url):
    with pytest.raises(ValueError):
        validate_http_url(url)


def test_validate_http_url_rejects_non_string():
    with pytest.raises(ValueError):
        validate_http_url(12345)  # type: ignore[arg-type]


def test_url_blocked_chars_constant_includes_expected():
    expected = ["\x00", "\n", "\r", "\t", " ", ";", "&", "|", "`", "$", "<", ">", '"', "'", "\\"]
    for c in expected:
        assert c in URL_BLOCKED_CHARS


def test_allowed_url_schemes_constant():
    assert ALLOWED_URL_SCHEMES == frozenset({"http", "https"})
