from pentk_core.proxy import ProxyConfig, redact_proxy_url


def test_proxy_url_with_creds():
    cfg = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    assert cfg.url() == "socks5://alice:s3cret@us.example.net:1080"


def test_proxy_url_without_creds():
    cfg = ProxyConfig("us.example.net", 1080, None, None)
    assert cfg.url() == "socks5://us.example.net:1080"


def test_proxy_url_redacted():
    cfg = ProxyConfig("us.example.net", 1080, "alice", "s3cret")
    assert cfg.url_redacted() == "socks5://***:***@us.example.net:1080"


def test_redact_proxy_url_in_string():
    s = "ffuf -x socks5://alice:s3cret@us.example.net:1080 -u http://t/FUZZ"
    out = redact_proxy_url(s)
    assert "alice" not in out
    assert "s3cret" not in out
    assert "socks5://***:***@us.example.net:1080" in out


def test_redact_handles_no_creds():
    s = "curl --socks5 us.example.net:1080 https://x"
    out = redact_proxy_url(s)
    assert out == s


def test_proxy_url_url_encodes_special_chars():
    cfg = ProxyConfig("h", 1080, "user@x", "p:ss/word")
    url = cfg.url()
    assert "user%40x" in url
    assert "p%3Ass%2Fword" in url
