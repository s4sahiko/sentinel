import pytest

from sentinel.core.policy import keys, net, side_effects


@pytest.mark.parametrize("address,expected", [
    ("127.0.0.1", "loopback"), ("::1", "loopback"), ("::ffff:127.0.0.1", "loopback"), ("192.168.1.5", "private"),
    ("fd12::1", "private"), ("8.8.8.8", "public"), ("169.254.169.254", "forbidden"), ("::ffff:169.254.169.254", "forbidden"),
    ("64:ff9b::a9fe:a9fe", "forbidden"), ("fd00:ec2::254", "forbidden"), ("0.0.0.0", "forbidden"), ("224.0.0.1", "forbidden")])
def test_address_classes(address, expected):
    assert net.address_class(address) == expected


@pytest.mark.parametrize("url", ["http://2130706433/", "http://0x7f000001/", "http://127.1/", "http://a@localhost/", "file:///etc/passwd"])
def test_alternate_address_forms_rejected(url):
    with pytest.raises(net.OutOfScope):
        net.origin_of(url)


@pytest.mark.parametrize("path", ["/a/../b", "/a/%2e%2e/b", "/a%2fb", "/a//b", "/a%252f", "http://x/y", "/a;x=1", "/a\\b"])
def test_non_canonical_paths(path):
    assert not net.path_is_canonical(path)


def test_exclusions_resist_case_and_slash_tricks():
    for path in ("/logout", "/Logout/", "/%6cogout", "/logout/all", "/logout?x=1"):
        assert net.excluded(path, ["/logout"]), path
    assert not net.excluded("/logouts", ["/logout"])


@pytest.mark.parametrize("method,target,kwargs,expected", [
    ("GET", "/", {}, "passive_observation"), ("GET", "/app.js", {}, "passive_observation"),
    ("GET", "/api/orders/1", {}, "controlled_state_change"),
    ("GET", "/api/orders/1", {"declared": "read_only_verification"}, "read_only_verification"),
    ("GET", "/items/deleteAll", {"navigation": True}, "potentially_destructive"),
    ("GET", "/x?action=go", {"navigation": True}, "controlled_state_change"),
    ("GET", "/account/delete", {"declared": "read_only_verification"}, "potentially_destructive"),
    ("POST", "/api/login", {}, "controlled_state_change"), ("DELETE", "/a", {}, "potentially_destructive")])
def test_classification(method, target, kwargs, expected):
    assert side_effects.classify(method, target, **kwargs) == expected


def test_signatures(tmp_path):
    keys.setup(tmp_path, "correct horse")
    key = keys.unlock(tmp_path, "correct horse")
    signature = keys.sign(key, "d1", {"a": 1})
    assert keys.verify(tmp_path, "d1", {"a": 1}, signature)
    assert not keys.verify(tmp_path, "d2", {"a": 1}, signature)
    assert not keys.verify(tmp_path, "d1", {"a": 2}, signature)
    with pytest.raises(Exception):
        keys.unlock(tmp_path, "wrong horse!")
    assert (tmp_path / "keys" / "operator.key").stat().st_mode & 0o777 == 0o600
