"""Which pages a shared login's URIs allow a fill on."""

from __future__ import annotations

import bw_match
import pytest
from bw_match import DOMAIN, EXACT, HOST, NEVER, REGEX, STARTS_WITH, ItemUri


def _allows(uri: str, url: str, match: int | None = None) -> bool:
    allowed: bool = bw_match.uri_allows(ItemUri(uri, match), url)
    return allowed


@pytest.mark.parametrize("match", [None, DOMAIN])
def test_domain_is_the_default(match: int | None) -> None:
    assert _allows("https://example.com", "https://login.example.com/x", match)
    assert _allows("https://example.com:8443/a", "https://example.com/", match)
    assert _allows("example.com", "https://www.example.com/", match)
    for url in (
        "https://example.com.evil.net",
        "https://evil-example.com",
        "http://example.com",
    ):
        assert not _allows("https://example.com", url, match), url


def test_an_http_page_needs_an_item_that_says_http() -> None:
    assert _allows("http://example.com", "http://login.example.com")
    assert _allows("HTTP://example.com", "https://example.com")
    assert not _allows("example.com", "http://example.com")


def test_a_look_alike_host_is_refused() -> None:
    cyrillic = "еxample.com".encode("idna").decode()
    assert cyrillic.startswith("xn--")
    assert not _allows("https://example.com", f"https://{cyrillic}")


def test_idna_item_matches_its_punycode_page() -> None:
    assert _allows("https://bücher.de", "https://www.xn--bcher-kva.de/")


def test_characters_browsers_and_idna2003_disagree_on_match_nothing() -> None:
    # The stdlib codec maps "faß" to "fass"; browsers keep them apart.
    assert not _allows("https://faß.de", "https://fass.de/")


def test_host() -> None:
    assert _allows("https://login.example.com", "https://login.example.com/a", HOST)
    assert _allows("https://example.com:443", "https://example.com/", HOST)
    assert not _allows("https://login.example.com", "https://www.example.com", HOST)
    assert not _allows("https://example.com", "https://example.com:8443", HOST)


def test_starts_with_and_exact() -> None:
    uri = "https://example.com/login"
    assert _allows(uri, "https://example.com/login?next=1", STARTS_WITH)
    assert not _allows(uri, "https://example.com/other", STARTS_WITH)
    assert _allows(uri, uri, EXACT)
    assert not _allows(uri, uri + "?next=1", EXACT)


@pytest.mark.parametrize(
    "uri,url",
    [
        ("https://bank.com", "https://bank.com.evil.net/"),
        ("https://bank.com", "https://bank.community/"),
        ("https://bank.co", "https://bank.com/"),
        ("https://bank.com:8", "https://bank.com:8443/"),
        ("https://bank.com", "https://bank.com:8443/"),
    ],
)
def test_starts_with_stays_on_the_uris_host_and_port(uri: str, url: str) -> None:
    assert url.startswith(uri)
    assert not _allows(uri, url, STARTS_WITH)


def test_starts_with_a_bare_origin_allows_its_paths() -> None:
    assert _allows("https://bank.com", "https://bank.com/login", STARTS_WITH)
    assert _allows("https://bank.com", "https://bank.com/", STARTS_WITH)


@pytest.mark.parametrize("match", [REGEX, NEVER, 6, -1])
def test_regex_never_and_unknown_are_refused(match: int) -> None:
    assert not _allows("https://example.com", "https://example.com", match)
    assert not _allows(".*", "https://example.com", match)


@pytest.mark.parametrize(
    "url",
    [
        "about:blank",
        "data:text/html,x",
        "file:///x",
        "https://example.com@evil.net/",
        "https://user:pw@example.com/",
        "https://example.com:notaport/",
        "",
    ],
)
def test_odd_pages_are_refused(url: str) -> None:
    assert not _allows("https://example.com", url)


def test_a_non_web_item_uri_matches_nothing() -> None:
    assert not _allows("androidapp://com.example", "https://com.example/")


def test_public_suffixes() -> None:
    suffixes = bw_match.default_suffixes()
    assert suffixes.base_domain("a.b.example.co.uk") == "example.co.uk"
    assert suffixes.base_domain("github.io") is None
    # A private-section suffix counts, so neighbours on it are strangers.
    assert not _allows("https://victim.github.io", "https://evil.github.io/")
    assert _allows("https://victim.github.io", "https://a.victim.github.io/")


def test_wildcard_and_exception_rules() -> None:
    suffixes = bw_match.SuffixList.from_text("// comment\n*.ck\n!www.ck\ncom\n")
    assert suffixes.base_domain("a.b.foo.ck") == "b.foo.ck"
    assert suffixes.base_domain("foo.ck") is None
    assert suffixes.base_domain("a.www.ck") == "www.ck"
    assert suffixes.base_domain("a.example.com") == "example.com"
    assert suffixes.base_domain("a.example.unlisted") == "example.unlisted"
    assert suffixes.base_domain("com") is None


def test_ip_addresses_and_localhost_are_their_own_domain() -> None:
    assert _allows("http://127.0.0.1/", "http://127.0.0.1:9000/login")
    assert not _allows("http://127.0.0.1/", "http://localhost:9000/")
    suffixes = bw_match.default_suffixes()
    assert suffixes.base_domain("::1") == "::1"
    assert suffixes.base_domain("localhost") == "localhost"


def test_item_allows_any_of_its_uris() -> None:
    uris = [ItemUri("https://a.test"), ItemUri("https://b.test")]
    assert bw_match.item_allows(uris, "https://b.test/")
    assert not bw_match.item_allows(uris, "https://c.test/")
    assert not bw_match.item_allows([], "https://c.test/")


def test_origin_drops_path_query_and_userinfo() -> None:
    assert bw_match.origin("https://u:p@example.com:8443/a?t=1") == (
        "https://example.com:8443"
    )
    assert bw_match.origin("http://[::1]/x") == "http://[::1]"
    assert bw_match.origin("about:blank") == "about:"


@pytest.mark.parametrize(
    "rp_id,url",
    [
        ("example.com", "https://example.com/x"),
        ("example.com", "https://login.example.com/"),
        ("localhost", "http://localhost:8000/"),
        ("EXAMPLE.com", "https://example.com/"),
    ],
)
def test_a_passkey_is_usable_on_its_rp_ids_pages(rp_id: str, url: str) -> None:
    assert bw_match.passkey_allows(rp_id, url)


@pytest.mark.parametrize(
    "rp_id,url",
    [
        ("example.com", "http://example.com/"),
        ("example.com", "https://evilexample.com/"),
        ("example.com", "https://example.com.evil.test/"),
        ("login.example.com", "https://example.com/"),
        ("localhost", "http://127.0.0.1:8000/"),
        ("127.0.0.1", "https://127.0.0.1/"),
        ("example.com", "ftp://example.com/"),
        ("example.com", f"https://{'еxample.com'.encode('idna').decode()}/"),
    ],
)
def test_a_passkey_is_refused_elsewhere(rp_id: str, url: str) -> None:
    assert not bw_match.passkey_allows(rp_id, url)
