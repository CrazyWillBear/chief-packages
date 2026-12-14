"""Whether a login's URIs allow filling it on a page.

Bitwarden's matching rules, stricter in three places: an ``http:`` page needs a
URI that itself says ``http://``, the public suffix list's private entries count
as suffixes, and STARTS_WITH also needs the URI's host and port (a raw prefix of
``https://bank.com`` would take in ``https://bank.com.evil.net``). Anything
unclear does not match.
"""

from __future__ import annotations

import functools
import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import SplitResult, urlsplit

# Bitwarden's ``login.uris[].match``; ``None`` means DOMAIN.
DOMAIN, HOST, STARTS_WITH, EXACT, REGEX, NEVER = 0, 1, 2, 3, 4, 5

_DEFAULT_PORTS = {"http": 80, "https": 443}
# The stdlib codec is IDNA2003, which maps these away (``faß`` -> ``fass``)
# where browsers keep them, so a host holding one could name the wrong site.
_DEVIATIONS = frozenset("ßς‌‍")
_PSL = Path(__file__).resolve().parent.parent / "data" / "public_suffix_list.dat"


@dataclass(frozen=True)
class ItemUri:
    uri: str
    match: int | None = None


def _ascii_label(label: str) -> str:
    return label.encode("idna").decode("ascii")


def ascii_host(host: str) -> str | None:
    """``host`` as a browser would send it (lowercase punycode), or None."""
    host = host.lower().rstrip(".")
    if not host or _DEVIATIONS.intersection(host):
        return None
    try:
        return ".".join(_ascii_label(label) for label in host.split("."))
    except UnicodeError:
        return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class SuffixList:
    rules: frozenset[str]
    wildcards: frozenset[str]  # ``*.x``, held as ``x``
    exceptions: frozenset[str]  # ``!x``, held as ``x``

    @classmethod
    def from_text(cls, text: str) -> SuffixList:
        rules: set[str] = set()
        wildcards: set[str] = set()
        exceptions: set[str] = set()
        for line in text.splitlines():
            words = line.split()
            if not words or words[0].startswith("//"):
                continue
            rule, into = words[0], rules
            if rule.startswith("!"):
                rule, into = rule[1:], exceptions
            elif rule.startswith("*."):
                rule, into = rule[2:], wildcards
            try:
                into.add(".".join(_ascii_label(x) for x in rule.lower().split(".")))
            except UnicodeError:
                into.add(rule.lower())
        return cls(frozenset(rules), frozenset(wildcards), frozenset(exceptions))

    def _suffix_start(self, labels: list[str]) -> int:
        """Which label the public suffix of ``labels`` starts at."""
        tails = [".".join(labels[i:]) for i in range(len(labels))]
        for i, tail in enumerate(tails):
            if tail in self.exceptions:
                return i + 1
        for i, tail in enumerate(tails):
            if tail in self.rules or (
                i + 1 < len(tails) and tails[i + 1] in self.wildcards
            ):
                return i
        return len(labels) - 1  # the default rule, ``*``

    def base_domain(self, host: str) -> str | None:
        """The registrable domain of an :func:`ascii_host`; None if ``host``
        is itself a public suffix."""
        if _is_ip(host) or host == "localhost":
            return host
        labels = host.split(".")
        if not all(labels):
            return None
        start = self._suffix_start(labels)
        return ".".join(labels[start - 1 :]) if start > 0 else None


@functools.cache
def default_suffixes() -> SuffixList:
    return SuffixList.from_text(_PSL.read_text(encoding="utf-8"))


def _web_url(url: str) -> tuple[SplitResult, str, int] | None:
    """``url`` split, with its ASCII host and port, if it is an http(s) one."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in _DEFAULT_PORTS:
        return None
    host = ascii_host(parts.hostname or "")
    if host is None:
        return None
    return parts, host, _DEFAULT_PORTS[parts.scheme] if port is None else port


def uri_allows(item: ItemUri, url: str, suffixes: SuffixList | None = None) -> bool:
    page = _web_url(url)
    if page is None:
        return False
    parts, host, port = page
    if parts.username is not None or parts.password is not None:
        return False
    written = item.uri if "://" in item.uri else f"https://{item.uri}"
    wanted = _web_url(written)
    if wanted is None:
        return False
    if parts.scheme == "http" and not item.uri.lower().startswith("http://"):
        return False
    if item.match is None or item.match == DOMAIN:
        suffixes = suffixes or default_suffixes()
        base = suffixes.base_domain(host)
        return base is not None and base == suffixes.base_domain(wanted[1])
    if item.match == HOST:
        return (host, port) == wanted[1:]
    if item.match == STARTS_WITH:
        return (host, port) == wanted[1:] and url.startswith(item.uri)
    if item.match == EXACT:
        return url == item.uri
    return False  # REGEX, NEVER, and whatever comes next


def item_allows(
    uris: Sequence[ItemUri], url: str, suffixes: SuffixList | None = None
) -> bool:
    return any(uri_allows(uri, url, suffixes) for uri in uris)


def origin(url: str) -> str:
    """``scheme://host[:port]``, for error text: no path, query or userinfo."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "an unreadable address"
    netloc = parts.netloc.rpartition("@")[2]
    return f"{parts.scheme}://{netloc}" if netloc else f"{parts.scheme}:"


def passkey_allows(rp_id: str, url: str) -> bool:
    """WebAuthn's origin rule: a secure page on ``rp_id`` or a subdomain of it."""
    page = _web_url(url)
    rp = ascii_host(rp_id)
    if page is None or rp is None:
        return False
    parts, host, _ = page
    if _is_ip(host):
        return False
    local = host == "localhost" or host.endswith(".localhost")
    return (parts.scheme == "https" or local) and (
        host == rp or host.endswith("." + rp)
    )
