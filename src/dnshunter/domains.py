"""Splits names into the part someone registers and the part in front of it."""

from functools import lru_cache

import tldextract

# suffix_list_urls=() uses the bundled Public Suffix List, so analysis makes no network calls.
# Private suffixes count: alice.github.io and bob.github.io belong to different people.
_extract = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


@lru_cache(maxsize=200_000)
def split(name: str) -> tuple[str, str, str]:
    """'a.b.example.co.uk' -> ('a.b', 'example', 'example.co.uk'). Local names give ('', '', '')."""
    parts = _extract(name)
    if not parts.domain or not parts.suffix:
        return "", "", ""
    return parts.subdomain, parts.domain, f"{parts.domain}.{parts.suffix}"


def is_hosted(domain: str) -> bool:
    """True under a hosting provider's suffix (abc123.cloudfront.net), where the provider picks
    the name, so a random look means nothing."""
    parts = _extract(domain)
    return parts.is_private


def parents(name: str) -> list[str]:
    """The name itself and each parent, down to the registered domain."""
    registered = split(name)[2]
    if not registered:
        return []
    out = [name]
    while name != registered and "." in name:
        name = name.split(".", 1)[1]
        out.append(name)
    return out
