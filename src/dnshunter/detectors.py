"""Each detector looks for one kind of trouble and returns findings about registered domains."""

import math
import re
from bisect import bisect
from collections import Counter, defaultdict
from dataclasses import dataclass
from statistics import median

from . import dga
from .adguard import Lookup
from .domains import is_hosted, parents, split


@dataclass(frozen=True)
class Finding:
    domain: str  # the registered domain, which is what gets scored
    kind: str
    points: int
    technique: str  # MITRE ATT&CK
    why: str


# --- Threat lists ---------------------------------------------------------------------------

# The curated list is stricter. The phishing list is broad and has more mistakes.
LIST_POINTS = {"hagezi-threat-feeds": 70, "phishing-database": 40}


def threat_lists(names: set[str], lists: dict[str, set[str]]) -> list[Finding]:
    found = {}
    for name in sorted(names):
        for candidate in parents(name):
            hits = [s for s, listed in lists.items() if s != "popular" and candidate in listed]
            if not hits:
                continue
            domain = split(name)[2]
            points = min(90, sum(LIST_POINTS[s] for s in hits))
            why = f"{candidate} is on {' and '.join(hits)}"
            if domain in lists["popular"]:
                # Big sites get listed because someone abused a link or upload on them.
                points, why = 10, why + ", but it belongs to a well-known site"
            technique = "T1566 Phishing" if "phishing-database" in hits else "T1071.004 DNS"
            found[domain, candidate] = Finding(domain, "threat-list", points, technique, why)
            break
    return list(found.values())


# --- Lookalike names ------------------------------------------------------------------------

BRANDS = (
    "adobe airbnb amazon americanexpress anthropic apple bankofamerica binance capitalone chase "
    "chatgpt citibank claude cloudflare coinbase comcast costco discord disneyplus docusign "
    "dropbox ebay expedia facebook fedex fidelity github gmail google hulu icloud indeed "
    "instagram kraken linkedin mastercard metamask microsoft netflix office365 onedrive openai "
    "outlook paypal playstation reddit robinhood roblox samsung schwab shopify slack snapchat "
    "spotify steampowered stripe target telegram tiktok twitch twitter venmo verizon walmart "
    "wellsfargo whatsapp xfinity yahoo youtube zelle zoom"
).split()
LURES = {
    "account", "alert", "auth", "billing", "confirm", "customer", "help", "invoice", "login",
    "password", "payment", "recover", "refund", "reset", "secure", "security", "service",
    "signin", "support", "suspended", "unlock", "update", "verification", "verify", "wallet",
}  # fmt: skip
# Real names that sit one letter from a brand. Found while checking false alarms.
NOT_FAKES = {"cloud", "tiktokv", "tiktokw"}
SWAPS = str.maketrans("013457@$", "oieastas")
# Cyrillic and Greek letters that look like Latin ones.
CONFUSABLES = str.maketrans("аеорсухіјѕԁһӏνοαρτκ", "aeopcyxijsdhlvoaptk")


def skeleton(label: str) -> str:
    """What the name looks like at a glance: 'paypa1' -> 'paypal', 'rnicrosoft' -> 'microsoft'."""
    if label.startswith("xn--"):
        try:
            label = label.encode("ascii").decode("idna")
        except UnicodeError:
            pass
    label = label.translate(CONFUSABLES)
    return label.replace("rn", "m").replace("vv", "w").translate(SWAPS)


def one_edit_apart(a: str, b: str) -> bool:
    """One letter added, dropped, changed, or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = next((n for n, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), min(len(a), len(b)))
    if len(a) == len(b):
        swapped = a[i : i + 2] == b[i : i + 2][::-1] and a[i + 2 :] == b[i + 2 :]
        return a[i + 1 :] == b[i + 1 :] or swapped
    return a[i + 1 :] == b[i:] or a[i:] == b[i + 1 :]


def imitates(label: str) -> str | None:
    if label in BRANDS or label in NOT_FAKES:
        return None  # the brand's own name; countless real sites use brand.<country>
    look = skeleton(label)
    # "l" and "i" are both written as 1, so try the other reading too.
    looks = {look, label.translate(str.maketrans("013457", "oleast")).replace("rn", "m")}
    for brand in BRANDS:
        if brand in looks:
            return f"looks like '{brand}'"
        if len(brand) >= 6 and one_edit_apart(label, brand):
            return f"one letter away from '{brand}'"
        words = set(re.split(r"[-_]", look))
        if brand in words and words & LURES:
            return f"pairs '{brand}' with '{min(words & LURES)}'"
    return None


def lookalikes(domains: set[str], popular: set[str]) -> list[Finding]:
    out = []
    for domain in sorted(domains - popular):
        why = imitates(split(domain)[1])
        if why:
            out.append(Finding(domain, "lookalike", 50, "T1566.002 Spearphishing Link", why))
    return out


# --- Machine-generated names ----------------------------------------------------------------


# Endings that malware and scams favour because they are cheap or loosely policed.
RISKY_ENDINGS = {
    "bond", "buzz", "cfd", "click", "cyou", "icu", "lol", "monster", "quest", "rest", "sbs",
    "top", "xyz",
}  # fmt: skip


def generated_names(domains: set[str], popular: set[str]) -> list[Finding]:
    out = []
    for domain in sorted(domains - popular):
        label, ending = split(domain)[1], domain.rsplit(".", 1)[-1]
        if is_hosted(domain) or not dga.looks_generated(label):
            continue
        risky = ending in RISKY_ENDINGS
        why = f"'{label}' looks machine-generated"
        out.append(
            Finding(
                domain,
                "random-name",
                45 if risky else 30,
                "T1568.002 Domain Generation Algorithms",
                why + (f", and .{ending} is often abused" if risky else ""),
            )
        )
    return out


def failed_bursts(lookups: list[Lookup], popular: set[str], window: int = 600) -> list[Finding]:
    """Malware tries many invented names until one exists, so failures arrive in bursts."""
    failures = []
    seen = set()
    for x in lookups:
        domain = split(x.name)[2]
        if x.nxdomain and domain and domain not in popular and domain not in seen:
            seen.add(domain)
            failures.append((x.time, domain))
    failures.sort()
    out, start = {}, 0
    for end, (when, _) in enumerate(failures):
        while when - failures[start][0] > window:
            start += 1
        burst = failures[start : end + 1]
        if len(burst) >= 10:
            for _, domain in burst:
                out[domain] = Finding(
                    domain,
                    "failed-burst",
                    30,
                    "T1568.002 Domain Generation Algorithms",
                    f"one of {len(burst)} different missing domains within 10 minutes",
                )
    return list(out.values())


# --- Regular check-ins ----------------------------------------------------------------------


@dataclass(frozen=True)
class Timer:
    """A name that something looks up on a schedule."""

    name: str
    contacts: tuple[float, ...]
    seconds: float


@dataclass(frozen=True)
class Group:
    """Names that are always looked up together, so one program is behind all of them."""

    names: tuple[str, ...]
    rounds: int
    seconds: float


def contact_times(lookups: list[Lookup]) -> dict[str, list[float]]:
    """One visit asks for A, AAAA and HTTPS records at once. Count that as one contact."""
    times = defaultdict(list)
    for x in lookups:
        if split(x.name)[2]:  # skips local names such as printer.lan
            times[x.name].append(x.time)
    out = {}
    for name, when in times.items():
        when.sort()
        out[name] = [t for i, t in enumerate(when) if i == 0 or t - when[i - 1] > 5]
    return out


def timers(
    contacts: dict[str, list[float]], min_contacts: int = 12, min_hours: float = 2
) -> list[Timer]:
    out = []
    for name, when in contacts.items():
        if len(when) < min_contacts:
            continue
        gaps = [b - a for a, b in zip(when, when[1:], strict=False)]
        typical = median(gaps)
        awake = [g for g in gaps if g <= typical * 5]  # ignore time spent asleep
        jitter = median(abs(g - typical) for g in awake) / typical
        steady = sum(abs(g - typical) <= typical * 0.15 for g in awake) / len(awake)
        if typical >= 30 and sum(awake) >= min_hours * 3600 and jitter <= 0.1 and steady >= 0.7:
            out.append(Timer(name, tuple(when), typical))
    return sorted(out, key=lambda t: (-len(t.contacts), t.name))


def near(t: float, sorted_times: list[float] | tuple[float, ...], within: float) -> bool:
    i = bisect(sorted_times, t)
    return any(abs(sorted_times[j] - t) <= within for j in (i - 1, i) if 0 <= j < len(sorted_times))


def groups(
    contacts: dict[str, list[float]], found: list[Timer], within: float = 12, min_domains: int = 5
) -> list[Group]:
    """Finds names that share one timer. A name joins when it appears in most rounds and is
    rarely looked up outside them; busy names that merely overlap fail the second test."""
    out, taken = [], set()
    for timer in found:
        if timer.name in taken:
            continue
        members = []
        for name, when in contacts.items():
            if name in taken or len(when) < 10:
                continue
            inside = sum(near(t, timer.contacts, within) for t in when) / len(when)
            rounds = sum(near(t, when, within) for t in timer.contacts) / len(timer.contacts)
            if inside >= 0.6 and rounds >= 0.6:
                members.append(name)
        if len({split(n)[2] for n in members}) >= min_domains:
            taken.update(members)
            out.append(Group(tuple(sorted(members)), len(timer.contacts), timer.seconds))
    return out


# --- Data hidden in names -------------------------------------------------------------------


def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def tunnels(lookups: list[Lookup], popular: set[str]) -> list[Finding]:
    """DNS tunnels carry stolen data as long, random, never-repeated subdomains."""
    subs, total = defaultdict(set), Counter()
    for x in lookups:
        sub, _, domain = split(x.name)
        if sub and domain not in popular:
            subs[domain].add(sub.replace(".", ""))
            total[domain] += 1
    out = []
    for domain, values in sorted(subs.items()):
        long = [v for v in values if len(v) >= 30 and entropy(v) >= 3.5]
        # Hidden data changes every time. Names looked up again and again are ordinary addresses.
        fresh = total[domain] / len(values) <= 4
        if len(long) >= 20 and len(long) >= len(values) / 2 and fresh:
            out.append(
                Finding(
                    domain,
                    "tunnel",
                    60,
                    "T1048 Exfiltration Over Alternative Protocol",
                    f"{len(long)} long random subdomains",
                )
            )
    return out
