"""Runs every detector and combines what they find into one score per domain."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from . import detectors as d
from .adguard import Lookup
from .domains import split

HIGH, MEDIUM = 70, 40


@dataclass
class Suspect:
    domain: str
    score: int
    lookups: int
    blocked: int
    first: float
    last: float
    clients: int
    findings: list[d.Finding] = field(default_factory=list)
    group: int | None = None  # which program group (from 1) accounts for these lookups

    @property
    def level(self) -> str:
        return "high" if self.score >= HIGH else "medium" if self.score >= MEDIUM else "low"

    @property
    def outcome(self) -> str:
        if self.blocked == self.lookups:
            return "blocked"
        return "allowed" if self.blocked == 0 else "partly blocked"


@dataclass
class Result:
    suspects: list[Suspect]
    groups: list[d.Group]
    timers: list[d.Timer]  # regular check-ins that belong to no group
    lookups: int
    names: int
    domains: int
    blocked: int
    clients: int
    first: float
    last: float


def hunt(
    lookups: list[Lookup], lists: dict[str, set[str]], ignore: frozenset[str] = frozenset()
) -> Result:
    if not lookups:
        raise SystemExit("The log has no DNS lookups in it.")
    popular = lists["popular"]
    names = {x.name for x in lookups}
    by_domain = defaultdict(list)
    for x in lookups:
        domain = split(x.name)[2]
        if domain:
            by_domain[domain].append(x)
    domains = set(by_domain)

    findings = [
        *d.threat_lists(names, lists),
        *d.lookalikes(domains, popular),
        *d.generated_names(domains, popular),
        *d.failed_bursts(lookups, popular),
        *d.tunnels(lookups, popular),
    ]
    contacts = d.contact_times(lookups)
    timers = d.timers(contacts)
    groups = d.groups(contacts, timers)
    group_of = {split(n)[2]: i for i, g in enumerate(groups, 1) for n in g.names}
    # A timer is only suspicious on a domain that something else already flagged. Alone, it's
    # an app checking for updates.
    flagged = {f.domain for f in findings}
    for t in timers:
        domain = split(t.name)[2]
        if domain in flagged and domain not in popular:
            why = (
                f"{t.name} contacted {len(t.contacts)} times, about every {t.seconds / 60:.1f} min"
            )
            findings.append(
                d.Finding(domain, "beacon", 20, "T1071 Application Layer Protocol", why)
            )
    grouped = defaultdict(list)
    for f in findings:
        if f.domain not in ignore:
            grouped[f.domain].append(f)

    suspects = []
    for domain, found in grouped.items():
        seen = by_domain[domain]
        blocked = sum(x.blocked for x in seen)
        # The strongest finding of each kind counts once; different kinds add up.
        strongest = Counter()
        for f in found:
            strongest[f.kind] = max(strongest[f.kind], f.points)
        score = min(100, sum(strongest.values()))
        if blocked == len(seen):
            score //= 2  # AdGuard already stopped it
        suspects.append(
            Suspect(
                domain,
                score,
                len(seen),
                blocked,
                min(x.time for x in seen),
                max(x.time for x in seen),
                len({x.client for x in seen}),
                sorted(found, key=lambda f: -f.points),
                group_of.get(domain),
            )
        )
    suspects.sort(key=lambda s: (-s.score, s.domain))
    grouped_names = {n for g in groups for n in g.names}
    return Result(
        suspects,
        groups,
        [t for t in timers if t.name not in grouped_names],
        len(lookups),
        len(names),
        len(domains),
        sum(x.blocked for x in lookups),
        len({x.client for x in lookups}),
        min(x.time for x in lookups),
        max(x.time for x in lookups),
    )
