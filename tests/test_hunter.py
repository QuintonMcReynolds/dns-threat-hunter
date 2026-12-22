"""Checks each rule with small hand-written inputs. No real browsing data belongs in this repo."""

import base64
import json

import pytest

from dnshunter import detectors as d
from dnshunter import dga, intel
from dnshunter.adguard import Lookup, parse_line, parse_time, read_log
from dnshunter.domains import is_hosted, parents, split
from dnshunter.hunt import hunt
from dnshunter.report import write_html

LISTS = {
    "popular": {"google.com", "example.com"},
    "hagezi-threat-feeds": {"evil.test.com", "bad.net"},
    "phishing-database": {"bad.net", "docs.google.com"},
}


def look(name, time=0.0, blocked=False, nx=False):
    return Lookup(time, name, "A", "10.0.0.2", blocked, nx)


def every(name, seconds, count, start=0.0):
    return [look(name, start + i * seconds) for i in range(count)]


def line(**changes):
    nx_answer = base64.b64encode(bytes([0, 0, 0x81, 0x83])).decode()
    row = {
        "T": "2026-01-02T03:04:05.123456789Z",
        "QH": "Example.com",
        "QT": "A",
        "IP": "10.0.0.2",
        "Result": {"IsFiltered": True, "Reason": 3},
        "Answer": nx_answer,
    }
    return json.dumps(row | changes)


# --- reading ---


def test_reads_a_log_line():
    x = parse_line(line())
    assert (x.name, x.blocked, x.nxdomain) == ("example.com", True, True)


def test_time_zones_agree():
    assert parse_time("2026-01-02T03:04:05.1Z") == parse_time("2026-01-01T22:04:05.123456-05:00")


def test_allowlisted_and_plain_lookups_are_not_blocked():
    assert not parse_line(line(Result={"Reason": 1})).blocked
    assert not parse_line(line(Result={})).blocked


def test_damaged_lines_are_skipped_and_rotated_log_comes_first(tmp_path):
    log = tmp_path / "querylog.json"
    log.write_text(line(QH="new.com") + '\n{"T": "2026-\nnull\n')
    (tmp_path / "querylog.json.1").write_text(line(QH="old.com") + "\n")
    assert [x.name for x in read_log(log)] == ["old.com", "new.com"]


def test_splitting_names():
    assert split("a.b.example.co.uk") == ("a.b", "example", "example.co.uk")
    assert split("printer.lan")[2] == ""
    assert parents("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert is_hosted("d111abc.cloudfront.net") and not is_hosted("example.com")


# --- rules ---


def test_threat_list_matches_parents_but_not_neighbours():
    found = d.threat_lists({"x.evil.test.com", "good.test.com"}, LISTS)
    assert [(f.domain, f.points) for f in found] == [("test.com", 70)]


def test_two_lists_beat_one_and_popular_sites_score_low():
    points = {f.domain: f.points for f in d.threat_lists({"bad.net", "docs.google.com"}, LISTS)}
    assert points == {"bad.net": 90, "google.com": 10}


@pytest.mark.parametrize(
    "label",
    ["paypa1", "rnicrosoft", "gooogle", "netfilx", "amazon-login", "secure_apple", "xn--pypal-4ve"],
)
def test_lookalikes_are_caught(label):
    assert d.imitates(label)


@pytest.mark.parametrize("label", ["paypal", "cloud", "tiktokv", "pineapple", "chaser", "amazonas"])
def test_ordinary_names_are_not_lookalikes(label):
    if label == "amazonas":  # a real place, and two letters longer than the brand
        assert not d.one_edit_apart(label, "amazon")
    assert d.imitates(label) is None


@pytest.mark.parametrize(
    "a,b,expected",
    [("abcd", "abce", True), ("abcd", "abdc", True), ("abcd", "abc", True), ("abc", "xabc", True),
     ("abcd", "abcd", False), ("abcd", "badc", False), ("abcd", "abxy", False)],
)  # fmt: skip
def test_one_edit(a, b, expected):
    assert d.one_edit_apart(a, b) is expected


def test_random_names():
    assert dga.looks_generated("txumyqrubwutbbqk")
    assert not dga.looks_generated("stackoverflow")
    assert not dga.looks_generated("xkqz")  # too short to judge
    found = d.generated_names({"txumyqrubwutbbqk.cfd", "txumyqrubwutbbqk.com"}, set())
    assert sorted(f.points for f in found) == [30, 45]
    assert d.generated_names({"d3hx7qkzvtwpq.cloudfront.net"}, set()) == []


def test_failed_bursts_need_many_names_close_together():
    fast = [look(f"name{i}zz.com", i * 10, nx=True) for i in range(12)]
    slow = [look(f"name{i}zz.com", i * 900, nx=True) for i in range(12)]
    assert len(d.failed_bursts(fast, set())) == 12
    assert d.failed_bursts(slow, set()) == []


def test_timer_is_found_through_sleep_and_paired_lookups():
    a = every("c2.bad.net", 300, 30)
    b = every("c2.bad.net", 300, 30, start=100_000)  # the laptop slept in between
    pairs = [look(x.name, x.time + 0.2) for x in a]
    (timer,) = d.timers(d.contact_times(a + b + pairs))
    assert (timer.seconds, len(timer.contacts)) == (300, 60)


def test_human_browsing_is_not_a_timer():
    times, t = [], 0
    for i in range(40):
        t += [40, 900, 65, 3000, 200][i % 5]
        times.append(look("news.org", t))
    assert d.timers(d.contact_times(times)) == []


def test_names_looked_up_together_form_a_group():
    program = [x for i in range(6) for x in every(f"site{i}.com", 480, 40, start=i)]
    busy = every("busy.com", 20, 960)  # overlaps every round, but is mostly outside them
    contacts = d.contact_times(program + busy)
    (group,) = d.groups(contacts, d.timers(contacts))
    assert group.names == tuple(f"site{i}.com" for i in range(6))


def test_tunnel_needs_fresh_names():
    import hashlib

    names = [hashlib.sha256(str(i).encode()).hexdigest()[:40] + ".t.net" for i in range(30)]
    assert len(d.tunnels([look(n) for n in names], set())) == 1
    assert d.tunnels([look(n) for n in names for _ in range(12)], set()) == []


# --- scoring and output ---


def test_scores_combine_and_blocked_domains_count_half():
    lookups = [look("bad.net"), look("evil.test.com", blocked=True), look("example.com")]
    r = hunt(lookups, LISTS)
    assert [(s.domain, s.score, s.level) for s in r.suspects] == [
        ("bad.net", 90, "high"),
        ("test.com", 35, "low"),
    ]


def test_timer_alone_is_not_a_suspect_but_adds_to_one():
    r = hunt(every("app.fine.org", 300, 40) + every("evil.test.com", 300, 40, start=50), LISTS)
    assert [(s.domain, s.score) for s in r.suspects] == [("test.com", 90)]
    assert "app.fine.org" in [t.name for t in r.timers]


def test_ignored_domains_stay_quiet():
    assert hunt([look("bad.net")], LISTS, frozenset({"bad.net"})).suspects == []


def test_report_escapes_names_from_the_log(tmp_path):
    lists = LISTS | {"hagezi-threat-feeds": {"<script>x.bad.net"}}
    out = tmp_path / "r.html"
    write_html(hunt([look("<script>x.bad.net")], lists), out)
    assert "<script>" not in out.read_text()


def test_small_download_is_rejected(monkeypatch, tmp_path):
    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def read(self):
            return b"<html>error</html>"

    monkeypatch.setattr(intel.urllib.request, "urlopen", lambda *a, **k: Reply())
    with pytest.raises(SystemExit, match="keeping the old list"):
        intel.update(tmp_path)
    assert not list(tmp_path.iterdir())
