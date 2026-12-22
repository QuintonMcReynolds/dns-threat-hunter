# DNS threat hunter

Finds phishing, malware and suspicious programs in your home network's DNS logs. It reads the
query log that [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) already keeps, and all
analysis happens on your own machine.

A blocker stops what is on its lists. This looks at what got through, and at patterns no list
can show.

```mermaid
flowchart LR
  A[AdGuard Home<br/>query log] --> R[Read-only<br/>parser]
  T[Public threat lists<br/>1.2M+ domains] --> D
  R --> D[Detectors]
  D --> S[Score per domain<br/>and MITRE ATT&CK]
  D --> G[Program groups<br/>and timers]
  S --> O[Terminal and<br/>HTML report]
  G --> O
```

## Run it

Needs Python 3.10+.

```bash
python3 -m venv ~/.venvs/dnshunter && source ~/.venvs/dnshunter/bin/activate
pip install .
dnshunter update                                   # download the threat lists
dnshunter hunt /path/to/adguard/work/data/querylog.json
```

The report goes to `~/.local/share/dns-threat-hunter/report.html`. Put domains you have checked
in a text file and pass `--ignore checked.txt`.

## What it looks for

| Signal | Example | ATT&CK |
|---|---|---|
| On a threat list | the domain, or a parent of it, is known bad | T1566, T1071.004 |
| Lookalike of a brand | `paypa1`, `rnicrosoft`, `amazon-login` | T1566.002 |
| Machine-generated name | `txumyqrubwutbb.cc` | T1568.002 |
| Burst of failed lookups | 10 or more missing domains in 10 minutes | T1568.002 |
| Contact on a timer | every 5 minutes, all night | T1071 |
| Data hidden in names | many long, random, never-repeated subdomains | T1048 |
| **Names always looked up together** | one program is behind them | for triage |

Different signals on one domain add up. A domain AdGuard always blocked counts for half.

## What real data taught me

The first run on a real home log (99,034 lookups over parts of four days) flagged 60 domains. Nearly
all were harmless. These changes brought it down to 7:

- **Timers are not threats.** Dozens of ordinary apps call home like clockwork, so a timer now
  only adds to a domain that something else flagged.
- **Hosting providers pick random names.** `d3abc….cloudfront.net` says nothing about malware.
- **Famous sites are on phishing lists,** because somebody once abused a link on them.
- **The worst-looking cluster was probably the antivirus.** Pirate streaming sites and a fake
  login page were being looked up every 8 minutes, day and night. All of them were requested in
  the same few seconds, together with the antivirus vendor's own server. That led to the
  "looked up together" detector, which explains a cluster instead of raising an alarm for each
  name in it.

## Accuracy

The machine-generated name detector was tested on 25 real malware families. It raises a false
alarm on 0.44% of ordinary names and catches 60% of names from families it has never seen, but 0% for
some families that use dictionary words. Full table: [docs/accuracy.md](docs/accuracy.md).

The other rules have unit tests, but no measured detection rate: a home log has no labels saying
which lookups were malicious.

## Limits

- A finding is a lead to check, not proof.
- Programs that use their own encrypted DNS bypass AdGuard and are invisible here.
- When AdGuard runs in Docker, every lookup can appear to come from one address, so the log can't
  say which device asked.
- Thresholds were tuned on one home network. Yours will need an ignore list.

## Privacy

DNS logs show what everyone in a home looks up. This tool opens the log read-only and uploads
nothing. `dnshunter update` downloads whole lists, so no domain you visit is sent to anyone.
Reports are readable only by you, and `.gitignore` keeps logs and reports out of the repository.

## Data credits

Threat lists: [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) and
[Phishing.Database](https://github.com/Phishing-Database/Phishing.Database). Popular sites:
[top-1000000-domains](https://github.com/zer0h/top-1000000-domains). Malware names:
[DGA domains dataset](https://github.com/chrmor/DGA_domains_dataset). The lists are downloaded
from their authors, not copied here. Domain splitting uses the
[Public Suffix List](https://publicsuffix.org) through `tldextract`.
