# rh_fix_latency

Measures **how long it takes Red Hat to ship a fix after a CVE becomes public**, for RHEL 8 and RHEL 9
(and any other Red Hat product), using Red Hat's public security data.

- Report on **your own list of CVEs**: a fact sheet per CVE with dates, timeline and comparison.
- Report on **a period** (e.g. all of 2026): statistics comparing RHEL 8 and RHEL 9.
- Reports **open in your browser**. Nothing is written to disk unless you click *Save report* or use `--out`.
- Uses only the Python standard library. No accounts or API keys, and nothing is sent anywhere: the tool only
  downloads public data from Red Hat.

---

## Contents

1. [Requirements](#1-requirements)
2. [Quick start](#2-quick-start)
3. [Loading the CVE database](#3-loading-the-cve-database)
4. [Reports](#4-reports)
5. [All commands and flags](#5-all-commands-and-flags)
6. [How the numbers are calculated](#6-how-the-numbers-are-calculated)
7. [Running it automatically](#7-running-it-automatically)
8. [Troubleshooting](#8-troubleshooting)

---

## 1. Requirements

| What | Why | Check | Install (macOS) |
|---|---|---|---|
| Python 3.10+ | runs the program | `python3 --version` | `brew install python` |
| `curl` | downloads the full archive | `curl --version` | built into macOS |
| `zstd` | unpacks the full archive (only for `sync --full`) | `zstd --version` | `brew install zstd` |

Disk space: about **550 MB** for the database (`rh_fix_latency.sqlite`). The full archive (~450 MB) is
streamed straight into the database and is never stored.

Get the program:

```bash
git clone https://github.com/SkelleJr24/rh-fix-latency.git
cd rh-fix-latency
```

The CVE database is **not** included in the repository (it is about 550 MB). Build it once with
`python3 rh_fix_latency.py sync --full` (see [section 3](#3-loading-the-cve-database)).

Always run commands **from the folder that contains `rh_fix_latency.py`**.

---

## 2. Quick start

```bash
# 1. One time: load every Red Hat CVE into the local database (about 4 minutes)
python3 rh_fix_latency.py sync --full

# 2. Report on one or two CVEs: opens a fact sheet in your browser
python3 rh_fix_latency.py rhel-report --cve CVE-2026-35385

# 3. Report on a list of CVEs from a file
python3 rh_fix_latency.py rhel-report --cve-file my_cves.txt

# 4. Report on everything that became public in 2026
python3 rh_fix_latency.py rhel-report --since 2026-01-01 --until 2027-01-01

# 5. Before reporting on another day: pull in Red Hat's latest changes (seconds)
python3 rh_fix_latency.py sync
```

The report opens in your default browser. Use the buttons in the top bar:

- **Save report**: downloads the page as a single HTML file you can share or archive.
- **Download data**: downloads the underlying CSV/JSON files.

When the page has loaded, the command exits. Nothing is left behind on disk.

---

## 3. Loading the CVE database

All reports read from a local SQLite database (`rh_fix_latency.sqlite`). It is filled from Red Hat's
CSAF VEX feed at <https://security.access.redhat.com/data/csaf/v2/vex/>. That feed has one JSON file
per CVE (about 80,000 files) and is updated continuously.

### First load: everything (recommended)

```bash
python3 rh_fix_latency.py sync --full
```

- Downloads Red Hat's latest full archive (`csaf_vex_YYYY-MM-DD.tar.zst`, ~450 MB) and streams it into the
  database without saving it.
- Then applies every change Red Hat published after the archive date.
- Takes about 4 minutes. Running it again rebuilds the database from scratch, which is safe.

If you already downloaded the archive yourself (e.g. on a slow or restricted network):

```bash
python3 rh_fix_latency.py sync --archive ~/Downloads/csaf_vex_2026-11-29.tar.zst
```

### Keeping it up to date

```bash
python3 rh_fix_latency.py sync
```

This reads Red Hat's `changes.csv` and `deletions.csv`, downloads only the CVE files that changed since the
last sync, and removes deleted ones. It usually finishes in seconds. Run it before a report, or schedule it
(see [section 7](#7-running-it-automatically)). Every few months, `sync --full` gives a clean rebuild.

### Loading only some CVEs (no full load)

```bash
python3 rh_fix_latency.py sync --cve CVE-2026-35385,CVE-2026-21710
python3 rh_fix_latency.py sync --year 2026
```

You rarely need this: `rhel-report --cve/--cve-file` fetches missing CVEs automatically. Without the full
database, the fact sheet's comparison with similar CVEs is skipped, because there is nothing to compare
against.

### Using a different database file

Every command accepts `--db PATH` **before** the command name:

```bash
python3 rh_fix_latency.py --db /data/redhat.sqlite sync --full
python3 rh_fix_latency.py --db /data/redhat.sqlite rhel-report --cve CVE-2026-35385
```

---

## 4. Reports

### `rhel-report`: RHEL 8 vs RHEL 9

The report changes shape depending on what you ask for.

**A) Fact sheet: 1 to 5 CVEs** (automatic, or force it with `--layout detail`)

```bash
python3 rh_fix_latency.py rhel-report --cve CVE-2026-35385
python3 rh_fix_latency.py rhel-report --cve CVE-2026-35385,CVE-2026-21441
```

For each CVE, per RHEL version:

- status (fixed / partly fixed / no fix yet / will not fix / not affected)
- **days to first fix** and **days to fully fixed**, with the Red Hat advisory (RHSA) and date
- a **timeline** of every update from the public date (filled dots = latest RHEL release,
  rings = older minor releases with EUS / E4S / AUS / TUS support)
- a table of **all RHEL updates**: version, advisory, date, days after public, packages
- a **comparison** with other CVEs of the same CVSS level from the same year, e.g. *"faster than 54% of
  646 comparable High CVEs (CVSS 7.0–8.9); typical wait 34 days"*, or for an unfixed CVE *"by day 231, 92% of
  comparable CVEs already had a fix"*
- packages still waiting, and a one-line summary of other Red Hat products

With 2 to 5 CVEs, a side-by-side comparison table is shown at the top.

**B) Statistics: 6 or more CVEs, or a period** (automatic, or force it with `--layout summary`)

```bash
python3 rh_fix_latency.py rhel-report --cve-file my_cves.txt
python3 rh_fix_latency.py rhel-report --since 2026-01-01 --until 2027-01-01
```

- typical wait (median) and % fixed within 1 week / 1 month / 3 months / 6 months, RHEL 8 vs RHEL 9,
  per CVSS level: Critical, High, Medium and Low
- key findings in plain language
- current status counts (fixed, partly fixed, no fix yet, will not fix)
- the longest-open Critical and High CVEs
- how much later extended-support minor releases (EUS, E4S, AUS, TUS) get fixes
- for a CVE list: a per-CVE results table, plus any IDs Red Hat has no record of

**CVE input** (`--cve` and `--cve-file`) can be in any format: one per line, comma or semicolon separated,
or a CSV / scanner export with other columns. Anything matching `CVE-YYYY-NNNN…` (4 or more digits) is
picked up, case-insensitive, and duplicates are removed. Use `--cve-file -` to read from a pipe:

```bash
cat scanner_export.csv | python3 rh_fix_latency.py rhel-report --cve-file -
```

### `report`: all Red Hat products (analyst view)

```bash
python3 rh_fix_latency.py report --since 2026-01-01 --until 2027-01-01
python3 rh_fix_latency.py report --since 2025-01-01 --family "Enterprise Linux"
```

Statistics for every product family: median / p75 / p90 days to first fix, distribution, by CVSS level,
by year, per product family, slowest fixes and oldest open CVEs.

### Opening vs saving

| You run | What happens |
|---|---|
| `rhel-report …` (no `--out`) | Report opens in the browser. Nothing is written. Save from the page if you want. |
| `rhel-report … --out FOLDER` | HTML + CSV + JSON files are written to `FOLDER`. Nothing opens. Good for scripts and cron. |
| `rhel-report … --out FOLDER --open` | Files are written **and** the saved report opens. |

Data files (via *Download data* or `--out`):

| File | Report | Contents |
|---|---|---|
| `rhel_cves.csv` | rhel-report | one row per CVE × RHEL version: CVSS score, CVSS level, Red Hat rating, status, first fix advisory/date/days, fully-fixed advisory/date/days, packages still waiting, title |
| `rhel_updates.csv` | fact sheet | one row per RHEL update: version, advisory, date, days after public, packages |
| `rhel_detail.json` | fact sheet | everything shown on the fact sheet, machine-readable |
| `rhel_summary.json` | statistics | all statistics shown on the page |
| `cve_summary.csv` | report | one row per CVE: public date, first/last fix, state, counts |
| `fixes_by_advisory_stream.csv` | report | one row per CVE × advisory × product stream |
| `first_fix_per_stream.csv` | report | earliest fix per CVE × product stream |
| `open_items.csv` | report | affected products/packages without a fix, with age |
| `summary.json` | report | all statistics shown on the page |

Very large data files (over ~8 MB compressed) cannot be packed into the page. The *Download data* menu
says so; use `--out` for those.

---

## 5. All commands and flags

```
python3 rh_fix_latency.py [--db PATH] <command> [flags]
```

### Global

| Flag | Default | Description |
|---|---|---|
| `--db PATH` | `rh_fix_latency.sqlite` | Database file to use. Put it **before** the command. |
| `-h`, `--help` | | Show help. Also works per command: `python3 rh_fix_latency.py rhel-report --help` |

### `sync`: load or refresh data

| Flag | Description |
|---|---|
| *(no flags)* | Incremental update: only CVE files changed since the last sync. Needs a previous full or partial load. |
| `--full` | Rebuild everything from Red Hat's latest full archive, then apply newer changes. |
| `--archive FILE` | Same as `--full`, but read a `csaf_vex_*.tar.zst` you already downloaded. |
| `--cve ID[,ID…]` | Download specific CVEs only. Repeatable, commas allowed. |
| `--year YYYY` | Download all CVEs filed under that year. Repeatable. |
| `--workers N` | Number of parallel parser processes (default: CPU cores − 1). |

### `rhel-report`: RHEL major-version report

| Flag | Default | Description |
|---|---|---|
| `--cve ID[,ID…]` | | CVEs to report on. Repeatable, commas allowed. |
| `--cve-file FILE` | | File with CVE IDs in any format. `-` reads from a pipe. Repeatable. |
| `--since YYYY-MM-DD` | | Only CVEs that became public on or after this date. |
| `--until YYYY-MM-DD` | | Only CVEs that became public before this date. |
| `--versions N [N…]` | `8 9` | RHEL major versions to compare, e.g. `--versions 8 9 10`. |
| `--layout auto\|detail\|summary` | `auto` | `detail` = fact sheet per CVE, `summary` = statistics. `auto` picks the fact sheet for 5 CVEs or fewer. |
| `--horizon DAYS` | 180 (period) / 0 (CVE list) | Minimum age of CVEs used in "% fixed within" and "typical wait", so recent CVEs do not distort the figures. `0` = each "within N days" figure only counts CVEs public for at least N days. |
| `--refresh` | | Re-download the listed CVEs even if they are already in the database. |
| `--out FOLDER` | | Save HTML + data files into `FOLDER` instead of opening the browser. |
| `--open` | | With `--out`: also open the saved report. |
| `--workers N` | cores − 1 | Parallel parser processes when fetching missing CVEs. |

Without `--cve`, `--cve-file`, `--since` or `--until`, the report covers every CVE in the database.

### `report`: all-products analyst report

| Flag | Default | Description |
|---|---|---|
| `--since YYYY-MM-DD` | | Only CVEs public on or after this date. |
| `--until YYYY-MM-DD` | | Only CVEs public before this date. |
| `--family TEXT` | | Limit fix metrics to product families containing TEXT, e.g. `"Enterprise Linux"`, `"OpenShift"`. Repeatable. |
| `--out FOLDER` | | Save HTML + data files into `FOLDER` instead of opening the browser. |
| `--open` | | With `--out`: also open the saved report. |

---

## 6. How the numbers are calculated

For each CVE, from its Red Hat VEX file:

1. **Public date**: `vulnerabilities[].release_date`, falling back to `document.tracking.initial_release_date`.
2. **Fixes**: every `remediations[]` entry with category `vendor_fix` is one Red Hat advisory (RHSA/RHBA).
   Its `date` is the fix date, and its `product_ids` say what it fixes.
3. **Product and package**: each product ID is resolved through `product_tree.relationships` to a product
   stream (e.g. *Red Hat Enterprise Linux AppStream (v. 9)*) and a package (from its purl).
   - `(v. 9)` = the **latest RHEL 9 release** (main stream)
   - `(v.9.4)` + EUS / E4S / AUS / TUS = an **older minor release** with extended support
4. **Days** = fix date − public date, in whole calendar days (UTC). Negative means Red Hat had already shipped
   the fix before the CVE became public (embargoed disclosure, or a CVE assigned later to an old fix).
5. Per CVE and RHEL version:
   - **First fix** = the earliest update on the latest release.
   - **Fully fixed** = the last update on the latest release, shown only once no package is still waiting.
   - **Status**: *fixed*, *partly fixed* (some packages still `known_affected` with no fix available),
     *no fix yet*, *will not fix* (`no_fix_planned`), or *not affected*.
6. **CVSS level**: from Red Hat's CVSS v3.1 base score in the VEX file (`scores[].cvss_v3.baseScore`),
   using the standard CVSS ranges: **Critical** 9.0–10.0, **High** 7.0–8.9, **Medium** 4.0–6.9,
   **Low** 0.1–3.9. CVEs without a CVSS score are counted separately. Red Hat's own rating
   (Critical / Important / Moderate / Low) does not map 1:1 to CVSS, so it is not used for grouping;
   it is kept in the `red_hat_rating` column of `rhel_cves.csv`.
7. **Typical wait** = median days to first fix, per RHEL version and CVSS level:
   1. take the CVEs of that level that affect that RHEL version and have been public for at least
      `--horizon` days (180 for a period; for a CVE list every CVE is used);
   2. for each, days to first fix = first update on the latest RHEL release − public date
      (an extended-support update is used if the latest release has none); no fix = infinitely slow;
   3. sort the list and take the middle value: half of the CVEs were fixed faster, half slower.
   If the middle value is a CVE without a fix, or more than the horizon, the report says
   "more than 180 days". Unfixed CVEs therefore never make the result look better. The fix-rate section
   also shows "median of fixed CVEs only" for comparison.
8. **% fixed within N days** only counts CVEs that have been public long enough (see `--horizon`).
9. **Comparison** (fact sheet) = other CVEs with the same CVSS level, public in the same year and at least
   180 days ago, on the same RHEL version.

Caveats:

- Red Hat's public date can differ from the NVD / CVE.org publish date.
- The advisory date is the release date as recorded in Red Hat's data.
- Products or minor releases added after a CVE was published can show long waits that are not real waiting time.

To check any CVE by hand against the raw data:

```bash
curl -s https://security.access.redhat.com/data/csaf/v2/vex/2026/cve-2026-35385.json \
  | jq '.vulnerabilities[0] | {release_date, fixes: [.remediations[] | select(.category=="vendor_fix") | {date, url}] | sort_by(.date)}'
```

---

## 7. Running it automatically

Keep the database fresh every morning and save a yearly report to a folder (cron, `crontab -e`):

```
15 6 * * * cd /path/to/rh-fix-latency && /usr/bin/env python3 rh_fix_latency.py sync >> sync.log 2>&1
30 6 * * 1 cd /path/to/rh-fix-latency && /usr/bin/env python3 rh_fix_latency.py rhel-report --since 2026-01-01 --until 2027-01-01 --out reports/$(date +\%F)
```

Use `--out` in scheduled jobs: there is no one at the browser to open the page.

---

## 8. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `can't open file '…/rh_fix_latency.py'` | You are not in the program's folder. | `cd` into the `rh-fix-latency` folder first. |
| `No previous sync recorded` | `sync` without flags needs an existing database. | Run `python3 rh_fix_latency.py sync --full` once. |
| `zstd: command not found` | `zstd` is needed for the full archive. | `brew install zstd` |
| `No CVE IDs found in the input` | The file or argument has no `CVE-YYYY-NNNN` patterns. | Check the file, e.g. `grep -i cve my_cves.txt`. |
| CVE listed as *Not in Red Hat's data* | Red Hat has no VEX file for it. It usually does not affect any Red Hat product, or is not public yet. | Nothing to do. |
| Comparison says *not enough comparable CVEs* | The database only holds a few CVEs. | Run `sync --full` once. |
| `SSL: CERTIFICATE_VERIFY_FAILED` / `unable to get local issuer certificate` | Python cannot find trusted root certificates, or a company proxy inspects HTTPS. | See [Certificates and company networks](#certificates-and-company-networks) below. |
| Browser does not open | No default browser (e.g. over SSH). | Open the printed `http://127.0.0.1:…/report` link within 5 minutes, or use `--out FOLDER`. |
| *Download data* says a file is too large | That data file is too big to pack into the page. | Re-run with `--out FOLDER`. |

### Certificates and company networks

The tool checks Red Hat's HTTPS certificate on every download, and never turns that check off. It looks for
trusted root certificates in this order:

1. Python's own certificate store, including `SSL_CERT_FILE` / `SSL_CERT_DIR` if set
2. a file you point to with `RH_FIX_CA_BUNDLE` (or `REQUESTS_CA_BUNDLE` / `CURL_CA_BUNDLE`)
3. the `certifi` package, if installed
4. the operating system's bundle (`/etc/ssl/cert.pem` on macOS, `/etc/ssl/certs/ca-certificates.crt` on
   Debian/Ubuntu, `/etc/pki/tls/certs/ca-bundle.crt` on RHEL/Fedora)

This covers the usual cause on macOS, where Python installed from python.org ships without certificates.
If you still get `CERTIFICATE_VERIFY_FAILED`:

- **Python from python.org (macOS):** run its certificate installer once, replacing `3.12` with your version:
  ```bash
  open "/Applications/Python 3.12/Install Certificates.command"
  ```
  or install `certifi`:
  ```bash
  python3 -m pip install --upgrade certifi
  ```
- **Company network or proxy** (Zscaler, Netskope, Palo Alto, …): these replace website certificates with
  the company's own. Ask IT for the company root certificate as a PEM file, then:
  ```bash
  export RH_FIX_CA_BUNDLE=/path/to/company-root-ca.pem
  python3 rh_fix_latency.py sync --full
  ```
  To make it permanent, add the `export` line to `~/.zshrc`.
- **Clock:** a wrong system date or time also breaks certificate checks.
