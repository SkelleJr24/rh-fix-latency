#!/usr/bin/env python3
"""
rh_fix_latency.py - Measure the time between a CVE becoming public and Red Hat
shipping a fix, using Red Hat's CSAF VEX feed:

    https://security.access.redhat.com/data/csaf/v2/vex/

Data model (per VEX file, one CVE each):
  published  = vulnerabilities[].release_date        (Red Hat public date)
  fix date   = vulnerabilities[].remediations[category=vendor_fix].date
               one per advisory (RHSA/RHBA/RHEA), each covering product_ids
  product_id -> product_tree.relationships -> (product stream, component)
  unfixed    = product_status.known_affected + remediation none_available
               (fix deferred / affected) or no_fix_planned (will not fix)

Latency = fix date - published date.  Negative/zero values are normal for
embargoed issues where the fix ships at (or just before) disclosure.

Only the Python standard library is used. `zstd` is needed for the full sync.

Commands
  sync         load the database: --full (all CVEs), incremental (default), or --cve/--year
  rhel-report  RHEL 8 vs 9: fact sheet for 1-5 CVEs, statistics for longer lists or a period
  report       statistics for all Red Hat products (analyst view)

Reports open in the browser and are not written to disk; use the page's Save buttons,
or --out FOLDER to write the HTML and CSV/JSON files. See README.md for every flag.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import html
import io
import json
import os
import re
import sqlite3
import ssl
import statistics
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

BASE_URL = "https://security.access.redhat.com/data/csaf/v2/vex/"
UA = "rh-fix-latency/1.0"
SCHEMA_VERSION = "1"

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def log(msg: str) -> None:
    print(f"[{dt.datetime.now():%H:%M:%S}] {msg}", file=sys.stderr, flush=True)


def parse_ts(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.astimezone(dt.timezone.utc)


def iso(t: dt.datetime | None) -> str | None:
    return t.isoformat(timespec="seconds") if t else None


# Certificate bundles commonly present on macOS / Linux, tried when Python has no CA store of its own
# (typical for the python.org macOS installer before "Install Certificates.command" is run).
SYSTEM_CA_FILES = (
    "/etc/ssl/cert.pem",                                  # macOS, Alpine
    "/etc/ssl/certs/ca-certificates.crt",                 # Debian / Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt",                   # RHEL / Fedora
    "/etc/ssl/ca-bundle.pem",                             # SUSE
    "/opt/homebrew/etc/ca-certificates/cert.pem",         # Homebrew (Apple silicon)
    "/usr/local/etc/ca-certificates/cert.pem",            # Homebrew (Intel)
)
CA_ENV_VARS = ("RH_FIX_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")
_SSL_CTX = None


def custom_ca_file() -> str | None:
    """A CA bundle the user pointed us to (e.g. a corporate proxy's root certificate)."""
    for var in CA_ENV_VARS:
        v = os.environ.get(var)
        if v:
            if not os.path.isfile(v):
                raise SystemExit(f"{var} points to {v}, but that file does not exist.")
            return v
    return None


def ssl_context() -> ssl.SSLContext:
    """Verified TLS context that also works where Python ships without trusted certificates."""
    global _SSL_CTX
    if _SSL_CTX is None:
        cafile = custom_ca_file()
        ctx = ssl.create_default_context()          # system defaults (also honours SSL_CERT_FILE / SSL_CERT_DIR)
        extra = []
        if cafile:
            extra.append(cafile)
        try:
            import certifi                           # optional: present if `pip install certifi` was run
            extra.append(certifi.where())
        except ImportError:
            pass
        extra += [p for p in SYSTEM_CA_FILES if os.path.isfile(p)][:1]
        for f in extra:
            try:
                ctx.load_verify_locations(cafile=f)
            except (OSError, ssl.SSLError):
                pass
        _SSL_CTX = ctx
    return _SSL_CTX


CERT_HELP = """
Could not verify the HTTPS certificate of security.access.redhat.com
({detail}).

This happens when Python cannot find trusted root certificates on this computer,
or when a company network/proxy inspects HTTPS traffic. Try, in this order:

  1. Python from python.org on macOS: run its certificate installer once
       open "/Applications/Python 3.X/Install Certificates.command"
     (replace 3.X with your version, e.g. 3.12), or:
       python3 -m pip install --upgrade certifi

  2. Company network / proxy (Zscaler, Netskope, Palo Alto, ...): get the
     company root certificate (PEM file) from IT and point the tool to it:
       export RH_FIX_CA_BUNDLE=/path/to/company-root-ca.pem

  3. Check the date and time of this computer are correct.
"""


def _cert_error(e) -> str | None:
    reason = getattr(e, "reason", e)
    if isinstance(reason, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(reason):
        return str(getattr(reason, "verify_message", "") or reason)
    return None


def http_get(url: str, retries: int = 4, timeout: int = 120) -> bytes:
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_context()) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            last = e
        except Exception as e:  # network hiccup
            detail = _cert_error(e)
            if detail:                # retrying will not help: explain how to fix it
                raise SystemExit(CERT_HELP.format(detail=detail))
            last = e
        time.sleep(2 ** attempt)
    raise RuntimeError(f"GET {url} failed: {last}")


PURL_RE = re.compile(r"^pkg:[^/]+/(?:[^@?#]*/)?([^/@?#]+)")
RPM_NEVRA_RE = re.compile(r"^(.+?)-\d+:")


def component_name(ref: str, purl: str | None) -> str:
    if purl:
        m = PURL_RE.match(purl)
        if m:
            return urllib.request.unquote(m.group(1))
    if "@" in ref:                      # container: ns/name@sha256:..._arch
        return ref.split("@", 1)[0]
    m = RPM_NEVRA_RE.match(ref)         # rpm: name-epoch:version-release.arch
    if m:
        return m.group(1)
    return ref


# --------------------------------------------------------------------------- #
# VEX parsing  (pure function, runs in worker processes)
# --------------------------------------------------------------------------- #

def _walk_branches(branches, family, streams, purls):
    for b in branches or ():
        cat = b.get("category")
        fam = b.get("name") if cat == "product_family" else family
        prod = b.get("product")
        if prod:
            pid = prod.get("product_id")
            if cat == "product_name":
                streams[pid] = (prod.get("name") or pid, fam or "")
            elif cat == "product_version":
                purls[pid] = (prod.get("product_identification_helper") or {}).get("purl")
        if b.get("branches"):
            _walk_branches(b["branches"], fam, streams, purls)


def parse_vex(raw: bytes, path: str = "") -> dict:
    """Return rows for the cves / fixes / open_items tables."""
    doc = json.loads(raw)
    tree = doc.get("product_tree") or {}
    streams: dict[str, tuple[str, str]] = {}
    purls: dict[str, str | None] = {}
    _walk_branches(tree.get("branches"), None, streams, purls)

    rel: dict[str, tuple[str, str]] = {}
    for r in tree.get("relationships") or ():
        fp = (r.get("full_product_name") or {}).get("product_id")
        if fp:
            rel[fp] = (r.get("relates_to_product_reference"), r.get("product_reference"))

    def resolve(pid: str) -> tuple[str, str, str]:
        """product_id -> (stream name, product family, component)."""
        if pid in rel:
            s, c = rel[pid]
        elif ":" in pid:
            s, c = pid.split(":", 1)
        else:
            s, c = pid, ""
        sname, fam = streams.get(s, (s, ""))
        return sname, fam, component_name(c, purls.get(c)) if c else ""

    document = doc.get("document") or {}
    tracking = document.get("tracking") or {}
    severity = (document.get("aggregate_severity") or {}).get("text")
    modified = tracking.get("current_release_date")

    out = {"cves": [], "fixes": [], "open": []}
    for v in doc.get("vulnerabilities") or ():
        cve = v.get("cve") or tracking.get("id")
        if not cve:
            continue
        published = parse_ts(v.get("release_date")) or parse_ts(tracking.get("initial_release_date"))
        discovered = parse_ts(v.get("discovery_date"))
        cvss = None
        for s in v.get("scores") or ():
            for k in ("cvss_v3", "cvss_v4", "cvss_v2"):
                bs = (s.get(k) or {}).get("baseScore")
                if bs is not None:
                    cvss = max(cvss or 0.0, float(bs))
                    break
        cwe = (v.get("cwe") or {}).get("id")
        title = v.get("title")

        status = v.get("product_status") or {}
        fixed_ids = set(status.get("fixed") or ())
        affected_ids = set(status.get("known_affected") or ())

        # ---- fixes: one row per (advisory, product stream) ----------------
        per_key: dict[tuple, dict] = {}
        for rem in v.get("remediations") or ():
            if rem.get("category") != "vendor_fix":
                continue
            fdate = parse_ts(rem.get("date"))
            url = rem.get("url") or ""
            adv = url.rstrip("/").rsplit("/", 1)[-1] if url else ""
            for pid in rem.get("product_ids") or ():
                sname, fam, comp = resolve(pid)
                key = (adv, sname)
                row = per_key.get(key)
                if row is None:
                    row = per_key[key] = {
                        "cve": cve, "advisory": adv, "url": url, "fix_date": fdate,
                        "stream": sname, "family": fam, "components": set(),
                    }
                elif fdate and (row["fix_date"] is None or fdate < row["fix_date"]):
                    row["fix_date"] = fdate
                if comp:
                    row["components"].add(comp)

        fixes = []
        for row in per_key.values():
            fd = row["fix_date"]
            days = hours = None
            if fd and published:
                days = (fd.date() - published.date()).days
                hours = round((fd - published).total_seconds() / 3600, 2)
            fixes.append((cve, row["advisory"], row["url"], iso(fd), row["stream"],
                          row["family"], ",".join(sorted(row["components"])), days, hours))
        out["fixes"].extend(fixes)

        # ---- open / unfixed items ----------------------------------------
        cat_for: dict[str, tuple[str, str]] = {}
        for rem in v.get("remediations") or ():
            c = rem.get("category")
            if c in ("none_available", "no_fix_planned"):
                for pid in rem.get("product_ids") or ():
                    cat_for[pid] = (c, rem.get("details") or "")
        open_rows = {}
        for pid in affected_ids:
            sname, fam, comp = resolve(pid)
            c, d = cat_for.get(pid, ("none_available", "Affected"))
            open_rows[(sname, comp, c)] = (cve, sname, fam, comp, c, d)
        out["open"].extend(open_rows.values())

        # ---- per-CVE summary ---------------------------------------------
        dated = [f for f in fixes if f[3]]
        first = min(dated, key=lambda f: f[3]) if dated else None
        last = max(dated, key=lambda f: f[3]) if dated else None
        streams_fixed = {f[4] for f in fixes}
        streams_deferred = {r[1] for r in open_rows.values() if r[4] == "none_available"}
        streams_wontfix = {r[1] for r in open_rows.values() if r[4] == "no_fix_planned"}
        if fixes and streams_deferred:
            state = "partially_fixed"
        elif fixes:
            state = "fixed"
        elif streams_deferred:
            state = "unfixed"
        elif streams_wontfix:
            state = "wont_fix"
        else:
            state = "not_affected"

        out["cves"].append((
            cve, path, iso(published), iso(discovered), severity, cvss, cwe, title,
            first[3] if first else None, first[7] if first else None, first[1] if first else None,
            last[3] if last else None, last[7] if last else None,
            len({f[1] for f in fixes}), len(streams_fixed), len(streams_deferred),
            len(streams_wontfix), state, modified,
        ))
    return out


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #

DDL = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS cves (
    cve TEXT PRIMARY KEY, file TEXT, published TEXT, discovered TEXT,
    severity TEXT, cvss REAL, cwe TEXT, title TEXT,
    first_fix_date TEXT, first_fix_days INTEGER, first_fix_advisory TEXT,
    last_fix_date TEXT, last_fix_days INTEGER,
    n_advisories INTEGER, n_streams_fixed INTEGER, n_streams_deferred INTEGER,
    n_streams_wontfix INTEGER, state TEXT, vex_modified TEXT
);
CREATE TABLE IF NOT EXISTS fixes (
    cve TEXT, advisory TEXT, url TEXT, fix_date TEXT, stream TEXT, family TEXT,
    components TEXT, days INTEGER, hours REAL
);
CREATE TABLE IF NOT EXISTS open_items (
    cve TEXT, stream TEXT, family TEXT, component TEXT, category TEXT, details TEXT
);
CREATE INDEX IF NOT EXISTS ix_fixes_cve ON fixes(cve);
CREATE INDEX IF NOT EXISTS ix_open_cve ON open_items(cve);
CREATE INDEX IF NOT EXISTS ix_cves_file ON cves(file);
"""


def db_open(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.executescript(DDL)
    con.execute("INSERT OR IGNORE INTO meta VALUES ('schema', ?)", (SCHEMA_VERSION,))
    return con


def meta_get(con, key, default=None):
    r = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r[0] if r else default


def meta_set(con, key, value):
    con.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, value))


def db_store(con: sqlite3.Connection, parsed: dict) -> None:
    for c in parsed["cves"]:
        cve = c[0]
        con.execute("DELETE FROM fixes WHERE cve=?", (cve,))
        con.execute("DELETE FROM open_items WHERE cve=?", (cve,))
        con.execute(f"INSERT OR REPLACE INTO cves VALUES ({','.join('?' * len(c))})", c)
    con.executemany("INSERT INTO fixes VALUES (?,?,?,?,?,?,?,?,?)", parsed["fixes"])
    con.executemany("INSERT INTO open_items VALUES (?,?,?,?,?,?)", parsed["open"])


def db_delete_file(con, path: str) -> int:
    cves = [r[0] for r in con.execute("SELECT cve FROM cves WHERE file=?", (path,))]
    for cve in cves:
        for t in ("fixes", "open_items", "cves"):
            con.execute(f"DELETE FROM {t} WHERE cve=?", (cve,))
    return len(cves)


# --------------------------------------------------------------------------- #
# Sync modes
# --------------------------------------------------------------------------- #

def _parse_job(args):
    path, raw = args
    try:
        return path, parse_vex(raw, path), None
    except Exception as e:  # malformed file: report, don't abort
        return path, None, f"{type(e).__name__}: {e}"


def _drain(con, futures, stats, block):
    done, pending = cf.wait(futures, return_when=cf.FIRST_COMPLETED if block else cf.ALL_COMPLETED,
                            timeout=None)
    for f in done:
        path, parsed, err = f.result()
        if err:
            stats["errors"] += 1
            log(f"  parse error {path}: {err}")
        else:
            db_store(con, parsed)
            stats["ok"] += 1
            if stats["ok"] % 2000 == 0:
                con.commit()
                log(f"  {stats['ok']:,} files processed")
    return set(pending)


def run_parallel(con, items, workers: int) -> dict:
    """items: iterable of (path, raw_bytes). Bounded in-flight window."""
    stats = {"ok": 0, "errors": 0}
    window = max(4, workers * 4)
    with cf.ProcessPoolExecutor(max_workers=workers) as ex:
        pending: set = set()
        for item in items:
            pending.add(ex.submit(_parse_job, item))
            if len(pending) >= window:
                pending = _drain(con, pending, stats, block=True)
        while pending:
            pending = _drain(con, pending, stats, block=True)
    con.commit()
    return stats


def iter_tar_stream(fileobj):
    with tarfile.open(fileobj=fileobj, mode="r|") as tf:
        for m in tf:
            if not m.isfile() or not m.name.endswith(".json"):
                continue
            name = m.name.lstrip("./")
            if not re.match(r"^\d{4}/cve-[\d-]+\.json$", name):
                # archive may contain a top-level folder; keep year/file part
                parts = name.split("/")
                name = "/".join(parts[-2:])
            f = tf.extractfile(m)
            if f:
                yield name, f.read()


def sync_full(con, archive: str | None, workers: int) -> None:
    """Stream the full archive (local file or downloaded) through zstd -> tar."""
    if archive is None:
        name = http_get(BASE_URL + "archive_latest.txt").decode().strip()
        src = BASE_URL + name
        log(f"Streaming {src} (no copy kept on disk)")
        cmd = ["curl", "-sSfL", "-A", UA]
        if custom_ca_file():
            cmd += ["--cacert", custom_ca_file()]
        curl = subprocess.Popen(cmd + [src], stdout=subprocess.PIPE)
        zin = curl.stdout
    else:
        name = os.path.basename(archive)
        log(f"Reading local archive {archive}")
        curl, zin = None, open(archive, "rb")
    m = re.search(r"(\d{4}-\d{2}-\d{2})", name)
    archive_date = m.group(1) if m else None

    zstd = subprocess.Popen(["zstd", "-dc"], stdin=zin, stdout=subprocess.PIPE)
    if zin is not None and curl is not None:
        zin.close()  # let zstd own the pipe
    for t in ("fixes", "open_items", "cves"):
        con.execute(f"DELETE FROM {t}")
    t0 = time.time()
    stats = run_parallel(con, iter_tar_stream(zstd.stdout), workers)
    zstd.wait()
    if curl:
        curl.wait()
        if curl.returncode == 60:   # curl: peer certificate cannot be authenticated
            raise SystemExit(CERT_HELP.format(detail="curl could not verify the certificate"))
        if curl.returncode != 0:
            raise SystemExit(f"download failed (curl exit {curl.returncode})")
    if zstd.returncode != 0:
        raise SystemExit(f"zstd failed (exit {zstd.returncode})")
    # The archive is a snapshot of that date; changes after it come from changes.csv.
    if archive_date:
        meta_set(con, "last_sync", f"{archive_date}T00:00:00+00:00")
    meta_set(con, "archive", name)
    con.commit()
    log(f"Full sync done: {stats['ok']:,} files, {stats['errors']} errors, {time.time()-t0:.0f}s")
    sync_incremental(con, workers)


def _fetch(path: str):
    try:
        return path, http_get(BASE_URL + path)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return path, None
        raise


def fetch_and_store(con, paths: list[str], workers: int, label: str) -> dict:
    log(f"{label}: fetching {len(paths):,} VEX files")
    missing = []

    def gen():
        with cf.ThreadPoolExecutor(max_workers=16) as tp:
            for path, raw in tp.map(_fetch, paths):
                if raw is None:
                    missing.append(path)
                    continue
                yield path, raw

    stats = run_parallel(con, gen(), workers)
    for p in missing:
        db_delete_file(con, p)
    con.commit()
    log(f"{label}: {stats['ok']:,} stored, {len(missing)} not found, {stats['errors']} errors")
    stats["missing"] = missing
    return stats


def sync_incremental(con, workers: int) -> None:
    last = meta_get(con, "last_sync")
    if not last:
        raise SystemExit("No previous sync recorded. Run `sync --full` first "
                         "(or `sync --year/--cve` for an ad-hoc subset).")
    last_t = parse_ts(last)
    rows = list(csv.reader(io.StringIO(http_get(BASE_URL + "changes.csv").decode())))
    changed, newest = {}, last_t
    for path, ts in rows:
        t = parse_ts(ts)
        if t and t > last_t:
            changed[path] = max(changed.get(path, t), t)
            newest = max(newest, t)
    dels = list(csv.reader(io.StringIO(http_get(BASE_URL + "deletions.csv").decode())))
    n_del = 0
    for path, ts in dels:
        t = parse_ts(ts)
        if t and t > last_t:
            n_del += db_delete_file(con, path)
            changed.pop(path, None)
            newest = max(newest, t)
    log(f"Incremental: {len(changed):,} changed files since {last}, {n_del} deleted CVEs")
    if changed:
        fetch_and_store(con, sorted(changed), workers, "Incremental")
    meta_set(con, "last_sync", iso(newest))
    con.commit()


def sync_subset(con, cves: list[str], years: list[str], workers: int) -> None:
    paths = []
    for c in cves:
        c = c.strip().lower()
        m = re.match(r"^cve-(\d{4})-\d+$", c)
        if not m:
            raise SystemExit(f"bad CVE id: {c}")
        paths.append(f"{m.group(1)}/{c}.json")
    if years:
        index = http_get(BASE_URL + "index.txt").decode().split()
        ys = {y.strip() for y in years}
        paths += [p for p in index if p.split("/", 1)[0] in ys]
    fetch_and_store(con, sorted(set(paths)), workers, "Subset")


CVE_RE = re.compile(r"CVE-(\d{4})-(\d{4,})", re.I)


def read_cve_list(values: list[str], files: list[str]) -> list[str]:
    """Collect CVE IDs from arguments and files (any format: txt, csv, scanner export, '-' = stdin).
    IDs are found with a pattern match, so separators, extra columns and case don't matter."""
    text = " ".join(values)
    for f in files:
        text += " " + (sys.stdin.read() if f == "-" else open(f, encoding="utf-8", errors="replace").read())
    seen, out = set(), []
    for y, n in CVE_RE.findall(text):
        c = f"CVE-{y}-{int(n):04d}"
        if c not in seen:
            seen.add(c); out.append(c)
    return out


def ensure_cves(con, cves: list[str], workers: int, refresh: bool) -> list[str]:
    """Fetch CVEs that are not in the database yet (or all of them with refresh).
    Returns the CVEs Red Hat has no VEX file for."""
    have = set()
    if not refresh:
        for i in range(0, len(cves), 500):
            chunk = cves[i:i + 500]
            have |= {r[0] for r in con.execute(
                f"SELECT cve FROM cves WHERE cve IN ({','.join('?' * len(chunk))})", chunk)}
    todo = [c for c in cves if c not in have]
    if not todo:
        log(f"All {len(cves)} CVEs already in the database")
        return []
    paths = {f"{c.split('-')[1]}/{c.lower()}.json": c for c in todo}
    stats = fetch_and_store(con, sorted(paths), workers, "CVE list")
    return sorted(paths[p] for p in stats["missing"])


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

BUCKETS = [  # (label, lo, hi) inclusive day ranges
    ("Before public date", -10**6, -1),
    ("Same day", 0, 0),
    ("1-7 days", 1, 7),
    ("8-30 days", 8, 30),
    ("31-90 days", 31, 90),
    ("91-365 days", 91, 365),
    ("> 1 year", 366, 10**6),
]
# CVSS v3 qualitative rating scale (FIRST): None 0.0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0
CVSS_LEVELS = ("Critical", "High", "Medium", "Low")
TOP_LEVELS = ("Critical", "High")
CVSS_RANGE_TXT = {"Critical": "9.0–10.0", "High": "7.0–8.9", "Medium": "4.0–6.9", "Low": "0.1–3.9"}
CVSS_BOUNDS = {"Critical": (9.0, 99.0), "High": (7.0, 9.0), "Medium": (4.0, 7.0), "Low": (0.0, 4.0)}  # lo <= x < hi (Low: x > 0)
SEV_ORDER = list(CVSS_LEVELS)
CVSS_SQL = ("(CASE WHEN c.cvss >= 9 THEN 'Critical' WHEN c.cvss >= 7 THEN 'High' "
            "WHEN c.cvss >= 4 THEN 'Medium' WHEN c.cvss > 0 THEN 'Low' END)")


def cvss_level(score) -> str | None:
    if score is None:
        return None
    score = float(score)
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low" if score > 0 else None


def pct(values, p):
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return round(s[lo] + (s[hi] - s[lo]) * (k - lo), 1)


def summarize(values):
    return {
        "n": len(values),
        "median": pct(values, 50), "p75": pct(values, 75), "p90": pct(values, 90),
        "mean": round(statistics.fmean(values), 1) if values else None,
        "same_day_or_before": round(100 * sum(v <= 0 for v in values) / len(values), 1) if values else None,
        "within_30": round(100 * sum(v <= 30 for v in values) / len(values), 1) if values else None,
    }


def bucketize(values):
    return [(lbl, sum(lo <= v <= hi for v in values)) for lbl, lo, hi in BUCKETS]


def csv_text(header, rows) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


def export_csv(con, sql, params=()) -> str:
    cur = con.execute(sql, params)
    return csv_text([d[0] for d in cur.description], cur)


def build_report(con, since: str | None, until: str | None, families: list[str]):
    """Analyst report. Returns (summary, files) where files maps file name -> text."""
    files: dict[str, str] = {}
    where, params = ["c.published IS NOT NULL"], []
    if since:
        where.append("c.published >= ?"); params.append(since)
    if until:
        where.append("c.published < ?"); params.append(until)
    w = " AND ".join(where)
    fam_clause, fam_params = "", []
    if families:
        fam_clause = " AND (" + " OR ".join("f.family LIKE ?" for _ in families) + ")"
        fam_params = [f"%{x}%" for x in families]

    # Exports ---------------------------------------------------------------
    files["cve_summary.csv"] = export_csv(con,
               f"SELECT c.* FROM cves c WHERE {w} ORDER BY c.published", params)
    files["fixes_by_advisory_stream.csv"] = export_csv(con,
               f"""SELECT f.cve, c.cvss, {CVSS_SQL} AS cvss_level, c.severity AS red_hat_rating,
                          c.published, f.advisory, f.fix_date, f.days, f.hours,
                          f.family, f.stream, f.components, f.url
                   FROM fixes f JOIN cves c USING(cve) WHERE {w}{fam_clause}
                   ORDER BY f.cve, f.fix_date""", params + fam_params)
    files["first_fix_per_stream.csv"] = export_csv(con,
               f"""SELECT f.cve, c.cvss, {CVSS_SQL} AS cvss_level, c.severity AS red_hat_rating,
                          c.published, f.family, f.stream,
                          MIN(f.fix_date) AS first_fix_date, MIN(f.days) AS days,
                          COUNT(DISTINCT f.advisory) AS advisories
                   FROM fixes f JOIN cves c USING(cve) WHERE {w}{fam_clause} AND f.days IS NOT NULL
                   GROUP BY f.cve, f.stream ORDER BY f.cve""", params + fam_params)
    files["open_items.csv"] = export_csv(con,
               f"""SELECT o.cve, c.cvss, {CVSS_SQL} AS cvss_level, c.severity AS red_hat_rating, c.published,
                          CAST(julianday('now') - julianday(c.published) AS INTEGER) AS age_days,
                          o.family, o.stream, o.component, o.category, o.details
                   FROM open_items o JOIN cves c USING(cve) WHERE {w}
                   ORDER BY c.published""", params)

    # Metrics ---------------------------------------------------------------
    # "First fix": earliest fix for the CVE in ANY product (vendor response time).
    if families:
        ff = con.execute(
            f"""SELECT c.cve, {CVSS_SQL}, substr(c.published,1,4), MIN(f.days)
                FROM cves c JOIN fixes f USING(cve)
                WHERE {w}{fam_clause} AND f.days IS NOT NULL GROUP BY c.cve""",
            params + fam_params).fetchall()
    else:
        ff = con.execute(
            f"""SELECT c.cve, {CVSS_SQL}, substr(c.published,1,4), c.first_fix_days
                FROM cves c WHERE {w} AND c.first_fix_days IS NOT NULL""", params).fetchall()
    first_days = [r[3] for r in ff]

    # "Per stream": earliest fix per (CVE, product stream) - what a customer on that product waits.
    ps = con.execute(
        f"""SELECT f.family, f.stream, {CVSS_SQL}, MIN(f.days)
            FROM fixes f JOIN cves c USING(cve)
            WHERE {w}{fam_clause} AND f.days IS NOT NULL GROUP BY f.cve, f.stream""",
        params + fam_params).fetchall()

    by_sev = {s: summarize([r[3] for r in ff if r[1] == s]) for s in SEV_ORDER}
    years = sorted({r[2] for r in ff})
    by_year = {y: {s: pct([r[3] for r in ff if r[2] == y and r[1] == s], 50) for s in SEV_ORDER}
               | {"all": pct([r[3] for r in ff if r[2] == y], 50),
                  "n": sum(1 for r in ff if r[2] == y)} for y in years}
    fam_vals: dict[str, list] = {}
    for fam, _s, _sev, d in ps:
        fam_vals.setdefault(fam or "(unknown)", []).append(d)
    by_family = sorted(((f, summarize(v)) for f, v in fam_vals.items() if len(v) >= 20),
                       key=lambda x: -x[1]["n"])

    states = dict(con.execute(f"SELECT state, COUNT(*) FROM cves c WHERE {w} GROUP BY state", params))
    total = sum(states.values())

    slowest = con.execute(
        f"""SELECT c.cve, {CVSS_SQL}, c.published, c.first_fix_date, c.first_fix_days,
                   c.first_fix_advisory, c.title
            FROM cves c WHERE {w} AND c.cvss >= 7
              AND c.first_fix_days IS NOT NULL
            ORDER BY c.first_fix_days DESC LIMIT 25""", params).fetchall()
    open_crit = con.execute(
        f"""SELECT c.cve, {CVSS_SQL}, c.published,
                   CAST(julianday('now') - julianday(c.published) AS INTEGER) AS age,
                   c.n_streams_deferred, c.n_streams_fixed, c.title
            FROM cves c WHERE {w} AND c.state IN ('unfixed','partially_fixed')
              AND c.cvss >= 7
            ORDER BY age DESC LIMIT 25""", params).fetchall()

    # Censoring-aware fix rate: of affected CVEs that have been public >= N days,
    # what share got a first fix within N days?  Unaffected CVEs are excluded.
    now = dt.datetime.now(dt.timezone.utc)
    fix_rate = []
    for n in (0, 7, 30, 90, 180):
        cutoff = iso(now - dt.timedelta(days=n))
        row = {}
        for sev in [None] + SEV_ORDER:
            q = (f"SELECT COUNT(*), SUM(c.first_fix_days IS NOT NULL AND c.first_fix_days <= ?) "
                 f"FROM cves c WHERE {w} AND c.state != 'not_affected' AND c.published <= ?")
            p = [n] + params + [cutoff]
            if sev:
                q += f" AND {CVSS_SQL} = ?"; p.append(sev)
            tot, ok = con.execute(q, p).fetchone()
            row[sev or "all"] = (round(100 * (ok or 0) / tot, 1) if tot else None, tot)
        fix_rate.append((n, row))
    late_assigned = con.execute(
        f"SELECT COUNT(*) FROM cves c WHERE {w} AND c.first_fix_days < -30", params).fetchone()[0]

    summary = {
        "generated": iso(dt.datetime.now(dt.timezone.utc)),
        "fix_rate_within_days": fix_rate, "fixed_30d_before_public": late_assigned,
        "last_sync": meta_get(con, "last_sync"),
        "filter": {"since": since, "until": until, "families": families},
        "cves_total": total, "states": states,
        "first_fix": summarize(first_days), "first_fix_buckets": bucketize(first_days),
        "first_fix_by_severity": by_sev, "median_first_fix_by_year": by_year,
        "per_stream": summarize([r[3] for r in ps]),
        "per_stream_by_family": by_family,
        "slowest_critical_important": slowest, "oldest_open_critical_important": open_crit,
    }
    files["summary.json"] = json.dumps(summary, indent=2, default=str)
    files["report.html"] = render_html(summary)
    return summary, files


# ---- HTML ---------------------------------------------------------------- #

def _fmt(v, suffix=""):
    return "–" if v is None else f"{v:,}{suffix}" if isinstance(v, int) else f"{v}{suffix}"


def _bar_chart(rows, color="var(--accent)"):
    """rows: [(label, value)] -> horizontal bar chart in inline SVG."""
    if not rows:
        return "<p class=muted>No data</p>"
    mx = max(v for _, v in rows) or 1
    total = sum(v for _, v in rows) or 1
    h, lw, bw = 26, 150, 420
    parts = [f'<svg viewBox="0 0 {lw + bw + 110} {h * len(rows) + 4}" role="img" class="chart">']
    for i, (lbl, v) in enumerate(rows):
        y = i * h + 2
        w = max(1, bw * v / mx) if v else 0
        parts.append(
            f'<text x="{lw - 8}" y="{y + 17}" text-anchor="end" class="lbl">{html.escape(str(lbl))}</text>'
            f'<rect x="{lw}" y="{y + 4}" width="{w:.1f}" height="{h - 8}" rx="3" fill="{color}">'
            f'<title>{html.escape(str(lbl))}: {v:,}</title></rect>'
            f'<text x="{lw + w + 6:.1f}" y="{y + 17}" class="val">{v:,} '
            f'<tspan class="muted">({100 * v / total:.0f}%)</tspan></text>')
    parts.append("</svg>")
    return "".join(parts)


def _line_chart(by_year):
    years = [y for y in by_year if by_year[y]["n"] >= 10]
    if len(years) < 2:
        return "<p class=muted>Not enough years for a trend</p>"
    series = [("all", "All", "var(--ink)")] + [
        (s, s, c) for s, c in zip(SEV_ORDER, ["var(--crit)", "var(--imp)", "var(--mod)", "var(--low)"])]
    vals = [by_year[y][k] for y in years for k, _, _ in series if by_year[y][k] is not None]
    mx = max(vals + [1])
    W, H, L, B, T = 720, 260, 44, 30, 10
    x = lambda i: L + (W - L - 20) * i / (len(years) - 1)
    y = lambda v: T + (H - T - B) * (1 - v / mx)
    out = [f'<svg viewBox="0 0 {W} {H + 24}" class="chart" role="img">']
    for k in range(5):
        v = mx * k / 4
        out.append(f'<line x1="{L}" x2="{W - 20}" y1="{y(v):.1f}" y2="{y(v):.1f}" class="grid"/>'
                   f'<text x="{L - 6}" y="{y(v) + 4:.1f}" text-anchor="end" class="lbl">{v:.0f}</text>')
    step = max(1, len(years) // 12)
    for i, yr in enumerate(years):
        if i % step == 0 or i == len(years) - 1:
            out.append(f'<text x="{x(i):.1f}" y="{H - B + 18}" text-anchor="middle" class="lbl">{yr}</text>')
    for k, name, col in series:
        pts = [(x(i), y(by_year[yr][k]), by_year[yr][k], yr) for i, yr in enumerate(years)
               if by_year[yr][k] is not None]
        if len(pts) < 2:
            continue
        d = " ".join(f"{'M' if j == 0 else 'L'}{px:.1f},{py:.1f}" for j, (px, py, _, _) in enumerate(pts))
        wdt = 3 if k == "all" else 1.8
        out.append(f'<path d="{d}" fill="none" stroke="{col}" stroke-width="{wdt}"/>')
        for px, py, v, yr in pts:
            out.append(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="3" fill="{col}">'
                       f'<title>{yr} {name}: median {v} days</title></circle>')
    lx = L
    for k, name, col in series:
        out.append(f'<rect x="{lx}" y="{H + 8}" width="12" height="4" fill="{col}"/>'
                   f'<text x="{lx + 16}" y="{H + 14}" class="lbl" text-anchor="start">{name}</text>')
        lx += 100
    out.append("</svg>")
    return "".join(out)


def render_html(s: dict) -> str:
    ff, pst = s["first_fix"], s["per_stream"]
    st = s["states"]
    flt = s["filter"]
    scope = ", ".join(x for x in [
        f"published ≥ {flt['since']}" if flt["since"] else "",
        f"published < {flt['until']}" if flt["until"] else "",
        f"families: {', '.join(flt['families'])}" if flt["families"] else ""] if x) or "all CVEs"

    def kpi(label, value, sub=""):
        return f'<div class="kpi"><div class="kl">{label}</div><div class="kv">{value}</div><div class="ks">{sub}</div></div>'

    sev_rows = "".join(
        f"<tr><td><span class='sev {k.lower()}'>{k}</span></td><td>{_fmt(v['n'])}</td><td>{_fmt(v['median'])}</td>"
        f"<td>{_fmt(v['p75'])}</td><td>{_fmt(v['p90'])}</td><td>{_fmt(v['same_day_or_before'], '%')}</td>"
        f"<td>{_fmt(v['within_30'], '%')}</td></tr>"
        for k, v in s["first_fix_by_severity"].items())
    fam_rows = "".join(
        f"<tr><td>{html.escape(f)}</td><td>{_fmt(v['n'])}</td><td>{_fmt(v['median'])}</td><td>{_fmt(v['p75'])}</td>"
        f"<td>{_fmt(v['p90'])}</td><td>{_fmt(v['within_30'], '%')}</td></tr>"
        for f, v in s["per_stream_by_family"][:30])

    def cve_link(c):
        return f"<a href='https://access.redhat.com/security/cve/{c}'>{c}</a>"

    slow_rows = "".join(
        f"<tr><td>{cve_link(r[0])}</td><td><span class='sev {(r[1] or '').lower()}'>{r[1]}</span></td>"
        f"<td>{(r[2] or '')[:10]}</td><td>{(r[3] or '')[:10]}</td><td class=num>{r[4]:,}</td>"
        f"<td><a href='https://access.redhat.com/errata/{r[5]}'>{r[5]}</a></td><td>{html.escape(r[6] or '')}</td></tr>"
        for r in s["slowest_critical_important"])
    open_rows = "".join(
        f"<tr><td>{cve_link(r[0])}</td><td><span class='sev {(r[1] or '').lower()}'>{r[1]}</span></td>"
        f"<td>{(r[2] or '')[:10]}</td><td class=num>{r[3]:,}</td><td class=num>{r[4]}</td><td class=num>{r[5]}</td>"
        f"<td>{html.escape(r[6] or '')}</td></tr>"
        for r in s["oldest_open_critical_important"])

    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Red Hat CVE fix latency</title>
<style>{REPORT_CSS}</style></head><body><main>
<h1>Red Hat CVE fix latency</h1>
<div class=muted>Time from CVE public date to first Red Hat fix · scope: {html.escape(scope)} ·
data synced {html.escape(str(s['last_sync']))} · generated {s['generated'][:16].replace('T', ' ')} UTC</div>

<div class=kpis>
{kpi("CVEs in scope", _fmt(s['cves_total']), f"{_fmt(ff['n'])} with a dated fix")}
{kpi("Median days to first fix", _fmt(ff['median']), f"p75 {_fmt(ff['p75'])} · p90 {_fmt(ff['p90'])}")}
{kpi("Fixed by public date", _fmt(ff['same_day_or_before'], '%'), "first fix ≤ 0 days")}
{kpi("Fixed within 30 days", _fmt(ff['within_30'], '%'), "first fix in any product")}
{kpi("Median per product stream", _fmt(pst['median']), f"{_fmt(pst['n'])} CVE×stream pairs")}
{kpi("Still unfixed", _fmt(st.get('unfixed', 0) + st.get('partially_fixed', 0)),
     f"{_fmt(st.get('unfixed', 0))} no fix · {_fmt(st.get('partially_fixed', 0))} partial")}
</div>

<h2>Distribution of days to first fix</h2>
<div class=card>{_bar_chart(s['first_fix_buckets'])}</div>

<h2>Fix rate within N days (censoring-aware)</h2>
<div class=card><table><tr><th>Within</th><th>All affected</th>{''.join(f"<th><span class='sev {k.lower()}'>{k}</span></th>" for k in SEV_ORDER)}</tr>
{''.join(f"<tr><td>{'by public date' if n == 0 else f'{n} days'}</td>" + ''.join(
    f"<td>{_fmt(row[k][0], '%')} <span class=muted>of {_fmt(row[k][1])}</span></td>" for k in ['all'] + SEV_ORDER) + "</tr>"
    for n, row in s['fix_rate_within_days'])}</table>
<p class=note>Share of affected CVEs (excluding "not affected") with a first fix within N days, counting only CVEs
public for at least N days. This avoids the bias in the medians below, which only see CVEs that already have a fix
and therefore under-represent slow fixes for recently published CVEs.
{_fmt(s['fixed_30d_before_public'])} CVEs had a fix more than 30 days before their public date (late CVE assignment
for an already-patched bug).</p></div>

<h2>By CVSS level (days to first fix in any product, fixed CVEs only)</h2>
<div class=card><table><tr><th>CVSS level</th><th>CVEs</th><th>Median</th><th>p75</th><th>p90</th>
<th>≤ public date</th><th>≤ 30 days</th></tr>{sev_rows}</table></div>

<h2>Median days to first fix by publication year</h2>
<div class=card>{_line_chart(s['median_first_fix_by_year'])}</div>

<h2>Per product family (first fix per CVE × product stream)</h2>
<div class=card><table><tr><th>Product family</th><th>Pairs</th><th>Median</th><th>p75</th><th>p90</th>
<th>≤ 30 days</th></tr>{fam_rows}</table></div>

<h2>CVE state</h2>
<div class=card>{_bar_chart(sorted(st.items(), key=lambda x: -x[1]), "var(--muted)")}</div>

<h2>Slowest first fixes: Critical and High CVEs</h2>
<div class=card><table><tr><th>CVE</th><th>CVSS level</th><th>Public</th><th>First fix</th><th>Days</th>
<th>Advisory</th><th>Title</th></tr>{slow_rows}</table></div>

<h2>Oldest open Critical and High CVEs</h2>
<div class=card><table><tr><th>CVE</th><th>CVSS level</th><th>Public</th><th>Age (days)</th>
<th>Streams pending</th><th>Streams fixed</th><th>Title</th></tr>{open_rows}</table></div>

<h2>Method</h2>
<p class=note>Source: Red Hat CSAF VEX feed. Public date = <code>vulnerabilities.release_date</code> (Red Hat's
public date, which can differ from the NVD/CVE.org publish date). Fix date = <code>date</code> of each
<code>vendor_fix</code> remediation (one per advisory). Days are UTC calendar-day differences; negative values mean
the fix shipped before Red Hat's public date (embargoed / coordinated disclosure). "First fix" is the earliest
advisory for the CVE in any product; "per product stream" takes the earliest advisory for each CVE × stream (e.g.
RHEL 9.2 EUS), which is closer to what a customer on that product waits. Late fixes in streams added after the
CVE (new container images, new minor releases) inflate the per-stream tail. Unfixed = <code>known_affected</code>
with remediation <code>none_available</code>; <code>no_fix_planned</code> counts as "won't fix".</p>
</main></body></html>"""


# --------------------------------------------------------------------------- #
# Plain-language RHEL major-version report
# --------------------------------------------------------------------------- #

RHEL_VER_RE = re.compile(r"\(v\.\s*(\d+)(?:\.(\d+))?\)")
RHEL_MAJOR_RE = re.compile(r"Enterprise Linux (\d+)$")
EXT_TYPES = ("EUS EXTENSION", "E4S", "AUS", "TUS", "EUS")
WINDOWS = (7, 30, 90, 180)


def rhel_stream(stream: str):
    """-> (major, minor|None, support_type) for a RHEL stream name, else None."""
    if "Enterprise Linux" not in stream and "CodeReady Linux Builder" not in stream:
        return None
    if "AI" in stream.split("Enterprise Linux", 1)[-1][:6] or "NVIDIA" in stream or "Certification" in stream:
        return None
    m = RHEL_VER_RE.search(stream)
    if m:
        minor = int(m.group(2)) if m.group(2) is not None else None
        kind = next((t for t in EXT_TYPES if f" {t} " in f" {stream} "), "")
        return int(m.group(1)), minor, kind
    m = RHEL_MAJOR_RE.search(stream)
    if m:  # unfixed items are recorded against the whole major ("Red Hat Enterprise Linux 9")
        return int(m.group(1)), None, ""
    return None


def censored_median(values, horizon):
    """Median wait where unfixed CVEs count as 'longer than horizon'. None => > horizon."""
    if not values:
        return None
    s = sorted(v if v is not None else float("inf") for v in values)
    mid = s[(len(s) - 1) // 2]
    if mid == float("inf") or (horizon and mid > horizon):
        return None
    return max(0, int(mid))


def rhel_status(s):
    fixed = s["main"] is not None or s["any"] is not None
    if fixed and s["deferred"]:
        return "partly_fixed"
    if fixed:
        return "fixed"
    if s["deferred"]:
        return "waiting"
    return "wont_fix" if s["wontfix"] else "fixed"


def collect_rhel(con, w: str, params: list, majors: list[int]):
    """Per (CVE, RHEL major) fix state for the CVEs matching WHERE clause `w` (alias c).
    Returns (cves, st, ext):
      cves[cve]            -> {sev, pub, title}
      st[(cve, major)]     -> first/last main-stream fix, earliest fix anywhere, deferred packages, won't-fix flag
      ext[(cve, major, l)] -> earliest days for extended-support label l (e.g. '9.6 EUS')"""
    cves = {r[0]: {"sev": r[1], "pub": parse_ts(r[2]), "title": r[3], "cvss": r[4], "lvl": cvss_level(r[4])}
            for r in con.execute(f"SELECT cve, severity, published, title, cvss FROM cves c WHERE {w}", params)}
    st: dict[tuple, dict] = {}
    ext: dict[tuple, int] = {}

    def slot(cve, major):
        return st.setdefault((cve, major), {"main": None, "any": None, "deferred": set(),
                                             "wontfix": False, "main_adv": None, "main_date": None,
                                             "last": None, "last_adv": None, "last_date": None,
                                             "any_adv": None, "any_date": None})
    for cve, stream, days, adv, comps, fdate in con.execute(
            f"SELECT f.cve, f.stream, f.days, f.advisory, f.components, f.fix_date FROM fixes f "
            f"JOIN cves c USING(cve) WHERE {w} AND f.days IS NOT NULL", params):
        info = rhel_stream(stream)
        if not info or info[0] not in majors:
            continue
        major, minor, kind = info
        s = slot(cve, major)
        if s["any"] is None or days < s["any"]:
            s["any"], s["any_adv"], s["any_date"] = days, adv, fdate
        if minor is None:
            if s["main"] is None or days < s["main"]:
                s["main"], s["main_adv"], s["main_date"] = days, adv, fdate
            if s["last"] is None or days > s["last"]:
                s["last"], s["last_adv"], s["last_date"] = days, adv, fdate
        elif kind:
            k = (cve, major, f"{major}.{minor} {kind}")
            ext[k] = min(ext.get(k, days), days)
    for cve, stream, comp, cat in con.execute(
            f"SELECT o.cve, o.stream, o.component, o.category FROM open_items o "
            f"JOIN cves c USING(cve) WHERE {w}", params):
        info = rhel_stream(stream)
        if not info or info[0] not in majors or info[1] is not None:
            continue
        s = slot(cve, info[0])
        if cat == "none_available":
            s["deferred"].add(comp)
        else:
            s["wontfix"] = True
    return cves, st, ext


def build_rhel_report(con, majors: list[int], since: str | None, until: str | None,
                      horizon: int = 180, cve_list: list[str] | None = None,
                      not_found: list[str] | None = None) -> dict:
    """RHEL statistics report, broken down by CVSS level. Returns (result, files)."""
    files: dict[str, str] = {}
    now = dt.datetime.now(dt.timezone.utc)
    where, params = ["c.published IS NOT NULL"], []
    if cve_list is not None:
        con.execute("CREATE TEMP TABLE IF NOT EXISTS sel (cve TEXT PRIMARY KEY)")
        con.execute("DELETE FROM temp.sel")
        con.executemany("INSERT OR IGNORE INTO temp.sel VALUES (?)", [(c,) for c in cve_list])
        where.append("c.cve IN (SELECT cve FROM temp.sel)")
    if since:
        where.append("c.published >= ?"); params.append(since)
    if until:
        where.append("c.published < ?"); params.append(until)
    w = " AND ".join(where)

    cves, st, ext = collect_rhel(con, w, params, majors)
    status = rhel_status
    fix_of = lambda s: s["main"] if s["main"] is not None else s["any"]
    age = lambda cve: (now - cves[cve]["pub"]).days

    cohort_cut = now - dt.timedelta(days=horizon)
    result = {"generated": iso(now), "last_sync": meta_get(con, "last_sync"), "since": since,
              "until": until, "horizon": horizon, "cohort_end": iso(cohort_cut), "majors": {}}
    rows_csv = []
    for major in majors:
        items = [(cve, s) for (cve, mj), s in st.items() if mj == major and cve in cves]
        out = {"levels": {}, "no_score": sum(1 for cve, _ in items if not cves[cve]["lvl"])}
        for lvl in CVSS_LEVELS:
            g = [(cve, s) for cve, s in items if cves[cve]["lvl"] == lvl]
            # CVEs used for "typical wait" / "% fixed within": public for at least `horizon` days
            cohort = [fix_of(s) for cve, s in g if cves[cve]["pub"] <= cohort_cut]

            def within(n):
                pool = cohort if horizon else [fix_of(s) for cve, s in g if age(cve) >= n]
                return round(100 * sum(1 for v in pool if v is not None and v <= n) / len(pool)) if pool else None
            counts = {k: 0 for k in ("fixed", "partly_fixed", "waiting", "wont_fix")}
            for _, s in g:
                counts[status(s)] += 1
            fixed_days = sorted(v for v in cohort if v is not None)
            out["levels"][lvl] = {
                "affected": len(g),
                "counts": counts,
                "open": counts["waiting"] + counts["partly_fixed"],
                "cohort_n": len(cohort),
                "cohort_fixed": len(fixed_days),
                "within": {n: within(n) for n in WINDOWS},
                "before_public": (round(100 * sum(1 for v in cohort if v is not None and v <= 0) / len(cohort))
                                  if cohort else None),
                "median": censored_median(cohort, horizon),
                "median_fixed_only": int(statistics.median(fixed_days)) if fixed_days else None,
            }
        # Oldest Critical / High CVEs still waiting for a full fix
        waiting = sorted(((cve, s) for cve, s in items if cves[cve]["lvl"] in TOP_LEVELS and s["deferred"]),
                         key=lambda x: cves[x[0]]["pub"])[:12]
        out["oldest_waiting"] = [
            (cve, cves[cve]["lvl"], cves[cve]["cvss"], cves[cve]["pub"].date().isoformat(), age(cve),
             (", ".join(sorted(s["deferred"])[:3]) + (f" +{len(s['deferred']) - 3} more" if len(s["deferred"]) > 3 else "")),
             "partly fixed" if (s["any"] is not None) else "no fix yet", cves[cve]["title"] or "")
            for cve, s in waiting]
        # Extended-support minor releases: extra days compared with the latest release (Critical + High)
        lag: dict[str, list] = {}
        for (cve, mj, label), d in ext.items():
            if mj != major or cve not in cves or cves[cve]["lvl"] not in TOP_LEVELS:
                continue
            m = st.get((cve, major), {}).get("main")
            if m is not None:
                lag.setdefault(label, []).append(d - m)
        out["extended"] = sorted(
            ((lbl, len(v), int(statistics.median(v)), round(100 * sum(x <= 7 for x in v) / len(v)))
             for lbl, v in lag.items() if len(v) >= (3 if cve_list is not None else 10)),
            key=lambda r: [-int(x) if x.isdigit() else 0 for x in re.split(r"[. ]", r[0])[:2]])
        result["majors"][major] = out
        for cve, s in items:
            c = cves[cve]
            main = s["main"] is not None
            st_ = status(s)
            rows_csv.append((
                cve, f"RHEL {major}", c["cvss"] if c["cvss"] is not None else "", c["lvl"] or "no score",
                c["sev"] or "", c["pub"].date().isoformat(), st_,
                s["main_adv"] if main else (s["any_adv"] or ""),
                (s["main_date"] if main else s["any_date"] or "")[:10],
                s["main"] if main else s["any"],
                "main" if main else ("extended support only" if s["any"] is not None else ""),
                s["last_adv"] or "", (s["last_date"] or "")[:10],
                s["last"] if (s["last"] is not None and st_ == "fixed") else "",
                ";".join(sorted(s["deferred"])), age(cve), c["title"] or ""))
        if cve_list is not None:
            for cve in cves:
                if (cve, major) not in st:
                    c = cves[cve]
                    rows_csv.append((cve, f"RHEL {major}", c["cvss"] if c["cvss"] is not None else "",
                                     c["lvl"] or "no score", c["sev"] or "", c["pub"].date().isoformat(),
                                     "not_affected", "", "", "", "", "", "", "", "", age(cve), c["title"] or ""))

    header = ["cve", "rhel", "cvss_score", "cvss_level", "red_hat_rating", "public_date", "status",
              "first_fix_advisory", "first_fix_date", "days_to_first_fix", "first_fix_stream",
              "last_main_advisory", "last_main_date", "days_to_fully_fixed",
              "packages_still_waiting", "days_since_public", "title"]
    rows_csv.sort()
    result["cve_rows"] = rows_csv if cve_list is not None else None
    result["list_mode"] = cve_list is not None
    result["requested"] = len(cve_list) if cve_list is not None else None
    result["not_found"] = not_found or []
    if cve_list is not None:
        result["no_public_date"] = [c for c in cve_list if c not in cves and c not in (not_found or [])]
    files["rhel_cves.csv"] = csv_text(header, rows_csv + [
        [c, "", "", "", "", "", "not_in_red_hat_data"] + [""] * (len(header) - 7) for c in result["not_found"]])
    files["rhel_summary.json"] = json.dumps({k: v for k, v in result.items() if k != "cve_rows"},
                                            indent=2, default=str)
    files["rhel_report.html"] = render_rhel_html(result, majors)
    return result, files


def render_rhel_html(r: dict, majors: list[int]) -> str:
    M = r["majors"]
    colors = ["var(--s1)", "var(--s2)", "var(--s3)"]
    col = {mj: colors[i % 3] for i, mj in enumerate(majors)}
    H = r["horizon"]
    cohort_end = r["cohort_end"][:10]
    period = f"{(r['since'] or 'all')[:10]} to {(r['until'] or 'now')[:10]}"
    yr = (r["since"] or "")[:4]
    period_txt = f"in {yr}" if r["since"] and r["until"] and r["until"][:4] == str(int(yr) + 1) else f"from {period}"
    LM = r.get("list_mode")
    if LM:
        period_txt = "in your list"
    L = lambda mj, lvl: M[mj]["levels"][lvl]
    lvl_tag = lambda lvl: f"<span class='sev {lvl.lower()}'>{lvl}</span>"
    rhel = lambda mj: f"<b style='color:{col[mj]}'>RHEL {mj}</b>"

    def wait_txt(m):
        if m is not None:
            return f"{m} days"
        return "unknown (most are still unfixed)" if not H else f"more than {H} days"

    fair_txt = ("A CVE only counts toward \"within 1 month\" once it has been public for at least a month "
                "(and so on), so very recent CVEs do not lower the figures." if LM else
                f"Only CVEs that became public before {cohort_end} are counted, so every CVE has had at least {H} days.")
    sub_txt = (f"your list of {r['requested']:,} CVEs" if LM else f"CVEs that became public {period_txt}")

    # ---- headline ------------------------------------------------------------
    def headline():
        out = []
        for lvl in TOP_LEVELS:
            parts = [f"{rhel(mj)} <b>{wait_txt(L(mj, lvl)['median'])}</b>" for mj in majors if L(mj, lvl)["affected"]]
            if parts:
                out.append(f"<b>{lvl}</b> CVEs: typical wait for a fix " + ", ".join(parts))
        return ". ".join(out) + "." if out else "No Critical or High CVEs affect these RHEL versions."

    # ---- version cards: one row per CVSS level --------------------------------
    def card(mj):
        rows = "".join(
            f"<tr><td>{lvl_tag(lvl)}</td><td class=num>{_fmt(L(mj, lvl)['affected'])}</td>"
            f"<td class=num><b>{wait_txt(L(mj, lvl)['median']) if L(mj, lvl)['affected'] else '–'}</b></td>"
            f"<td class=num>{_fmt(L(mj, lvl)['within'][30], '%') if L(mj, lvl)['within'][30] is not None else '–'}</td>"
            f"<td class=num>{_fmt(L(mj, lvl)['open'])}</td></tr>" for lvl in CVSS_LEVELS)
        ns = M[mj]["no_score"]
        note = f"<p class='small muted'>{ns:,} CVEs without a CVSS score are not included above.</p>" if ns else ""
        return f"""<section class="ver" style="--c:{col[mj]}">
  <h2><span class=dot></span>RHEL {mj}</h2>
  <table><tr><th>CVSS level</th><th class=num>CVEs</th><th class=num>Typical wait for a fix</th>
  <th class=num>Fixed within 1 month</th><th class=num>Open now</th></tr>{rows}</table>{note}
</section>"""

    def takeaways():
        a, b = majors[0], majors[-1]
        out = []
        for lvl in TOP_LEVELS:
            la, lb = L(a, lvl), L(b, lvl)
            if not la["affected"] or not lb["affected"] or la["median"] is None or lb["median"] is None:
                continue
            diff = abs(la["median"] - lb["median"])
            if diff <= 5:
                out.append(f"<b>{lvl} CVEs:</b> RHEL {a} and RHEL {b} get fixes at about the same speed "
                           f"(typical wait {la['median']} and {lb['median']} days; {_fmt(lb['within'][30])}% fixed "
                           f"within a month on RHEL {b}).")
            else:
                fast = a if la["median"] < lb["median"] else b
                out.append(f"<b>{lvl} CVEs:</b> RHEL {fast} gets fixes about {diff} days sooner "
                           f"(typical wait {la['median']} vs {lb['median']} days).")
        bp = [(lvl, L(b, lvl)["before_public"]) for lvl in TOP_LEVELS if L(b, lvl)["before_public"] is not None]
        if bp:
            out.append("Fix ready on or before the public date (RHEL " + str(b) + "): " +
                       ", ".join(f"{p}% of {lvl} CVEs" for lvl, p in bp) + ".")
        low = [(lvl, L(b, lvl)["within"][180]) for lvl in ("Medium", "Low") if L(b, lvl)["within"][180] is not None]
        if low:
            out.append("Fixed within 6 months (RHEL " + str(b) + "): " +
                       ", ".join(f"{p}% of {lvl} CVEs" for lvl, p in low) +
                       ". Red Hat usually ships these in later regular updates.")
        opens = [f"{sum(L(mj, lvl)['open'] for lvl in TOP_LEVELS):,} on RHEL {mj}" for mj in majors]
        out.append(f"Critical and High CVEs {'from your list' if LM else 'from this period'} still waiting for a fix "
                   f"for at least one package: " + ", ".join(opens) + ".")
        return "".join(f"<li>{x}</li>" for x in out)

    # ---- grouped bar chart: % fixed within N days ----------------------------
    def bars(lvl):
        labels = {7: "1 week", 30: "1 month", 90: "3 months", 180: "6 months"}
        rows = len(WINDOWS)
        bh, gap, lw, pw = 16, 2, 130, 500
        rh = len(majors) * (bh + gap) + 14
        h = rows * rh + 30
        svg = [f'<svg viewBox="0 0 {lw + pw + 60} {h}" class="chart" role="img" aria-label="{lvl} CVEs fixed within time">']
        for k in range(0, 101, 25):
            x = lw + pw * k / 100
            svg.append(f'<line x1="{x}" x2="{x}" y1="0" y2="{rows * rh}" class="grid"/>'
                       f'<text x="{x}" y="{rows * rh + 16}" text-anchor="middle" class="tick">{k}%</text>')
        for i, n in enumerate(WINDOWS):
            y0 = i * rh + 4
            svg.append(f'<text x="{lw - 10}" y="{y0 + len(majors) * (bh + gap) / 2 + 4}" text-anchor="end" '
                       f'class="lbl">within {labels[n]}</text>')
            for j, mj in enumerate(majors):
                v = L(mj, lvl)["within"][n] or 0
                y = y0 + j * (bh + gap)
                wd = max(2, pw * v / 100)
                svg.append(f'<g class="bar"><rect x="{lw}" y="{y}" width="{wd:.1f}" height="{bh}" rx="3" '
                           f'fill="{col[mj]}"/><rect x="0" y="{y}" width="{lw + pw + 60}" height="{bh + gap}" '
                           f'fill="transparent"><title>RHEL {mj}: {v}% of {lvl} CVEs fixed within {labels[n]}</title></rect>'
                           f'<text x="{lw + wd + 6:.1f}" y="{y + bh - 4}" class="val">{v}%</text></g>')
        svg.append("</svg>")
        return "".join(svg)

    def table(lvl):
        head = "".join(f"<th>RHEL {mj}</th>" for mj in majors)
        rws = [("CVEs counted", lambda g: _fmt(g["cohort_n"])),
               ("Fixed on or before public date", lambda g: f"{_fmt(g['before_public'])}%")]
        rws += [(f"Fixed within {n} days", (lambda n: lambda g: f"{_fmt(g['within'][n])}%")(n)) for n in WINDOWS]
        rws += [("Typical wait (median, unfixed counted as slowest)", lambda g: wait_txt(g["median"])),
                ("Median of fixed CVEs only", lambda g: wait_txt(g["median_fixed_only"]) if g["median_fixed_only"] is not None else "–")]
        body = "".join(f"<tr><td>{lbl}</td>" + "".join(f"<td>{fn(L(mj, lvl))}</td>" for mj in majors) + "</tr>"
                       for lbl, fn in rws)
        return f"<details><summary>Show as table</summary><table><tr><th></th>{head}</tr>{body}</table></details>"

    def rate_sections():
        legend = "".join(f'<span class=key><i style="background:{col[mj]}"></i>RHEL {mj}</span>' for mj in majors)
        out = []
        for lvl in CVSS_LEVELS:
            if not any(L(mj, lvl)["affected"] for mj in majors):
                continue
            rng = CVSS_RANGE_TXT[lvl]
            out.append(f"<div class=box><h2>{lvl_tag(lvl)} CVEs <span class='muted small'>CVSS {rng}</span></h2>"
                       f"<div class=legend>{legend}</div>{bars(lvl)}{table(lvl)}</div>")
        return "".join(out)

    # ---- status today -------------------------------------------------------
    def status_table(mj):
        names = [("fixed", "Fixed"), ("partly_fixed", "Partly fixed"), ("waiting", "No fix yet"),
                 ("wont_fix", "Red Hat will not fix")]
        head = "".join(f"<th class=num>{lvl_tag(lvl)}</th>" for lvl in CVSS_LEVELS)
        body = "".join(f"<tr><td>{lbl}</td>" + "".join(f"<td class=num>{_fmt(L(mj, lvl)['counts'][k])}</td>"
                                                       for lvl in CVSS_LEVELS) + "</tr>" for k, lbl in names)
        total = "".join(f"<td class=num><b>{_fmt(L(mj, lvl)['affected'])}</b></td>" for lvl in CVSS_LEVELS)
        return (f"<div class=box><h2 style='color:{col[mj]}'>RHEL {mj}</h2><table><tr><th></th>{head}</tr>{body}"
                f"<tr><td><b>Total CVEs affecting RHEL {mj}</b></td>{total}</tr></table></div>")

    def waiting_list(mj):
        rows = M[mj]["oldest_waiting"]
        if not rows:
            return "<p class=muted>None.</p>"
        def what(t):
            t = re.sub(r"^[^:]+:\s*(?:[^:]+:\s*)?", "", t) if t.count(":") else t
            return html.escape(t[:90] + ("…" if len(t) > 90 else ""))
        return ("<table><tr><th>CVE</th><th>Description</th><th>Open for</th><th>Packages still waiting</th><th>Status</th></tr>" + "".join(
            f"<tr><td><a href='https://access.redhat.com/security/cve/{c}'>{c}</a><br><span class=muted>CVSS {sc} · {lvl}</span></td>"
            f"<td>{what(t)}</td><td class=nw><b>{d}</b> days<br><span class=muted>since {p}</span></td>"
            f"<td>{html.escape(pk)}</td><td>{stt}</td></tr>" for c, lvl, sc, p, d, pk, stt, t in rows) + "</table>")

    def ext_table(mj):
        rows = M[mj]["extended"]
        if not rows:
            return "<p class=muted>Not enough data.</p>"
        return ("<table><tr><th>Version</th><th class=num>CVEs compared</th><th class=num>Typical extra wait</th>"
                "<th class=num>Fixed within a week of latest RHEL</th></tr>" + "".join(
                    f"<tr><td>RHEL {lbl}</td><td class=num>{n}</td><td class=num>{'same day' if d <= 0 else f'+{d} days'}</td>"
                    f"<td class=num>{p}%</td></tr>" for lbl, n, d, p in rows) + "</table>")

    # ---- per-CVE table (list mode) -------------------------------------------
    def cve_table():
        if not LM:
            return ""
        nice = {"fixed": "Fixed", "partly_fixed": "Partly fixed", "waiting": "No fix yet",
                "wont_fix": "Will not fix", "not_affected": "Not affected"}
        rows = []
        for (cve, ver, score, lvl, rh, pub, stt, adv, fdate, days, kind, ladv, ldate, ldays, waiting, age_, title) in r["cve_rows"]:
            days = "" if days is None else days
            ldays = "" if ldays is None else ldays
            fix = (f"<a href='https://access.redhat.com/errata/{adv}'>{adv}</a><br><span class=muted>{fdate}"
                   f"{' · extended support only' if kind == 'extended support only' else ''}</span>") if adv else "–"
            dtxt = (f"<b>{days}</b>" if days != "" else "–")
            if days != "" and days < 0:
                dtxt += "<br><span class=muted>fixed before public</span>"
            full = f"{ldays}" if ldays != "" else ("–" if stt in ("not_affected", "wont_fix") else "not yet")
            wt = waiting.split(";") if waiting else []
            wtxt = html.escape(", ".join(wt[:3]) + (f" +{len(wt) - 3} more" if len(wt) > 3 else "")) or ""
            sc = f"CVSS {score} · {lvl}" if score != "" else "no CVSS score"
            rows.append(f"<tr><td><a href='https://access.redhat.com/security/cve/{cve}'>{cve}</a><br>"
                        f"<span class=muted>{sc}</span></td><td class=nw>{ver}</td><td class=nw>{pub}</td><td>{nice.get(stt, stt)}</td>"
                        f"<td>{fix}</td><td class=num>{dtxt}</td><td class=num>{full}</td><td>{wtxt}</td></tr>")
        extra = ""
        if r["not_found"]:
            extra += (f"<p class=small><b>Not in Red Hat's data ({len(r['not_found'])}):</b> "
                      f"{', '.join(r['not_found'])}. Red Hat has no VEX file for these, usually because the CVE does "
                      f"not affect any Red Hat product or is not public yet.</p>")
        if r.get("no_public_date"):
            extra += (f"<p class=small><b>No public date ({len(r['no_public_date'])}):</b> "
                      f"{', '.join(r['no_public_date'])}. Skipped, because there is no start date to count from.</p>")
        return f"""<h3>Per-CVE results</h3>
<p class="explain muted"><b>Days to first fix</b> = date of the first Red Hat update for that RHEL version minus the
public date. <b>Days to fully fixed</b> = the last update on the latest RHEL release, shown only once no package is
still waiting.</p>
<div class=box>{extra}<table><tr><th>CVE</th><th>RHEL</th><th>Public</th><th>Status</th><th>First fix</th>
<th>Days to first fix</th><th>Days to fully fixed</th><th>Still waiting</th></tr>{''.join(rows)}</table></div>"""

    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Security fix latency: RHEL {' vs '.join(map(str, majors))}</title>
<style>{REPORT_CSS}</style></head><body><main>
<h1>Security fix latency: RHEL {' vs RHEL '.join(map(str, majors))}</h1>
<div class=muted>{sub_txt} · grouped by CVSS v3.1 base score · Red Hat data as of {str(r['last_sync'])[:10]}</div>

<p class=lead>{headline()}</p>

<div class=vers>{''.join(card(mj) for mj in majors)}</div>
<p class="small muted">Typical wait = median number of days from the public date to the first fix on the latest RHEL
release. {fair_txt} CVEs that have no fix yet count as the slowest. See Definitions below.</p>

<div class="box takeaways"><h2>Key findings</h2><ul>{takeaways()}</ul></div>

<h3>Fix rate over time by CVSS level</h3>
<p class="explain muted">Share of CVEs with a fix on the latest RHEL release within each period. {fair_txt}</p>
{rate_sections()}

<h3>Current status</h3>
<p class="explain muted">All CVEs that became public {period_txt} and affect each version, by current status and CVSS level.</p>
{''.join(status_table(mj) for mj in majors)}

<h3>Longest-open Critical and High CVEs</h3>
<p class="explain muted">Critical and High CVEs (CVSS 7.0 and above) that still have at least one affected package without a fix.</p>
{''.join(f"<div class=box><h2 style='color:{col[mj]}'>RHEL {mj}</h2>{waiting_list(mj)}</div>" for mj in majors)}

<h3>Extended-support minor releases (EUS, E4S, AUS, TUS)</h3>
<p class="explain muted">How much later an older minor release with extended support (for example RHEL 9.4 E4S) gets
the fix than the latest RHEL release, for Critical and High CVEs.</p>
<div class=two>{''.join(f"<div class=box><h2 style='color:{col[mj]}'>RHEL {mj}</h2>{ext_table(mj)}</div>" for mj in majors)}</div>

{cve_table()}

<h3>Definitions</h3>
<div class=box><dl>
<dt>CVE</dt><dd>A publicly known vulnerability, with an ID like CVE-2026-1234.</dd>
<dt>CVSS level</dt><dd>From the CVSS v3.1 base score Red Hat publishes for the CVE: <b>Critical</b> 9.0–10.0,
<b>High</b> 7.0–8.9, <b>Medium</b> 4.0–6.9, <b>Low</b> 0.1–3.9. Red Hat's score can differ from the NVD score.
Red Hat's own rating (Critical / Important / Moderate / Low) is listed separately in <code>rhel_cves.csv</code>.</dd>
<dt>Public date</dt><dd>The date Red Hat lists the CVE as public. Day 0.</dd>
<dt>First fix</dt><dd>The first Red Hat update (RHSA) that fixes the CVE on the latest release of that RHEL version.</dd>
<dt>Typical wait</dt><dd>The median of the days to first fix: half of the CVEs were fixed faster, half slower.
{('Only CVEs public for at least ' + str(H) + ' days are used. ') if H else ''}CVEs without a fix count as the slowest,
so they are never left out. "More than {H} days" means fewer than half were fixed within {H} days.</dd>
<dt>Fixed within N days</dt><dd>Share of those CVEs whose first fix came at most N days after the public date.</dd>
<dt>Open now</dt><dd>CVEs with no fix yet, or with at least one affected package still waiting (partly fixed).</dd>
<dt>EUS / E4S / AUS / TUS</dt><dd>Subscriptions to stay on an older minor release (like 9.4) longer while still receiving fixes.</dd>
</dl>
<p class="small muted">Source: Red Hat CSAF VEX data. Per-CVE data: <code>rhel_cves.csv</code> (Download data).</p></div>
</main></body></html>"""


# --------------------------------------------------------------------------- #
# Detail report: fact sheet per CVE (for a short list of CVEs)
# --------------------------------------------------------------------------- #

DETAIL_MAX = 5          # lists up to this size get the fact-sheet layout by default
BENCH_MIN = 20          # minimum comparable CVEs needed to show a benchmark


def _bench(con, majors, sev, year, now, horizon, cache):
    """Comparable CVEs: same CVSS level, public in the same year, at least `horizon` days old."""
    key = (sev, year)
    if key not in cache:
        cut = iso(now - dt.timedelta(days=horizon))
        lo, hi = CVSS_BOUNDS[sev]
        w = ("c.published IS NOT NULL AND c.cvss > 0 AND c.cvss >= ? AND c.cvss < ? "
             "AND c.published >= ? AND c.published < ? AND c.published <= ?")
        p = [lo, hi, f"{year}-01-01", f"{int(year) + 1}-01-01", cut]
        cves, st, _ = collect_rhel(con, w, p, majors)
        per = {}
        for (cve, mj), s in st.items():
            per.setdefault(mj, {})[cve] = s["main"] if s["main"] is not None else s["any"]
        cache[key] = per
    return cache[key]


def build_rhel_detail(con, majors: list[int], cve_list: list[str], not_found: list[str],
                      horizon: int = 180) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    con.execute("CREATE TEMP TABLE IF NOT EXISTS sel (cve TEXT PRIMARY KEY)")
    con.execute("DELETE FROM temp.sel")
    con.executemany("INSERT OR IGNORE INTO temp.sel VALUES (?)", [(c,) for c in cve_list])
    w = "c.published IS NOT NULL AND c.cve IN (SELECT cve FROM temp.sel)"
    cves, st, _ext = collect_rhel(con, w, [], majors)
    meta = {r[0]: r for r in con.execute(
        "SELECT cve, cvss, state, cwe, n_streams_fixed, n_streams_deferred FROM cves c "
        "WHERE c.cve IN (SELECT cve FROM temp.sel)")}
    n_db = con.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    cache: dict = {}
    sheets, stream_rows = [], []
    for cve in cve_list:
        if cve not in cves:
            continue
        c = cves[cve]
        age = (now - c["pub"]).days
        sheet = {"cve": cve, "title": c["title"] or "", "sev": c["lvl"] or "No CVSS score", "rh": c["sev"] or "",
                 "cvss": meta[cve][1],
                 "cwe": meta[cve][3], "pub": c["pub"].date().isoformat(), "age": age, "versions": {},
                 "other": {}}
        # every RHEL update for this CVE, grouped per version label + advisory
        upd: dict[tuple, dict] = {}
        other_fix: dict[str, int] = {}
        for stream, adv, fdate, days, comps in con.execute(
                "SELECT stream, advisory, fix_date, days, components FROM fixes WHERE cve=? AND days IS NOT NULL",
                (cve,)):
            info = rhel_stream(stream)
            if not info or info[0] not in majors:
                if not info:
                    other_fix[stream] = min(other_fix.get(stream, days), days)
                continue
            mj, minor, kind = info
            if minor is None:
                label, order = f"RHEL {mj} (latest)", (0, 0)
            else:
                label, order = f"RHEL {mj}.{minor} {kind or ''}".strip(), (1, -minor)
            k = (mj, label, adv)
            u = upd.setdefault(k, {"major": mj, "label": label, "order": order, "adv": adv,
                                   "date": (fdate or "")[:10], "days": days, "pkgs": set()})
            u["pkgs"].update(x for x in (comps or "").split(",") if x and not x.endswith(("-debuginfo", "-debugsource")))
        other_wait = {r[0] for r in con.execute(
            "SELECT DISTINCT stream FROM open_items WHERE cve=? AND category='none_available'", (cve,))
            if not rhel_stream(r[0])}
        sheet["other"] = {"fixed": len(other_fix), "waiting": sorted(other_wait),
                          "first": min(other_fix.items(), key=lambda x: x[1]) if other_fix else None}
        for mj in majors:
            s = st.get((cve, mj))
            ups = sorted((u for u in upd.values() if u["major"] == mj),
                         key=lambda u: (u["order"], u["days"], u["adv"]))
            if s is None:
                sheet["versions"][mj] = {"status": "not_affected", "updates": []}
                continue
            stt = rhel_status(s)
            first = s["main"] if s["main"] is not None else s["any"]
            v = {"status": stt, "first": first,
                 "first_adv": s["main_adv"] if s["main"] is not None else s["any_adv"],
                 "first_date": ((s["main_date"] if s["main"] is not None else s["any_date"]) or "")[:10],
                 "full": s["last"] if (stt == "fixed" and s["last"] is not None) else None,
                 "full_adv": s["last_adv"], "full_date": (s["last_date"] or "")[:10],
                 "waiting": sorted(s["deferred"]), "wontfix": s["wontfix"], "updates": ups}
            # benchmark against comparable CVEs
            per = (_bench(con, majors, c["lvl"], c["pub"].year, now, horizon, cache).get(mj, {})
                   if c["lvl"] else {})
            pool = [d for k, d in per.items() if k != cve]
            if len(pool) >= BENCH_MIN:
                v["bench_n"] = len(pool)
                v["bench_median"] = censored_median(pool, horizon)
                if first is not None:
                    slower = sum(1 for d in pool if d is None or d > first)
                    v["faster_than"] = round(100 * slower / len(pool))
                else:
                    v["fixed_by_age"] = round(100 * sum(1 for d in pool if d is not None and d <= age) / len(pool))
            sheet["versions"][mj] = v
            for u in ups:
                stream_rows.append((cve, u["label"], u["adv"], u["date"], u["days"], " ".join(sorted(u["pkgs"]))))
        sheets.append(sheet)

    files: dict[str, str] = {}
    files["rhel_updates.csv"] = csv_text(
        ["cve", "rhel_version", "advisory", "date", "days_after_public", "packages"], stream_rows)
    result = {"generated": iso(now), "last_sync": meta_get(con, "last_sync"), "majors": majors,
              "sheets": sheets, "not_found": not_found,
              "no_public_date": [c for c in cve_list if c not in cves and c not in not_found],
              "db_size": n_db, "horizon": horizon}
    files["rhel_detail.json"] = json.dumps(result, indent=2,
                                           default=lambda o: sorted(o) if isinstance(o, set) else str(o))
    files["rhel_report.html"] = render_rhel_detail_html(result)
    return result, files


def _timeline(sheet, majors, col):
    """One lane per RHEL version; filled dots = latest release, rings = extended-support versions."""
    pts = [(mj, u) for mj in majors for u in sheet["versions"][mj].get("updates", [])]
    waiting = [mj for mj in majors if sheet["versions"][mj].get("status") in ("waiting", "partly_fixed")]
    hi = max([u["days"] for _, u in pts] + [sheet["age"] if waiting else 0] + [7])
    lo = min([u["days"] for _, u in pts] + [0])
    span = hi - lo or 1
    W, L, R, lane = 760, 96, 30, 54
    lanes = [mj for mj in majors if sheet["versions"][mj]["status"] != "not_affected"]
    if not lanes:
        return "<p class=muted>Neither version is affected, so there is nothing to plot.</p>"
    H = lane * len(lanes) + 46
    x = lambda d: L + (W - L - R) * (d - lo) / span
    step = next(s for s in (1, 2, 7, 14, 30, 60, 90, 180, 365, 730) if span / s <= 8)
    out = [f'<svg viewBox="0 0 {W} {H}" class="chart tl" role="img" aria-label="Timeline of fixes for {sheet["cve"]}">']
    t = (lo // step) * step
    while t <= hi:
        if t >= lo:
            out.append(f'<line x1="{x(t):.1f}" x2="{x(t):.1f}" y1="8" y2="{H - 28}" class="grid"/>'
                       f'<text x="{x(t):.1f}" y="{H - 10}" text-anchor="middle" class="tick">day {t}</text>')
        t += step
    out.append(f'<line x1="{x(0):.1f}" x2="{x(0):.1f}" y1="4" y2="{H - 28}" class="zero"/>'
               f'<text x="{x(0) + 4:.1f}" y="14" class="tick">public</text>')
    for i, mj in enumerate(lanes):
        y = 30 + i * lane
        v = sheet["versions"][mj]
        out.append(f'<text x="{L - 12}" y="{y + 4}" text-anchor="end" class="lbl">RHEL {mj}</text>'
                   f'<line x1="{L}" x2="{W - R}" y1="{y}" y2="{y}" class="lane"/>')
        if mj in waiting and v["status"] == "waiting":
            out.append(f'<line x1="{x(0):.1f}" x2="{x(sheet["age"]):.1f}" y1="{y}" y2="{y}" '
                       f'stroke="{col[mj]}" stroke-width="3" stroke-dasharray="5 4"/>'
                       f'<text x="{x(sheet["age"]):.1f}" y="{y - 10}" text-anchor="end" class="val">'
                       f'still waiting, day {sheet["age"]}</text>')
        for u in sorted(v.get("updates", []), key=lambda u: u["order"][0], reverse=True):
            main = u["order"][0] == 0
            tip = html.escape(f'{u["label"]}: {u["adv"]} on {u["date"]} (day {u["days"]})')
            if main:
                out.append(f'<circle cx="{x(u["days"]):.1f}" cy="{y}" r="7" fill="{col[mj]}" stroke="var(--card)" '
                           f'stroke-width="2"><title>{tip}</title></circle>')
            else:
                out.append(f'<circle cx="{x(u["days"]):.1f}" cy="{y}" r="5" fill="var(--card)" stroke="{col[mj]}" '
                           f'stroke-width="2"><title>{tip}</title></circle>')
        if v.get("first") is not None:
            out.append(f'<text x="{x(v["first"]):.1f}" y="{y - 13}" text-anchor="middle" class="val">'
                       f'first fix, day {v["first"]}</text>')
        if v.get("full") is not None and v["full"] != v.get("first"):
            out.append(f'<text x="{x(v["full"]):.1f}" y="{y + 22}" text-anchor="middle" class="val">'
                       f'fully fixed, day {v["full"]}</text>')
    out.append("</svg>")
    key = ('<div class=legend><span class=key><i class=dotk></i>update for the latest RHEL release</span>'
           '<span class=key><i class=ringk></i>update for an older minor version (EUS, E4S, AUS, TUS)</span></div>')
    return key + "".join(out)


def render_rhel_detail_html(r: dict) -> str:
    majors = r["majors"]
    colors = ["var(--s1)", "var(--s2)", "var(--s3)"]
    col = {mj: colors[i % 3] for i, mj in enumerate(majors)}
    nice = {"fixed": "Fixed", "partly_fixed": "Partly fixed", "waiting": "No fix yet",
            "wont_fix": "Red Hat will not fix", "not_affected": "Not affected"}
    sheets = r["sheets"]

    def days_word(d):
        if d is None:
            return "–"
        if d < 0:
            return f"{-d} days <i>before</i> public"
        return "same day" if d == 0 else f"{d} day{'s' if d != 1 else ''}"

    def headline(sh):
        bits = []
        for mj in majors:
            v = sh["versions"][mj]
            name = f"<b style='color:{col[mj]}'>RHEL {mj}</b>"
            if v["status"] == "not_affected":
                bits.append(f"{name} is not affected")
            elif v["status"] == "wont_fix":
                bits.append(f"{name} will not get a fix")
            elif v.get("first") is None:
                bits.append(f"{name} has <b>no fix yet</b> after {sh['age']} days")
            elif v["first"] < 0:
                bits.append(f"{name} already had the fix <b>{-v['first']} days before</b> it became public")
            else:
                bits.append(f"{name} got its first fix after <b>{days_word(v['first'])}</b>")
        return "; ".join(bits) + "."

    def bench_txt(sh, mj):
        v = sh["versions"][mj]
        if v["status"] in ("not_affected", "wont_fix"):
            return ""
        if sh["cvss"] is None:
            return "<p class='small muted'>This CVE has no CVSS score, so it cannot be compared by CVSS level.</p>"
        if "bench_n" not in v:
            return ("<p class=small muted>Not enough comparable CVEs in the local database to compare against. "
                    "Run <code>python3 rh_fix_latency.py sync --full</code> once to enable this.</p>")
        typ = f"{v['bench_median']} days" if v["bench_median"] is not None else f"more than {r['horizon']} days"
        grp = f"{sh['sev']} CVEs (CVSS {CVSS_RANGE_TXT.get(sh['sev'], '')}) from {sh['pub'][:4]}"
        if "faster_than" in v:
            ft = v["faster_than"]
            verdict = ("faster than most" if ft >= 60 else "slower than most" if ft <= 40 else "about average")
            return (f"<p class=bench><b>{verdict.capitalize()}.</b> This fix came faster than <b>{ft}%</b> of "
                    f"{v['bench_n']:,} comparable {grp} on RHEL {mj}. Typical wait for those: <b>{typ}</b>.</p>")
        return (f"<p class=bench>By day {sh['age']}, <b>{v['fixed_by_age']}%</b> of {v['bench_n']:,} comparable "
                f"{grp} already had a fix on RHEL {mj}. Typical wait for those: <b>{typ}</b>.</p>")

    def version_card(sh, mj):
        v = sh["versions"][mj]
        head = f"<h3 class=vh style='--c:{col[mj]}'><span class=dot></span>RHEL {mj} · {nice[v['status']]}</h3>"
        if v["status"] == "not_affected":
            return f"<div class='ver' style='--c:{col[mj]}'>{head}<p class=muted>Red Hat lists RHEL {mj} as not affected by this CVE.</p></div>"
        if v["status"] == "wont_fix":
            return (f"<div class='ver' style='--c:{col[mj]}'>{head}<p>Red Hat has decided <b>not to fix</b> this CVE "
                    f"in RHEL {mj}, usually because the risk is low for this version or it is out of support scope. "
                    f"Use a workaround or mitigation if it matters to you.</p></div>")
        first = (f"<div class=big>{v['first'] if v['first'] is not None else '–'}<span class=unit> days</span></div>"
                 f"<div class=cap>to the <b>first fix</b><br><span class=muted>"
                 + (f"<a href='https://access.redhat.com/errata/{v['first_adv']}'>{v['first_adv']}</a> · {v['first_date']}"
                    if v.get("first_adv") else "no update yet") + "</span></div>")
        if v.get("full") is not None:
            full_cap = (f"until <b>fully fixed</b><br><span class=muted><a href='https://access.redhat.com/errata/"
                        f"{v['full_adv']}'>{v['full_adv']}</a> · {v['full_date']}</span>")
            full = f"<div class=big>{v['full']}<span class=unit> days</span></div><div class=cap>{full_cap}</div>"
        elif v["status"] in ("partly_fixed", "waiting"):
            full = (f"<div class=big>{sh['age']}<span class=unit> days</span></div><div class=cap><b>still waiting</b> "
                    f"for a full fix<br><span class=muted>{len(v['waiting'])} package(s) not fixed yet</span></div>")
        else:
            full = "<div class=big>–</div><div class=cap>fully fixed</div>"
        n_upd = len(v["updates"])
        extra = ""
        if v["waiting"]:
            pk = v["waiting"]
            extra += (f"<p class=small><b>Still waiting:</b> {html.escape(', '.join(pk[:8]))}"
                      f"{f' and {len(pk) - 8} more' if len(pk) > 8 else ''}</p>")
        if v["wontfix"]:
            extra += "<p class=small>Some packages are marked <b>will not fix</b>.</p>"
        return (f"<div class='ver' style='--c:{col[mj]}'>{head}<div class=stat>{first}</div><div class=stat>{full}</div>"
                f"<p class=small muted>{n_upd} Red Hat update{'s' if n_upd != 1 else ''} for RHEL {mj} "
                f"(including older minor versions).</p>{extra}{bench_txt(sh, mj)}</div>")

    def updates_table(sh):
        rows = []
        for mj in majors:
            for u in sh["versions"][mj].get("updates", []):
                pk = sorted(u["pkgs"])
                rows.append(f"<tr><td class=nw><span class=sw style='background:{col[mj]}'></span>{html.escape(u['label'])}</td>"
                            f"<td class=nw><a href='https://access.redhat.com/errata/{u['adv']}'>{u['adv']}</a></td>"
                            f"<td class=nw>{u['date']}</td><td class=num>{u['days']}</td>"
                            f"<td class=small>{html.escape(', '.join(pk[:4]))}{f' +{len(pk) - 4}' if len(pk) > 4 else ''}</td></tr>")
        if not rows:
            return ""
        return ("<details open><summary>All RHEL updates</summary><table><tr><th>RHEL version</th>"
                "<th>Update</th><th>Date</th><th>Days after public</th><th>Packages</th></tr>" + "".join(rows) + "</table></details>")

    def other_txt(sh):
        o = sh["other"]
        if not o["fixed"] and not o["waiting"]:
            return ""
        t = f"Outside RHEL, {o['fixed']} other Red Hat product version(s) got a fix"
        if o["first"]:
            t += f" (first: {html.escape(o['first'][0])}, day {o['first'][1]})"
        if o["waiting"]:
            w = o["waiting"]
            t += f"; {len(w)} still waiting ({html.escape(', '.join(w[:3]))}{' …' if len(w) > 3 else ''})"
        return f"<p class='small muted'>{t}.</p>"

    def sheet_html(sh):
        cv = f"CVSS {sh['cvss']} · {sh['sev']}" if sh["cvss"] else "No CVSS score"
        rh = f" · Red Hat rating: {html.escape(sh['rh'])}" if sh["rh"] else ""
        return f"""<section class=sheet>
<div class=eyebrow>{cv}{rh} · public since {sh['pub']} ({sh['age']} days ago)</div>
<h2><a href='https://access.redhat.com/security/cve/{sh['cve']}'>{sh['cve']}</a></h2>
<p class=title>{html.escape(sh['title'])}</p>
<p class=lead>{headline(sh)}</p>
<div class=vers>{''.join(version_card(sh, mj) for mj in majors)}</div>
<h4>Timeline</h4>
<div class=box>{_timeline(sh, majors, col)}</div>
<div class=box>{updates_table(sh)}{other_txt(sh)}</div>
</section>"""

    def compare():
        if len(sheets) < 2:
            return ""
        head = "".join(f"<th><a href='#{sh['cve']}'>{sh['cve']}</a></th>" for sh in sheets)
        def row(lbl, fn):
            return f"<tr><td>{lbl}</td>" + "".join(f"<td>{fn(sh)}</td>" for sh in sheets) + "</tr>"
        rows = [row("CVSS", lambda sh: f"{sh['cvss']} ({sh['sev']})" if sh["cvss"] else "no score"),
                row("Public since", lambda sh: sh["pub"])]
        for mj in majors:
            rows.append(row(f"RHEL {mj}: status", lambda sh, mj=mj: nice[sh["versions"][mj]["status"]]))
            rows.append(row(f"RHEL {mj}: days to first fix",
                            lambda sh, mj=mj: days_word(sh["versions"][mj].get("first"))))
            rows.append(row(f"RHEL {mj}: days to fully fixed",
                            lambda sh, mj=mj: (days_word(sh["versions"][mj]["full"]) if sh["versions"][mj].get("full") is not None
                                               else ("still waiting" if sh["versions"][mj]["status"] in ("partly_fixed", "waiting") else "–"))))
        return f"<h2 class=sec>Comparison</h2><div class=box><table><tr><th></th>{head}</tr>{''.join(rows)}</table></div>"

    notes = ""
    if r["not_found"]:
        notes += (f"<p class=small><b>Not in Red Hat's data:</b> {', '.join(r['not_found'])}. Red Hat has no record "
                  f"for these, usually because they do not affect any Red Hat product or are not public yet.</p>")
    if r["no_public_date"]:
        notes += f"<p class=small><b>No public date yet:</b> {', '.join(r['no_public_date'])}.</p>"
    if notes:
        notes = f"<div class=box>{notes}</div>"
    ids = ", ".join(sh["cve"] for sh in sheets) or "no CVEs"
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Red Hat fix timing: {html.escape(ids)}</title>
<style>{REPORT_CSS}</style></head><body><main>
<h1>Fix timeline: {html.escape(ids)}</h1>
<div class=muted>RHEL {' and '.join(map(str, majors))} · {html.escape(ids)} · Red Hat data as of {str(r['last_sync'])[:10]}</div>
{notes}
{compare()}
{''.join(f"<div id='{sh['cve']}'>{sheet_html(sh)}</div>" for sh in sheets)}
<h2 class=sec>Definitions</h2>
<div class=box><dl>
<dt>Public</dt><dd>The day Red Hat lists the CVE as public. Day 0 on the timeline.</dd>
<dt>First fix</dt><dd>The first Red Hat update that fixes it on the latest release of that RHEL version.</dd>
<dt>Fully fixed</dt><dd>The last update needed on the latest release, once no affected package is still waiting.
Sometimes a second update follows, for example because several versions of a package each need one.</dd>
<dt>Older minor versions</dt><dd>EUS, E4S, AUS and TUS let you stay on an older minor release (like 9.4). They usually get the fix later; see the rings on the timeline.</dd>
<dt>CVSS level</dt><dd>From Red Hat's CVSS v3.1 base score: Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9.</dd>
<dt>Comparison</dt><dd>Compared with other CVEs of the same CVSS level made public in the same year, that have been public for at least
{r['horizon']} days. CVEs that never got a fix count as slower.</dd>
</dl><p class="small muted">Source: Red Hat's public CSAF VEX data. Details per update are in <code>rhel_updates.csv</code>,
per CVE in <code>rhel_cves.csv</code>.</p></div>
</main></body></html>"""


# --------------------------------------------------------------------------- #
# Shared page styling and delivery (open in browser / save to folder)
# --------------------------------------------------------------------------- #

TOOL_NAME = "rh_fix_latency.py"
REPORT_NAME = "CVE Fix Latency Report"
EMBED_MAX = 8 * 1024 * 1024     # max compressed size of one embedded CSV/JSON download

REPORT_CSS = """
:root{color-scheme:light;--bg:#ffffff;--card:#ffffff;--panel:#f6f8fa;--ink:#1b1f24;--muted:#57606a;--line:#d0d7de;
--mast:#24292f;--mast-ink:#f6f8fa;--s1:#257de0;--s2:#f47230;--s3:#00b894;--link:#0a58ca;--accent:#257de0;
--crit:#b42318;--imp:#c4570b;--mod:#8a6d00;--low:#3d7a45}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0d1117;--card:#161b22;--panel:#1c2128;--ink:#e6edf3;
--muted:#9198a1;--line:#30363d;--mast:#010409;--mast-ink:#e6edf3;--s1:#338ced;--s2:#e76624;--s3:#00a888;
--link:#58a6ff;--accent:#338ced;--crit:#f47067;--imp:#f0883e;--mod:#d4a72c;--low:#6bc46d}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
main{max-width:1040px;margin:0 auto;padding:28px 24px 48px}
.mast{background:var(--mast);color:var(--mast-ink)}
.mast-in{max-width:1040px;margin:0 auto;padding:10px 24px;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
.brand{font-weight:600;letter-spacing:.02em}.mast-meta{font-size:13px;opacity:.75;flex:1}
.actions{display:flex;gap:8px;align-items:center}
.btn,.actions summary{font:inherit;font-size:13px;color:var(--mast-ink);background:transparent;border:1px solid rgba(255,255,255,.35);
border-radius:4px;padding:4px 10px;cursor:pointer;list-style:none}
.btn:hover,.actions summary:hover{background:rgba(255,255,255,.1)}
.actions details{position:relative}.actions summary::-webkit-details-marker{display:none}
.menu{position:absolute;right:0;top:32px;background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:4px;
min-width:260px;padding:4px;z-index:10;box-shadow:0 4px 14px rgba(0,0,0,.15)}
.menu button{display:block;width:100%;text-align:left;font:inherit;font-size:13.5px;background:none;border:0;color:var(--ink);padding:6px 8px;cursor:pointer;border-radius:3px}
.menu button:hover{background:var(--panel)}.menu .note{padding:6px 8px;font-size:12.5px;color:var(--muted)}
h1{font-size:24px;font-weight:600;margin:0 0 4px}h2{font-size:18px;font-weight:600;margin:0 0 10px}
h3{font-size:17px;font-weight:600;margin:34px 0 6px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h2.sec{margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3.vh{font-size:15px;margin:0 0 8px;padding:0;border:0}
h4{font-size:13px;margin:22px 0 6px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;font-weight:600}
.muted{color:var(--muted)}.small{font-size:13.5px}.eyebrow{font-size:13px;color:var(--muted)}
.lead{font-size:17px;line-height:1.5;margin:16px 0 18px;max-width:860px}
.vers,.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}
.ver,.box,.card,.kpi{background:var(--card);border:1px solid var(--line);border-radius:4px}
.ver{padding:14px 16px;border-left:3px solid var(--c)}
.box,.card{padding:14px 16px;margin-top:10px;overflow-x:auto}
.ver .dot,.dot{display:inline-block;width:10px;height:10px;border-radius:2px;background:var(--c);margin-right:8px}
.stat{display:flex;align-items:center;gap:14px;padding:9px 0;border-top:1px solid var(--line)}
.big{font-size:28px;font-weight:600;min-width:110px;font-variant-numeric:tabular-nums;line-height:1.1}
.unit{font-size:14px;font-weight:400;color:var(--muted)}.cap{font-size:13.5px;line-height:1.35}
.takeaways{margin-top:14px}.takeaways ul{margin:0;padding-left:18px}.takeaways li{margin:5px 0}
.explain{max-width:860px;margin:0 0 4px;font-size:14px}
.bench{font-size:13.5px;background:var(--panel);border-radius:3px;padding:8px 10px;margin:10px 0 0}
.sheet{margin-top:34px;padding-top:22px;border-top:2px solid var(--line)}.title{margin:2px 0 0;font-size:16px}
h2 a{font-size:22px}
table{border-collapse:collapse;width:100%;font-size:13.5px;font-variant-numeric:tabular-nums;margin-top:6px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--panel);color:var(--muted);font-weight:600;font-size:12.5px}
td.num{text-align:right}.nw{white-space:nowrap}
a{color:var(--link);white-space:nowrap;text-decoration:none}a:hover{text-decoration:underline}
details summary{cursor:pointer;color:var(--link);font-size:13.5px}
.sw{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:7px}
.legend{display:flex;flex-wrap:wrap;gap:16px;font-size:13px;color:var(--muted);margin-bottom:6px}
.key i{display:inline-block;width:11px;height:11px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.dotk{background:var(--muted);border-radius:50% !important}.ringk{border:2px solid var(--muted);background:transparent;border-radius:50% !important}
.chart{width:100%;height:auto;max-width:760px}.chart .lbl{font-size:12.5px;fill:var(--ink)}
.chart .tick{font-size:11.5px;fill:var(--muted)}.chart .val{font-size:12px;fill:var(--ink)}
.chart .grid{stroke:var(--line)}.chart .lane{stroke:var(--line);stroke-width:2}.chart .zero{stroke:var(--muted);stroke-dasharray:3 3}
.chart.tl{max-width:none}.bar:hover rect:first-child{opacity:.8}
dl{display:grid;grid-template-columns:max-content 1fr;gap:5px 16px;font-size:13.5px;margin:0}dt{font-weight:600}dd{margin:0}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:18px 0}
.kpi{padding:10px 12px}.kl{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
.kv{font-size:24px;font-weight:600;font-variant-numeric:tabular-nums}.ks{font-size:12.5px;color:var(--muted)}
.note{font-size:13px;color:var(--muted);max-width:860px}
.sev{font-size:12px;font-weight:600}.sev.critical{color:var(--crit)}.sev.important{color:var(--imp)}
.sev.moderate,.sev.medium{color:var(--mod)}.sev.low{color:var(--low)}.sev.high{color:var(--imp)}
.foot{max-width:1040px;margin:0 auto;padding:16px 24px 32px;font-size:12.5px;color:var(--muted);border-top:1px solid var(--line)}
@media print{.actions{display:none}.mast{background:none;color:var(--ink);border-bottom:2px solid var(--ink)}}
"""

SAVE_JS = r"""
(function(){
  var data = JSON.parse(document.getElementById('report-data').textContent);
  function dl(name, blob){var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;
    document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},500);}
  window.saveReport = function(){
    var html = '<!doctype html>\n' + document.documentElement.outerHTML;
    dl(data.base + '.html', new Blob([html], {type:'text/html'}));
  };
  window.saveFile = async function(name){
    var f = data.files[name];
    try {
      var bin = Uint8Array.from(atob(f), function(c){return c.charCodeAt(0);});
      var stream = new Blob([bin]).stream().pipeThrough(new DecompressionStream('gzip'));
      var text = await new Response(stream).blob();
      dl(data.base + '_' + name, new Blob([text], {type: name.endsWith('.json') ? 'application/json' : 'text/csv'}));
    } catch(e) { alert('This browser cannot unpack the file. Re-run the command with --out FOLDER to save it.'); }
  };
})();
"""


def finalize_html(html_text: str, files: dict[str, str], base: str, last_sync, embed: bool) -> str:
    """Add the masthead (with Save buttons when embed=True), a neutral footer and embedded downloads."""
    data_date = str(last_sync or "")[:10]
    actions, payload, skipped = "", {}, []
    if embed:
        import base64, gzip
        for name, text in files.items():
            if name.endswith(".html"):
                continue
            gz = gzip.compress(text.encode("utf-8"), 6)
            if len(gz) > EMBED_MAX:
                skipped.append(name)
                continue
            payload[name] = base64.b64encode(gz).decode("ascii")
        items = "".join(f'<button type="button" onclick="saveFile(\'{n}\')">{html.escape(n)}</button>' for n in payload)
        if skipped:
            items += (f'<div class="note">Too large to include here: {html.escape(", ".join(skipped))}. '
                      f'Use --out FOLDER to save them.</div>')
        menu = (f'<details><summary>Download data</summary><div class="menu">{items}</div></details>'
                if payload or skipped else "")
        actions = (f'<div class="actions"><button class="btn" type="button" onclick="saveReport()">Save report</button>'
                   f'{menu}</div>')
    mast = (f'<header class="mast"><div class="mast-in"><span class="brand">{REPORT_NAME}</span>'
            f'<span class="mast-meta">Source: Red Hat CSAF VEX · data as of {html.escape(data_date)}</span>'
            f'{actions}</div></header>')
    foot = (f'<footer class="foot">Generated {dt.datetime.now():%Y-%m-%d %H:%M} with {TOOL_NAME} from Red Hat CSAF VEX '
            f'data (security.access.redhat.com/data/csaf/v2/vex/). Dates are UTC.</footer>')
    script = ""
    if embed:
        blob = json.dumps({"base": base, "files": payload}).replace("</", "<\\/")
        script = (f'<script type="application/json" id="report-data">{blob}</script>'
                  f'<script>{SAVE_JS}</script>')
    html_text = html_text.replace("<body>", "<body>" + mast, 1)
    return html_text.replace("</body>", foot + script + "</body>", 1)


def serve_report(page: str, timeout: int = 300) -> None:
    """Serve the page once from memory on 127.0.0.1 and open it in the default browser.
    Nothing is written to disk; the server stops after the page has been loaded."""
    import threading, webbrowser
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    body = page.encode("utf-8")
    loaded = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.split("?")[0] in ("/", "/report"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                loaded.set()
            else:
                self.send_response(404); self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{srv.server_address[1]}/report"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opened = webbrowser.open(url)
    log(f"Report {'opened in your browser' if opened else 'ready'}: {url}")
    log("Use 'Save report' / 'Download data' at the top of the page to keep a copy. Nothing was written to disk.")
    try:
        if loaded.wait(timeout):
            time.sleep(2)               # let the browser finish reading
        else:
            log(f"The page was not opened within {timeout}s; stopping.")
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()


def deliver(files: dict[str, str], main_html: str, base: str, last_sync, out_dir: str | None, open_browser: bool):
    """Either save every file into out_dir, or open the report in the browser without touching disk."""
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        for name, text in files.items():
            if name.endswith(".html"):
                text = finalize_html(text, files, base, last_sync, embed=False)
            with open(os.path.join(out_dir, name), "w", encoding="utf-8", newline="") as f:
                f.write(text)
        log(f"Saved {len(files)} files to {out_dir}/ (open {os.path.join(out_dir, main_html)})")
        if open_browser:
            import webbrowser
            webbrowser.open("file://" + os.path.abspath(os.path.join(out_dir, main_html)))
    else:
        serve_report(finalize_html(files[main_html], files, base, last_sync, embed=True))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default="rh_fix_latency.sqlite", help="SQLite database path")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sync", help="load / refresh VEX data into the database")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--full", action="store_true", help="rebuild from the latest full archive, then apply changes")
    s.add_argument("--archive", help="use a local csaf_vex_*.tar.zst instead of downloading (implies --full)")
    s.add_argument("--cve", action="append", default=[], help="fetch specific CVE(s); repeatable, commas ok")
    s.add_argument("--year", action="append", default=[], help="fetch all CVEs filed under a year; repeatable")
    s.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 1),
                   help="parallel parser processes (default: CPU cores - 1)")

    out_help = "save the report and its CSV/JSON files into this folder instead of only opening it"
    open_help = "with --out: also open the saved report in the browser"
    r = sub.add_parser("report", help="detailed statistics for all Red Hat products (analyst view)")
    r.add_argument("--out", metavar="FOLDER", help=out_help)
    r.add_argument("--open", action="store_true", help=open_help)
    r.add_argument("--since", help="only CVEs published on/after YYYY-MM-DD")
    r.add_argument("--until", help="only CVEs published before YYYY-MM-DD")
    r.add_argument("--family", action="append", default=[],
                   help="restrict fix metrics to product families matching text (e.g. 'Enterprise Linux')")

    rr = sub.add_parser("rhel-report", help="RHEL 8 vs 9 report: statistics, or a fact sheet per CVE for short lists")
    rr.add_argument("--out", metavar="FOLDER", help=out_help)
    rr.add_argument("--open", action="store_true", help=open_help)
    rr.add_argument("--versions", type=int, nargs="+", default=[8, 9], help="RHEL major versions (default 8 9)")
    rr.add_argument("--since", help="only CVEs published on/after YYYY-MM-DD")
    rr.add_argument("--until", help="only CVEs published before YYYY-MM-DD")
    rr.add_argument("--horizon", type=int, default=None,
                    help="minimum age (days) of CVEs used for the fix-rate/typical-wait figures "
                         "(default 180; 0 = per-window ageing, the default for a CVE list)")
    rr.add_argument("--cve", action="append", default=[], help="CVE ID(s) to report on; repeatable, commas ok")
    rr.add_argument("--cve-file", action="append", default=[],
                    help="file with CVE IDs in any format (txt, csv, scanner export); '-' reads stdin")
    rr.add_argument("--refresh", action="store_true", help="re-download listed CVEs even if already stored")
    rr.add_argument("--layout", choices=["auto", "detail", "summary"], default="auto",
                    help=f"detail = fact sheet per CVE, summary = statistics; auto picks detail for <= {DETAIL_MAX} CVEs")
    rr.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 1),
                   help="parallel parser processes (default: CPU cores - 1)")

    a = ap.parse_args(argv)
    con = db_open(a.db)
    try:
        if a.cmd == "sync":
            if a.full or a.archive:
                sync_full(con, a.archive, a.workers)
            elif a.cve or a.year:
                sync_subset(con, read_cve_list(a.cve, []), a.year, a.workers)
            else:
                sync_incremental(con, a.workers)
        elif a.cmd == "rhel-report":
            cve_list, not_found = None, None
            if a.cve or a.cve_file:
                cve_list = read_cve_list(a.cve, a.cve_file)
                if not cve_list:
                    raise SystemExit("No CVE IDs found in the input (expected e.g. CVE-2026-1234).")
                log(f"{len(cve_list)} unique CVE IDs in the list")
                not_found = ensure_cves(con, cve_list, a.workers, a.refresh)
            horizon = a.horizon if a.horizon is not None else (0 if cve_list is not None else 180)
            detail = cve_list is not None and (a.layout == "detail" or
                                               (a.layout == "auto" and len(cve_list) <= DETAIL_MAX))
            if a.layout == "detail" and cve_list is None:
                raise SystemExit("--layout detail needs --cve or --cve-file")
            s, files = build_rhel_report(con, a.versions, a.since, a.until, horizon, cve_list, not_found)
            today = f"{dt.date.today():%Y-%m-%d}"
            if cve_list is not None:
                tag = "_".join(cve_list[:2]) + (f"_and_{len(cve_list) - 2}_more" if len(cve_list) > 2 else "")
            else:
                tag = f"{(a.since or 'all')[:10]}_to_{(a.until or 'now')[:10]}"
            base = f"rhel-fix-latency_{tag}_{today}"
            if detail:
                _, dfiles = build_rhel_detail(con, a.versions, cve_list, not_found)
                files = {"rhel_report.html": dfiles["rhel_report.html"], "rhel_cves.csv": files["rhel_cves.csv"],
                         "rhel_updates.csv": dfiles["rhel_updates.csv"], "rhel_detail.json": dfiles["rhel_detail.json"]}
                log(f"Fact-sheet layout for {len(cve_list)} CVE(s)")
            else:
                if cve_list is not None:
                    log(f"Statistics layout for {len(cve_list)} CVEs ({len(not_found)} not in Red Hat data)")
                for mj, m in s["majors"].items():
                    log(f"RHEL {mj}: typical wait " + ", ".join(
                        f"{lvl} " + (f"{m['levels'][lvl]['median']} d" if m['levels'][lvl]['median'] is not None
                                     else (f">{s.get('horizon', a.horizon)} d" if m['levels'][lvl]['affected'] else "n/a"))
                        for lvl in CVSS_LEVELS))
            deliver(files, "rhel_report.html", base, meta_get(con, "last_sync"), a.out, a.open)
        elif a.cmd == "report":
            s, files = build_report(con, a.since, a.until, a.family)
            ff = s["first_fix"]
            log(f"{s['cves_total']:,} CVEs; median first fix {ff['median']} days, p90 {ff['p90']}")
            base = f"cve-fix-latency_{(a.since or 'all')[:10]}_to_{(a.until or 'now')[:10]}_{dt.date.today():%Y-%m-%d}"
            deliver(files, "report.html", base, meta_get(con, "last_sync"), a.out, a.open)
    finally:
        con.close()


if __name__ == "__main__":
    main()
