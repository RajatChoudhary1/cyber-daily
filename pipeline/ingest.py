"""Zero-dependency cybersecurity news & threat-intel feed aggregator.

Fetches RSS/Atom feeds and CISA KEV JSON, normalizes timestamps to UTC dates,
deduplicates by canonical URL, extracts CVEs and topic tags, computes a daily
briefing summary, and writes date-bucketed JSON files for the static frontend.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
FEEDS_PATH = Path(__file__).resolve().parent / "feeds.json"
OUT_DIR = ROOT_DIR / "web" / "public" / "data"

USER_AGENT = "CyberDailyAggregator/1.0 (+https://github.com/cyber-daily)"
REQUEST_TIMEOUT = 15
MAX_AGE_DAYS = 30

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TAG_STRIP_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")

ATOM_NS = "{http://www.w3.org/2005/Atom}"
DC_NS = "{http://purl.org/dc/elements/1.1/}"
CONTENT_NS = "{http://purl.org/rss/1.0/modules/content/}"

TRACKING_PARAMS = {
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "ref",
    "source",
}

TAG_RULES: dict[str, tuple[str, ...]] = {
    "ransomware": ("ransomware", "extortion", "lockbit", "blackcat", "clop", "ransom"),
    "zero-day": ("zero-day", "zero day", "0-day", "0day", "actively exploited"),
    "vulnerability": ("vulnerability", "flaw", "cve-", "rce", "remote code execution", "privilege escalation", "sql injection", "xss", "overflow"),
    "breach": ("breach", "data leak", "leaked", "stolen data", "exposed records", "compromised"),
    "malware": ("malware", "trojan", "infostealer", "stealer", "botnet", "backdoor", "loader", "rat "),
    "apt": ("apt", "nation-state", "state-sponsored", "espionage", "threat actor", "lazarus", "sandworm"),
    "cloud": ("aws", "azure", "gcp", "kubernetes", "docker", "cloud", "s3 bucket", "saas"),
    "ai-security": ("llm", "artificial intelligence", "ai model", "prompt injection", "genai", "chatgpt", "openai"),
    "patch": ("patch", "update", "hotfix", "advisory", "mitigation", "fixes"),
    "cisa-kev": ("cisa", "kev", "known exploited"),
    "phishing": ("phishing", "spearphishing", "credential harvesting", "smishing", "bec "),
    "supply-chain": ("supply chain", "supply-chain", "npm", "pypi", "dependency", "typosquat"),
}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "info": 1}


def clean_url(raw_url: str) -> str:
    """Canonicalize URL by removing tracking query parameters, fragments, and trailing slashes."""
    if not raw_url:
        return ""
    parts = urllib.parse.urlsplit(raw_url.strip())
    if not parts.scheme or not parts.netloc:
        return ""
    query_pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=False)
    filtered = [
        (k, v)
        for k, v in query_pairs
        if not k.lower().startswith("utm_") and k.lower() not in TRACKING_PARAMS
    ]
    new_query = urllib.parse.urlencode(filtered)
    clean_path = parts.path.rstrip("/") or "/"
    return urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc.lower(), clean_path, new_query, ""))


def clean_text(raw: str, max_len: int = 360) -> str:
    """Strip HTML tags, unescape entities, collapse whitespace, and truncate cleanly."""
    if not raw:
        return ""
    unescaped = html.unescape(raw)
    stripped = TAG_STRIP_RE.sub(" ", unescaped)
    normalized = WS_RE.sub(" ", stripped).strip()
    if len(normalized) <= max_len:
        return normalized
    clipped = normalized[: max_len - 1].rsplit(" ", 1)[0].rstrip(".,;:")
    return f"{clipped}…"


def parse_timestamp(raw: str | None) -> datetime:
    """Parse RFC-2822 or ISO-8601 timestamp into UTC datetime; fallback to current UTC."""
    if not raw:
        return datetime.now(timezone.utc)
    val = raw.strip()
    try:
        dt = parsedate_to_datetime(val)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    try:
        iso_val = val.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_val)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def extract_cves_and_tags(title: str, summary: str, extra_tags: list[str] | None = None) -> tuple[list[str], list[str], str]:
    """Extract unique CVE IDs, keyword tags, and rule-based severity level."""
    blob = f"{title} {summary}"
    cves = sorted({m.upper() for m in CVE_RE.findall(blob)})
    low = blob.lower()

    tags: list[str] = list(extra_tags or [])
    for tag, keywords in TAG_RULES.items():
        if tag not in tags and any(kw in low for kw in keywords):
            tags.append(tag)

    has_rce = "rce" in low or "remote code execution" in low
    if "cisa-kev" in tags or ("zero-day" in tags and (cves or has_rce)):
        severity = "critical"
    elif cves or "ransomware" in tags or "breach" in tags or has_rce:
        severity = "high"
    elif any(t in tags for t in ("vulnerability", "malware", "apt", "patch", "supply-chain")):
        severity = "medium"
    else:
        severity = "info"

    return cves, tags[:6], severity


def make_id(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def fetch_bytes(url: str) -> bytes:
    """Fetch remote URL with strict timeout and TLS context."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/rss+xml, application/atom+xml, application/xml, application/json, text/xml, */*",
        },
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT, context=ctx) as resp:
        return resp.read()


def child_text(elem: ET.Element, names: tuple[str, ...]) -> str:
    """Return text of the first matching child tag name."""
    for name in names:
        node = elem.find(name)
        if node is not None and node.text:
            return node.text.strip()
    return ""


def parse_rss_or_atom(xml_bytes: bytes, source: str, category: str) -> list[dict[str, Any]]:
    """Parse RSS 2.0 or Atom feed XML into normalized article dictionaries."""
    root = ET.fromstring(xml_bytes)
    items: list[dict[str, Any]] = []

    # Check RSS items first, then Atom entries
    rss_items = root.findall(".//item")
    if rss_items:
        for entry in rss_items:
            raw_link = child_text(entry, ("link", "guid"))
            url = clean_url(raw_link)
            if not url:
                continue
            title = clean_text(child_text(entry, ("title",)), max_len=200)
            if not title:
                continue
            raw_desc = child_text(entry, ("description", f"{CONTENT_NS}encoded", "summary"))
            summary = clean_text(raw_desc, max_len=360)
            pub_raw = child_text(entry, ("pubDate", f"{DC_NS}date", "updated", "published"))
            dt = parse_timestamp(pub_raw)
            cves, tags, severity = extract_cves_and_tags(title, summary)
            items.append(
                {
                    "id": make_id(url),
                    "title": title,
                    "source": source,
                    "category": category,
                    "publishedAt": dt.isoformat(),
                    "url": url,
                    "summary": summary or f"Reported by {source}.",
                    "cves": cves,
                    "tags": tags,
                    "severity": severity,
                }
            )
        return items

    # Atom entries (namespaced or plain)
    atom_entries = root.findall(f".//{ATOM_NS}entry") or root.findall(".//entry")
    for entry in atom_entries:
        ns = ATOM_NS if entry.tag.startswith(ATOM_NS) else ""
        link_url = ""
        for ln in entry.findall(f"{ns}link"):
            rel = ln.attrib.get("rel", "alternate")
            href = ln.attrib.get("href", "")
            if rel == "alternate" and href:
                link_url = href
                break
            if not link_url and href:
                link_url = href
        if not link_url:
            link_url = child_text(entry, (f"{ns}id",))
        url = clean_url(link_url)
        if not url:
            continue

        title = clean_text(child_text(entry, (f"{ns}title",)), max_len=200)
        if not title:
            continue
        raw_desc = child_text(entry, (f"{ns}summary", f"{ns}content"))
        summary = clean_text(raw_desc, max_len=360)
        pub_raw = child_text(entry, (f"{ns}published", f"{ns}updated"))
        dt = parse_timestamp(pub_raw)
        cves, tags, severity = extract_cves_and_tags(title, summary)
        items.append(
            {
                "id": make_id(url),
                "title": title,
                "source": source,
                "category": category,
                "publishedAt": dt.isoformat(),
                "url": url,
                "summary": summary or f"Published by {source}.",
                "cves": cves,
                "tags": tags,
                "severity": severity,
            }
        )
    return items


def parse_cisa_kev(raw_bytes: bytes, api_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse CISA Known Exploited Vulnerabilities catalog within lookback window."""
    payload = json.loads(raw_bytes.decode("utf-8"))
    vulns = payload.get("vulnerabilities", [])
    lookback_days = int(api_cfg.get("lookbackDays", 21))
    cutoff = (datetime.now(timezone.utc) - timedelta(days=lookback_days)).date()

    items: list[dict[str, Any]] = []
    for v in vulns:
        cve_id = (v.get("cveID") or "").strip().upper()
        date_added = (v.get("dateAdded") or "").strip()
        if not cve_id or not date_added:
            continue
        try:
            added_date = datetime.strptime(date_added, "%Y-%m-%d").date()
        except ValueError:
            continue
        if added_date < cutoff:
            continue

        vendor = (v.get("vendorProject") or "").strip()
        product = (v.get("product") or "").strip()
        vuln_name = (v.get("vulnerabilityName") or "").strip()
        short_desc = (v.get("shortDescription") or "").strip()
        action = (v.get("requiredAction") or "").strip()
        due_date = (v.get("dueDate") or "").strip()

        title = f"{cve_id}: {vendor} {product} — {vuln_name}".strip(" —")
        summary_parts = [short_desc]
        if action:
            summary_parts.append(f"Action: {action}")
        if due_date:
            summary_parts.append(f"Due: {due_date}")
        summary = clean_text(" ".join(p for p in summary_parts if p), max_len=380)

        url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        dt = datetime(added_date.year, added_date.month, added_date.day, 12, 0, 0, tzinfo=timezone.utc)
        cves, tags, _ = extract_cves_and_tags(title, summary, extra_tags=["cisa-kev", "zero-day", "vulnerability"])
        if cve_id not in cves:
            cves = [cve_id, *cves]

        items.append(
            {
                "id": make_id(f"cisa-kev:{cve_id}"),
                "title": title,
                "source": api_cfg["name"],
                "category": api_cfg.get("category", "advisory"),
                "publishedAt": dt.isoformat(),
                "url": url,
                "summary": summary,
                "cves": cves,
                "tags": tags,
                "severity": "critical",
            }
        )
    return items


def fetch_source(cfg: dict[str, Any], kind: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Fetch and parse a single RSS/Atom feed or structured API with isolated error handling."""
    name = cfg["name"]
    url = cfg["url"]
    try:
        raw = fetch_bytes(url)
        if kind == "api" and cfg.get("type") == "cisa_kev":
            items = parse_cisa_kev(raw, cfg)
        else:
            items = parse_rss_or_atom(raw, name, cfg.get("category", "news"))
        return (
            {
                "name": name,
                "category": cfg.get("category", "news"),
                "url": url,
                "status": "ok",
                "count": len(items),
                "error": None,
            },
            items,
        )
    except (urllib.error.URLError, TimeoutError, ET.ParseError, json.JSONDecodeError, Exception) as exc:
        return (
            {
                "name": name,
                "category": cfg.get("category", "news"),
                "url": url,
                "status": "error",
                "count": 0,
                "error": str(exc)[:180],
            },
            [],
        )


def build_briefing(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Build daily executive context summary from normalized items."""
    cve_counter: Counter[str] = Counter()
    tag_counter: Counter[str] = Counter()
    sources: set[str] = set()
    critical_count = 0

    for it in items:
        sources.add(it["source"])
        if it.get("severity") == "critical":
            critical_count += 1
        for cve in it.get("cves", []):
            cve_counter[cve] += 1
        for tag in it.get("tags", []):
            tag_counter[tag] += 1

    ranked = sorted(
        items,
        key=lambda x: (SEVERITY_RANK.get(x.get("severity", "info"), 1), x.get("publishedAt", "")),
        reverse=True,
    )
    highlights = [
        {
            "title": h["title"],
            "source": h["source"],
            "url": h["url"],
            "severity": h["severity"],
        }
        for h in ranked[:3]
    ]

    return {
        "totalItems": len(items),
        "criticalCount": critical_count,
        "cveCount": len(cve_counter),
        "topCves": [cve for cve, _ in cve_counter.most_common(12)],
        "topTags": [[tag, cnt] for tag, cnt in tag_counter.most_common(8)],
        "sources": sorted(sources),
        "highlights": highlights,
    }


def write_sample_data() -> None:
    """Write multi-day offline sample JSON datasets for testing without network."""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).date()
    days = [today, today - timedelta(days=1), today - timedelta(days=2)]

    samples = [
        (0, "CVE-2026-4410: EdgeVPN Gateway — Unauthenticated Remote Code Execution", "CISA KEV", "advisory", ["cisa-kev", "zero-day", "vulnerability"], ["CVE-2026-4410"], "critical", "CISA added CVE-2026-4410 to the Known Exploited Vulnerabilities catalog due to active exploitation in the wild."),
        (0, "Critical EdgeVPN Zero-Day Actively Exploited Ahead of Emergency Patch", "BleepingComputer", "news", ["zero-day", "vulnerability", "patch"], ["CVE-2026-4410"], "critical", "Defenders observed post-exploitation activity targeting internet-facing EdgeVPN appliances before today's vendor hotfix."),
        (0, "New Infostealer Campaign Abuses Malicious npm Packages in CI Pipelines", "The Hacker News", "news", ["malware", "supply-chain"], [], "high", "Threat researchers uncovered typosquatted packages exfiltrating cloud tokens during automated builds."),
        (1, "Healthcare Network Confirms Ransomware Breach Affecting Cloud Backups", "The Record", "news", ["ransomware", "breach", "cloud"], [], "high", "Incident responders linked the intrusion to compromised contractor credentials and unrotated API keys."),
        (1, "Deep Dive: Hunting Living-off-the-Land Binaries in Windows Event Logs", "SANS ISC Diary", "research", ["apt", "malware"], [], "medium", "Practical Sysmon and PowerShell detection rules for identifying staged credential dumping."),
        (2, "CVE-2026-3109: OpenMail Server — Path Traversal Disclosure", "SecurityWeek", "news", ["vulnerability", "patch"], ["CVE-2026-3109"], "high", "Administrators are urged to upgrade to version 9.4.2 to close an exposed configuration leak."),
    ]

    by_date: dict[str, list[dict[str, Any]]] = {d.strftime("%Y-%m-%d"): [] for d in days}
    for offset, title, source, cat, tags, cves, sev, summary in samples:
        d = days[offset]
        day_str = d.strftime("%Y-%m-%d")
        url = f"https://example.org/cyber-daily/{day_str}/{make_id(title)}"
        by_date[day_str].append(
            {
                "id": make_id(url),
                "title": title,
                "source": source,
                "category": cat,
                "publishedAt": f"{day_str}T10:00:00+00:00",
                "url": url,
                "summary": summary,
                "cves": cves,
                "tags": tags,
                "severity": sev,
            }
        )

    dates_index = []
    now_iso = datetime.now(timezone.utc).isoformat()
    for day_str in sorted(by_date.keys(), reverse=True):
        items = by_date[day_str]
        briefing = build_briefing(items)
        payload = {"date": day_str, "updatedAt": now_iso, "briefing": briefing, "items": items}
        (OUT_DIR / f"{day_str}.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
        dates_index.append(
            {
                "date": day_str,
                "count": briefing["totalItems"],
                "criticalCount": briefing["criticalCount"],
                "cveCount": briefing["cveCount"],
            }
        )

    (OUT_DIR / "dates.json").write_text(json.dumps(dates_index, indent=2), encoding="utf-8")
    (OUT_DIR / "health.json").write_text(
        json.dumps({"updatedAt": now_iso, "mode": "sample", "feeds": []}, indent=2),
        encoding="utf-8",
    )
    print(f"[SAMPLE] Wrote {len(dates_index)} sample date files to {OUT_DIR}")


def run_ingest() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(FEEDS_PATH.read_text(encoding="utf-8"))

    # Preserve existing historical date buckets
    by_date: dict[str, dict[str, dict[str, Any]]] = {}
    for existing_file in OUT_DIR.glob("20??-??-??.json"):
        try:
            existing_payload = json.loads(existing_file.read_text(encoding="utf-8"))
            by_date[existing_file.stem] = {
                it["id"]: it for it in existing_payload.get("items", []) if "id" in it
            }
        except Exception:
            pass

    tasks: list[tuple[dict[str, Any], str]] = [
        (f, "feed") for f in cfg.get("feeds", [])
    ] + [
        (a, "api") for a in cfg.get("apis", [])
    ]

    health_reports: list[dict[str, Any]] = []
    fetched_items: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {pool.submit(fetch_source, src, kind): src["name"] for src, kind in tasks}
        for fut in as_completed(future_map):
            report, items = fut.result()
            health_reports.append(report)
            fetched_items.extend(items)
            status_tag = "OK" if report["status"] == "ok" else "ERR"
            print(f"[{status_tag}] {report['name']}: {report['count']} items" + (f" ({report['error']})" if report["error"] else ""))

    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=MAX_AGE_DAYS)
    for item in fetched_items:
        dt = parse_timestamp(item["publishedAt"])
        if dt < cutoff_dt:
            continue
        day_str = dt.strftime("%Y-%m-%d")
        by_date.setdefault(day_str, {})[item["id"]] = item

    now_iso = datetime.now(timezone.utc).isoformat()
    dates_index: list[dict[str, Any]] = []

    for day_str in sorted(by_date.keys(), reverse=True):
        items = sorted(
            by_date[day_str].values(),
            key=lambda x: (x.get("publishedAt", ""), SEVERITY_RANK.get(x.get("severity", "info"), 1)),
            reverse=True,
        )
        if not items:
            continue
        briefing = build_briefing(items)
        day_payload = {
            "date": day_str,
            "updatedAt": now_iso,
            "briefing": briefing,
            "items": items,
        }
        (OUT_DIR / f"{day_str}.json").write_text(
            json.dumps(day_payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        dates_index.append(
            {
                "date": day_str,
                "count": briefing["totalItems"],
                "criticalCount": briefing["criticalCount"],
                "cveCount": briefing["cveCount"],
            }
        )

    (OUT_DIR / "dates.json").write_text(
        json.dumps(dates_index, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (OUT_DIR / "health.json").write_text(
        json.dumps(
            {
                "updatedAt": now_iso,
                "mode": "live",
                "feeds": sorted(health_reports, key=lambda r: r["name"]),
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    ok_feeds = sum(1 for r in health_reports if r["status"] == "ok")
    total_articles = sum(d["count"] for d in dates_index)
    print(f"Summary: {ok_feeds}/{len(health_reports)} feeds succeeded, {len(dates_index)} dates, {total_articles} total articles -> {OUT_DIR}")
    return 0 if ok_feeds > 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberDaily feed ingestion pipeline")
    parser.add_argument("--sample", action="store_true", help="Generate offline sample date datasets")
    args = parser.parse_args()
    if args.sample:
        write_sample_data()
        return 0
    return run_ingest()


if __name__ == "__main__":
    raise SystemExit(main())
