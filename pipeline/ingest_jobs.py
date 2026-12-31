"""Zero-dependency cybersecurity jobs collector, classifier & role analyzer.

Pulls 38 public ATS boards (Greenhouse, Ashby, Lever, SmartRecruiters) and free
global/regional job APIs & RSS feeds (Remotive, RemoteOK, Arbeitnow EU/UK,
Himalayas, Jobicy, We Work Remotely), filters for cybersecurity relevance,
classifies roles into 4 tracks (AI Security, SOC, EDR, Others) and 4 regions
(India, Dubai / UAE, Europe, Outside / Global), extracts role archetypes,
certifications, skills, responsibilities, qualifications, and role guides, and
writes date-bucketed JSON files + recent.json under web/public/data/jobs/.
"""

from __future__ import annotations

import argparse
import gzip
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
SOURCES_PATH = Path(__file__).resolve().parent / "job_sources.json"
OUT_DIR = ROOT_DIR / "web" / "public" / "data" / "jobs"

USER_AGENT = "CyberDailyJobBot/2.0 (+https://github.com/cyber-daily)"
REQUEST_TIMEOUT = 25
MAX_AGE_DAYS = 45

TAG_STRIP_RE = re.compile(r"<[^>]+>")
LI_RE = re.compile(r"<li[^>]*>(.*?)</li>", re.IGNORECASE | re.DOTALL)
BLOCK_BREAK_RE = re.compile(r"</?(?:p|div|br|h[1-6]|li|ul|ol|tr|section)[^>]*>", re.IGNORECASE)
WS_RE = re.compile(r"[ \t\r\f\v]+")

NON_SECURITY_TITLE_EXCLUSIONS = (
    "account executive",
    "sales ",
    "sales-",
    "recruiter",
    "talent acquisition",
    "finance",
    "payroll",
    "marketing",
    "legal counsel",
    "hr ",
    "people partner",
    "customer success",
    "business development",
    "bdr",
    "sdr",
    "office manager",
    "workplace",
    "facilities",
    "billing",
    "accounting",
    "solutions consultant",
    "deal desk",
    "revenue operations",
)

SECURITY_SIGNALS = (
    "security",
    "infosec",
    "cyber",
    "soc ",
    "soc-",
    "edr",
    "xdr",
    "siem",
    "secops",
    "appsec",
    "devsecops",
    "cloudsec",
    "pentest",
    "penetration",
    "red team",
    "blue team",
    "purple team",
    "threat",
    "incident response",
    "dfir",
    "forensic",
    "malware",
    "vulnerability",
    "detection engineer",
    "endpoint",
    "zero trust",
    "iam",
    "identity",
    "grc",
    "cryptograph",
    "reverse engineer",
    "safeguards",
    "ai safety",
    "model security",
    "trust and safety",
    "mdr",
    "ciso",
    "security analyst",
    "security architect",
    "security researcher",
    "gsoc",
)

AI_SEC_KEYWORDS = (
    "ai security",
    "llm security",
    "genai security",
    "machine learning security",
    "model security",
    "ai red team",
    "prompt injection",
    "agentic security",
    "ai safety",
    "ai governance",
    "ai threat",
    "ai risk",
    "frontier red team",
)

EDR_KEYWORDS = (
    "edr",
    "xdr",
    "endpoint",
    "endpoint detection",
    "endpoint security",
    "endpoint protection",
    "endpoint response",
    "endpoint agent",
    "agent engineering",
    "crowdstrike",
    "falcon",
    "sentinelone",
    "defender",
    "defender for endpoint",
    "carbon black",
    "cortex",
    "cortex xdr",
    "host telemetry",
    "host-based",
    "kernel",
    "kernel sensor",
    "ebpf",
    "sysmon",
    "windows internals",
    "endpoint telemetry",
    "osquery",
)

SOC_KEYWORDS = (
    "soc ",
    "soc-",
    "security operations",
    "secops",
    "incident response",
    "dfir",
    "siem",
    "splunk",
    "microsoft sentinel",
    "qradar",
    "threat hunt",
    "blue team",
    "mdr",
    "managed detection",
    "csirt",
    "cirt",
    "alert triage",
    "detection engineer",
    "cyber defense",
    "gsoc",
)

SKILL_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    ("Python", ("python",)),
    ("Go", ("golang", " go ", "go/")),
    ("Rust/C++", ("rust", "c++")),
    ("SIEM", ("siem",)),
    ("Splunk", ("splunk",)),
    ("MS Sentinel", ("microsoft sentinel", "azure sentinel")),
    ("EDR/XDR", ("edr", "xdr", "endpoint detection")),
    ("CrowdStrike", ("crowdstrike", "falcon")),
    ("SentinelOne", ("sentinelone",)),
    ("MITRE ATT&CK", ("mitre", "att&ck")),
    ("Sigma/YARA", ("sigma", "yara")),
    ("KQL", ("kql", "kusto")),
    ("SOAR", ("soar",)),
    ("DFIR", ("dfir", "forensic", "incident response")),
    ("Malware Analysis", ("malware", "reverse engineer")),
    ("LLM / GenAI", ("llm", "genai", "generative ai", "prompt injection", "foundation model")),
    ("AI Red Teaming", ("ai red team", "red team", "adversarial ml")),
    ("AWS", ("aws", "amazon web services")),
    ("Azure", ("azure",)),
    ("GCP", ("gcp", "google cloud")),
    ("Kubernetes", ("kubernetes", "k8s")),
    ("Terraform", ("terraform",)),
    ("AppSec", ("appsec", "application security", "sast", "dast", "owasp")),
    ("IAM / Zero Trust", ("iam", "zero trust", "okta", "oauth", "saml")),
    ("Penetration Testing", ("pentest", "penetration test", "burp suite", "offensive security")),
    ("ISO 27001 / SOC 2", ("iso 27001", "soc 2", "soc2", "nist", "fedramp")),
    ("Linux / Kernel", ("linux", "kernel", "ebpf", "sysmon")),
]

CERT_PATTERNS: list[tuple[str, str]] = [
    ("CISSP", r"\bcissp\b"),
    ("OSCP", r"\boscp\b"),
    ("CEH", r"\bceh\b"),
    ("Security+", r"\bsecurity\+|comptia security\b"),
    ("CISM", r"\bcism\b"),
    ("CISA", r"\bcisa\b"),
    ("GCIH", r"\bgcih\b"),
    ("GCIA", r"\bgcia\b"),
    ("CCSP", r"\bccsp\b"),
    ("AWS Security", r"\baws\s+(?:certified\s+)?security\b"),
    ("AZ-500", r"\baz-500\b"),
    ("PNPT", r"\bpnpt\b"),
    ("BTL1", r"\bbtl1\b"),
    ("CRTP", r"\bcrtp\b"),
]

ROLE_GUIDES: dict[str, str] = {
    "AI Security Engineer": "Secures LLMs, AI agents, and ML pipelines against prompt injection, data poisoning, and model misuse; sits at the intersection of AppSec, cloud, and ML infrastructure.",
    "AI Red Teamer / Safety Researcher": "Probes frontier AI systems for adversarial jailbreaks, unsafe capabilities, and misuse paths before release; drives safeguards and evaluation harnesses.",
    "SOC Analyst": "Frontline cyber defense role monitoring SIEM/EDR telemetry, triaging security alerts, investigating intrusions, and escalating active threats 24x7.",
    "Incident Response / DFIR Specialist": "Leads containment, eradication, and digital forensics during active breaches, ransomware attacks, and targeted intrusions.",
    "Detection & Threat Hunting Engineer": "Builds high-signal SIEM/EDR detection rules (Sigma, YARA, KQL) and proactively hunts hidden adversary TTPs across endpoints and cloud logs.",
    "EDR / Endpoint Security Engineer": "Builds or operates host-based detection agents, kernel/eBPF telemetry sensors, and automated endpoint containment across Windows, macOS, and Linux.",
    "Malware & Endpoint Researcher": "Reverse-engineers malware families, analyzes kernel/userland exploits, and turns findings into behavioral endpoint signatures.",
    "Cloud / DevSecOps Security Engineer": "Hardens AWS/Azure/GCP environments, Kubernetes clusters, and CI/CD pipelines through Infrastructure-as-Code guardrails and runtime visibility.",
    "Application / Product Security Engineer": "Partners with software teams on threat modeling, secure code review, SAST/DAST automation, and fixing vulnerabilities before production.",
    "Offensive Security / Pentester": "Simulates real-world attackers via penetration testing, red teaming, and exploit chaining to uncover security gaps.",
    "Threat Intelligence Analyst": "Tracks threat actors, ransomware groups, and emerging CVEs to turn raw adversary TTPs into actionable defensive guidance.",
    "IAM / Zero Trust Engineer": "Designs identity governance, SSO/MFA, least-privilege access, and Zero Trust network policies across workforce and service accounts.",
    "GRC / Security Compliance": "Manages security risk programs, SOC 2 / ISO 27001 / NIST audits, vendor security reviews, and regulatory governance.",
    "Security Architect": "Defines enterprise-wide security blueprints, defensive reference architectures, and cross-platform cryptographic or network controls.",
    "Vulnerability / Security Researcher": "Discovers zero-day or complex software flaws, analyzes patch diffs, and publishes advisories or detection guidance.",
    "Cybersecurity Engineer": "Designs, deploys, and maintains core security controls, monitoring tooling, and defensive automation across enterprise systems.",
}

ACTION_VERBS = (
    "design", "build", "monitor", "investigate", "lead", "develop", "manage",
    "implement", "analyze", "respond", "collaborate", "architect", "own",
    "drive", "automate", "evaluate", "identify", "deploy", "maintain", "support",
)

QUAL_MARKERS = (
    "experience", "years", "proficient", "knowledge", "degree", "bachelor",
    "familiarity", "certification", "strong understanding", "background in",
    "expertise", "proven track", "demonstrated ability",
)

BOILERPLATE_SKIP = (
    "equal opportunity", "eeo", "accommodation", "medical, dental", "401(k)",
    "401k", "paid time off", "parental leave", "all qualified applicants",
    "race, color, religion", "veteran status", "disability", "benefits include",
    "salary range", "base pay", "compensation package",
)

INDIA_RE = re.compile(
    r"\b(?:india|bengaluru|bangalore|hyderabad|pune|mumbai|delhi|ncr|gurugram|gurgaon|noida|chennai|kolkata|ahmedabad|kochi)\b|,\s*in\b",
    re.IGNORECASE,
)
DUBAI_RE = re.compile(
    r"\b(?:dubai|abu dhabi|uae|united arab emirates|middle east|mena|riyadh|saudi|doha|qatar)\b|,\s*ae\b",
    re.IGNORECASE,
)
EUROPE_RE = re.compile(
    r"\b(?:europe|emea|uk|united kingdom|london|england|germany|berlin|munich|frankfurt|france|paris|netherlands|amsterdam|ireland|dublin|spain|madrid|barcelona|poland|warsaw|krakow|switzerland|zurich|sweden|stockholm|italy|milan|czech|prague|austria|vienna|portugal|lisbon|belgium|brussels|romania|bucharest|denmark|copenhagen|norway|finland)\b|,\s*(?:de|gb|uk|nl|fr|ie|es|pl|ch)\b",
    re.IGNORECASE,
)
OUTSIDE_RE = re.compile(
    r"\b(?:united states|usa|us\b|canada|toronto|vancouver|australia|sydney|melbourne|singapore|japan|tokyo|remote|global|worldwide|anywhere|americas|apac|latam)\b",
    re.IGNORECASE,
)


def make_id(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def unescape_html(raw: str) -> str:
    if not raw:
        return ""
    first = html.unescape(raw)
    if "&lt;" in first or "&gt;" in first or "&amp;" in first:
        return html.unescape(first)
    return first


def strip_tags(raw: str) -> str:
    text = TAG_STRIP_RE.sub(" ", unescape_html(raw))
    return re.sub(r"\s+", " ", text).strip()


def clean_description(raw_html: str, max_len: int = 4500) -> tuple[str, str]:
    if not raw_html:
        return ("", "")
    unescaped = unescape_html(raw_html)
    with_breaks = BLOCK_BREAK_RE.sub("\n", unescaped)
    no_tags = TAG_STRIP_RE.sub(" ", with_breaks)
    lines = [WS_RE.sub(" ", ln).strip() for ln in no_tags.splitlines()]
    paras = [ln for ln in lines if ln]

    full_text = "\n\n".join(paras)
    if len(full_text) > max_len:
        full_text = full_text[: max_len - 1].rsplit(" ", 1)[0].rstrip(".,;:") + "…"

    flat = " ".join(paras)
    if len(flat) <= 320:
        summary = flat
    else:
        summary = flat[:319].rsplit(" ", 1)[0].rstrip(".,;:") + "…"
    return summary, full_text


def extract_bullets(raw_html: str, plain_desc: str) -> tuple[list[str], list[str]]:
    """Extract key responsibilities (<=6) and key qualifications (<=5)."""
    unescaped = unescape_html(raw_html) if raw_html else ""
    candidates: list[str] = []

    for match in LI_RE.findall(unescaped):
        c = strip_tags(match)
        if 28 <= len(c) <= 230:
            candidates.append(c)

    if len(candidates) < 4 and plain_desc:
        for ln in plain_desc.splitlines():
            s = ln.strip().lstrip("•-*· ").strip()
            if 28 <= len(s) <= 230 and (
                ln.strip().startswith(("•", "-", "*"))
                or s.lower().split(" ", 1)[0] in ACTION_VERBS
                or any(qm in s.lower() for qm in QUAL_MARKERS)
            ):
                candidates.append(s)

    if len(candidates) < 3 and plain_desc:
        for sent in re.split(r"(?<=[.!?])\s+", plain_desc):
            s = sent.strip()
            if 35 <= len(s) <= 210 and s.lower().split(" ", 1)[0] in ACTION_VERBS:
                candidates.append(s)

    responsibilities: list[str] = []
    qualifications: list[str] = []
    seen: set[str] = set()

    for c in candidates:
        low = c.lower()
        if any(bp in low for bp in BOILERPLATE_SKIP):
            continue
        key = low[:60]
        if key in seen:
            continue
        seen.add(key)

        if any(qm in low for qm in QUAL_MARKERS) and len(qualifications) < 5:
            qualifications.append(c)
        elif len(responsibilities) < 6:
            responsibilities.append(c)

    # Backfill responsibilities if everything looked like a qualification
    if not responsibilities and qualifications:
        responsibilities = qualifications[:3]
        qualifications = qualifications[3:]

    return responsibilities[:6], qualifications[:5]


def extract_certifications(text: str) -> list[str]:
    certs: list[str] = []
    for label, pat in CERT_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            certs.append(label)
    return certs[:6]


def classify_regions(location: str, title: str, is_remote: bool | None) -> list[str]:
    blob = f"{location} {title}"
    regions: list[str] = []
    if INDIA_RE.search(blob):
        regions.append("India")
    if DUBAI_RE.search(blob):
        regions.append("Dubai / UAE")
    if EUROPE_RE.search(blob):
        regions.append("Europe")
    if OUTSIDE_RE.search(blob) or is_remote or not regions:
        regions.append("Outside / Global")
    return regions


def classify_scopes(location: str, title: str, regions: list[str]) -> list[str]:
    """Classify into 2 clean categories: 'India' and/or 'Outside India'."""
    blob = f"{location} {title}"
    scopes: list[str] = []
    if "India" in regions or INDIA_RE.search(blob):
        scopes.append("India")
    if any(r in regions for r in ("Dubai / UAE", "Europe", "Outside / Global")) or not scopes:
        # Pure India on-site/hybrid listings (only "India" in regions) stay India-only
        if not (len(scopes) == 1 and regions == ["India"]):
            scopes.append("Outside India")
    return scopes or ["Outside India"]


def parse_timestamp(raw: Any) -> datetime:
    if raw is None or raw == "":
        return datetime.now(timezone.utc)
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val >= 1e12:
            val /= 1000.0
        try:
            return datetime.fromtimestamp(val, tz=timezone.utc)
        except Exception:
            return datetime.now(timezone.utc)
    text = str(raw).strip()
    if text.isdigit():
        return parse_timestamp(int(text))
    try:
        dt = parsedate_to_datetime(text)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def is_cybersecurity_role(title: str, department: str, tags: list[str]) -> bool:
    t_low = f" {title.lower()} "
    if any(excl in t_low for excl in NON_SECURITY_TITLE_EXCLUSIONS):
        return False
    combined = f" {title} {department} {' '.join(tags)} ".lower()
    return any(sig in combined for sig in SECURITY_SIGNALS)


def classify_tracks(title: str, department: str, tags: list[str], desc: str) -> tuple[str, list[str]]:
    t_low = f" {title.lower()} "
    m_low = f" {department.lower()} {' '.join(tags).lower()} "
    d_low = f" {desc.lower()} "

    scores = {"ai-security": 0, "soc": 0, "edr": 0}

    def score_terms(keywords: tuple[str, ...], track: str) -> None:
        for kw in keywords:
            if kw in t_low:
                scores[track] += 3
            if kw in m_low:
                scores[track] += 2
            if kw in d_low:
                scores[track] += 1

    score_terms(AI_SEC_KEYWORDS, "ai-security")
    score_terms(EDR_KEYWORDS, "edr")
    score_terms(SOC_KEYWORDS, "soc")

    has_ai_title = any(k in t_low for k in (" ai ", " ai-", "llm", "genai", "generative ai", "machine learning", "frontier"))
    has_sec_title = any(k in t_low for k in ("security", "red team", "safeguards", "safety", "threat"))
    if has_ai_title and has_sec_title:
        scores["ai-security"] += 4
    if "safeguards" in t_low and ("ai" in d_low or "model" in d_low or "llm" in d_low):
        scores["ai-security"] += 4
    if "24x7" in d_low and "monitoring" in d_low:
        scores["soc"] += 2

    best_track = max(scores, key=lambda k: scores[k])
    if scores[best_track] <= 0:
        return "others", []

    secondary = [
        tr for tr, sc in sorted(scores.items(), key=lambda x: x[1], reverse=True)
        if tr != best_track and sc >= 2
    ]
    return best_track, secondary


def identify_role_type(title: str, track: str, desc: str) -> str:
    t = title.lower()
    if track == "ai-security":
        if any(k in t for k in ("red team", "adversarial", "safety", "safeguards", "research")):
            return "AI Red Teamer / Safety Researcher"
        return "AI Security Engineer"

    if track == "edr":
        if any(k in t for k in ("malware", "research", "reverse", "threat")):
            return "Malware & Endpoint Researcher"
        return "EDR / Endpoint Security Engineer"

    if track == "soc":
        if any(k in t for k in ("incident response", "dfir", "forensic", "responder")):
            return "Incident Response / DFIR Specialist"
        if any(k in t for k in ("detection", "threat hunt", "siem", "content")):
            return "Detection & Threat Hunting Engineer"
        return "SOC Analyst"

    if any(k in t for k in ("cloud", "devsecops", "infrastructure", "kubernetes", "platform")):
        return "Cloud / DevSecOps Security Engineer"
    if any(k in t for k in ("appsec", "application security", "product security", "secure code")):
        return "Application / Product Security Engineer"
    if any(k in t for k in ("pentest", "penetration", "offensive", "red team", "ethical hacker")):
        return "Offensive Security / Pentester"
    if any(k in t for k in ("threat intel", "intelligence", "cti")):
        return "Threat Intelligence Analyst"
    if any(k in t for k in ("iam", "identity", "zero trust")):
        return "IAM / Zero Trust Engineer"
    if any(k in t for k in ("grc", "compliance", "governance", "audit", "risk", "privacy")):
        return "GRC / Security Compliance"
    if "architect" in t:
        return "Security Architect"
    if any(k in t for k in ("research", "vulnerability", "exploit")) or "zero-day" in desc.lower():
        return "Vulnerability / Security Researcher"
    return "Cybersecurity Engineer"


def detect_seniority(title: str) -> str:
    t = title.lower()
    if "intern" in t:
        return "Intern"
    if any(k in t for k in ("principal", "staff", "distinguished", "fellow")):
        return "Staff / Principal"
    if any(k in t for k in ("manager", "director", "head of", "vp ", "lead", "ciso")):
        return "Lead / Manager"
    if any(k in t for k in ("senior", "sr.", "sr ", "iii", "tier 3", "l3")):
        return "Senior"
    if any(k in t for k in ("junior", "jr.", "jr ", "entry", "associate", "tier 1", "l1", "new grad")):
        return "Entry / Junior"
    return "Mid-Level"


def detect_work_mode(location: str, title: str, is_remote_flag: bool | None = None) -> str:
    blob = f"{location} {title}".lower()
    if is_remote_flag or "remote" in blob or "anywhere" in blob:
        if "hybrid" in blob:
            return "Hybrid"
        return "Remote"
    if "hybrid" in blob:
        return "Hybrid"
    if location and location.lower() not in ("flexible", "global", "worldwide"):
        return "On-site"
    return "Flexible"


def extract_skills(title: str, tags: list[str], desc: str) -> list[str]:
    blob = f" {title} {' '.join(tags)} {desc} ".lower()
    found: list[str] = []
    for label, patterns in SKILL_PATTERNS:
        if any(pat in blob for pat in patterns):
            found.append(label)
            if len(found) >= 8:
                break
    return found


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, application/rss+xml, application/xml, text/plain, */*",
            "Accept-Encoding": "gzip",
        },
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT, context=ctx) as resp:
        raw = resp.read()
        if resp.headers.get("Content-Encoding", "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        return raw


def fetch_json(url: str) -> Any:
    return json.loads(fetch_bytes(url).decode("utf-8", errors="replace"))


def normalize_job(
    *,
    title: str,
    company: str,
    url: str,
    location: str,
    published_raw: Any,
    raw_html: str,
    source: str,
    department: str = "",
    raw_tags: list[str] | None = None,
    salary: str = "",
    is_remote_flag: bool | None = None,
    force_include: bool = False,
) -> dict[str, Any] | None:
    title_clean = strip_tags(title)
    company_clean = strip_tags(company) or source
    tags_clean = [strip_tags(t) for t in (raw_tags or []) if t]
    if not title_clean or not url:
        return None
    if not force_include and not is_cybersecurity_role(title_clean, department, tags_clean):
        return None

    dt = parse_timestamp(published_raw)
    summary, description = clean_description(raw_html)
    responsibilities, qualifications = extract_bullets(raw_html, description)
    track, secondary_tracks = classify_tracks(title_clean, department, tags_clean, description)
    role_type = identify_role_type(title_clean, track, description)
    seniority = detect_seniority(title_clean)
    loc_clean = strip_tags(location)
    work_mode = detect_work_mode(loc_clean, title_clean, is_remote_flag)
    skills = extract_skills(title_clean, tags_clean, description)
    certifications = extract_certifications(f"{title_clean} {description}")
    regions = classify_regions(loc_clean, title_clean, work_mode == "Remote")
    scopes = classify_scopes(loc_clean, title_clean, regions)
    role_guide = ROLE_GUIDES.get(role_type, ROLE_GUIDES["Cybersecurity Engineer"])

    return {
        "id": make_id(url),
        "title": title_clean,
        "company": company_clean,
        "location": loc_clean or ("Remote" if work_mode == "Remote" else "Not specified"),
        "regions": regions,
        "scopes": scopes,
        "workMode": work_mode,
        "seniority": seniority,
        "track": track,
        "secondaryTracks": secondary_tracks,
        "roleType": role_type,
        "roleGuide": role_guide,
        "skills": skills,
        "certifications": certifications,
        "responsibilities": responsibilities,
        "qualifications": qualifications,
        "summary": summary or f"{role_type} role at {company_clean}.",
        "description": description or f"{role_type} opening at {company_clean}. Open the original posting for complete application details.",
        "salary": salary.strip(),
        "source": source,
        "publishedAt": dt.isoformat(),
        "url": url.strip(),
    }


def backfill_job_schema(job: dict[str, Any]) -> dict[str, Any]:
    """Ensure previously archived jobs carry all v2 fields."""
    if "regions" not in job or not job.get("regions"):
        job["regions"] = classify_regions(job.get("location", ""), job.get("title", ""), job.get("workMode") == "Remote")
    if "scopes" not in job or not job.get("scopes"):
        job["scopes"] = classify_scopes(job.get("location", ""), job.get("title", ""), job["regions"])
    if "qualifications" not in job:
        job["qualifications"] = []
    if "certifications" not in job:
        job["certifications"] = extract_certifications(f"{job.get('title', '')} {job.get('description', '')}")
    if "roleGuide" not in job or not job.get("roleGuide"):
        rt = job.get("roleType", "Cybersecurity Engineer")
        job["roleGuide"] = ROLE_GUIDES.get(rt, ROLE_GUIDES["Cybersecurity Engineer"])
    return job


def fetch_greenhouse(entry: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    name = entry["name"]
    token = entry["token"]
    url = f"https://boards-api.greenhouse.io/v1/boards/{token}/jobs?content=true"
    try:
        payload = fetch_json(url)
        raw_jobs = payload.get("jobs", [])
        matched: list[dict[str, Any]] = []
        for j in raw_jobs:
            depts = ", ".join(d.get("name", "") for d in j.get("departments", []) if d.get("name"))
            loc = (j.get("location") or {}).get("name", "")
            pub = j.get("updated_at") or j.get("first_published")
            item = normalize_job(
                title=j.get("title", ""),
                company=name,
                url=j.get("absolute_url", ""),
                location=loc,
                published_raw=pub,
                raw_html=j.get("content", ""),
                source=f"{name} (Greenhouse)",
                department=depts,
            )
            if item:
                matched.append(item)
        return (
            {"name": name, "type": "greenhouse", "status": "ok", "fetchedCount": len(raw_jobs), "matchedCount": len(matched), "error": None},
            matched,
        )
    except Exception as exc:
        return (
            {"name": name, "type": "greenhouse", "status": "error", "fetchedCount": 0, "matchedCount": 0, "error": str(exc)[:160]},
            [],
        )


def fetch_ashby(entry: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    name = entry["name"]
    token = entry["token"]
    url = f"https://api.ashbyhq.com/posting-api/job-board/{token}?includeCompensation=true"
    try:
        payload = fetch_json(url)
        raw_jobs = payload.get("jobs", [])
        matched: list[dict[str, Any]] = []
        for j in raw_jobs:
            locs = [j.get("location") or ""]
            for sec in j.get("secondaryLocations") or []:
                if isinstance(sec, dict) and sec.get("location"):
                    locs.append(sec["location"])
            loc_str = ", ".join(dict.fromkeys(x for x in locs if x))
            dept = " ".join(x for x in (j.get("department") or "", j.get("team") or "") if x)
            comp = (j.get("compensation") or {}).get("compensationTierSummary") or ""
            wp = (j.get("workplaceType") or "").lower()
            is_rem = bool(j.get("isRemote")) or wp == "remote"
            item = normalize_job(
                title=j.get("title", ""),
                company=name,
                url=j.get("jobUrl") or j.get("applyUrl", ""),
                location=loc_str,
                published_raw=j.get("publishedAt"),
                raw_html=j.get("descriptionHtml") or j.get("descriptionPlain", ""),
                source=f"{name} (Ashby)",
                department=dept,
                salary=comp,
                is_remote_flag=is_rem,
            )
            if item:
                matched.append(item)
        return (
            {"name": name, "type": "ashby", "status": "ok", "fetchedCount": len(raw_jobs), "matchedCount": len(matched), "error": None},
            matched,
        )
    except Exception as exc:
        return (
            {"name": name, "type": "ashby", "status": "error", "fetchedCount": 0, "matchedCount": 0, "error": str(exc)[:160]},
            [],
        )


def fetch_lever(entry: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    name = entry["name"]
    token = entry["token"]
    url = f"https://api.lever.co/v0/postings/{token}?mode=json"
    try:
        raw_jobs = fetch_json(url)
        if not isinstance(raw_jobs, list):
            raw_jobs = []
        matched: list[dict[str, Any]] = []
        for j in raw_jobs:
            cats = j.get("categories") or {}
            loc = cats.get("location") or ", ".join(cats.get("allLocations") or [])
            dept = " ".join(x for x in (cats.get("department") or "", cats.get("team") or "") if x)
            parts = [j.get("description") or ""]
            for lst in j.get("lists") or []:
                if lst.get("text"):
                    parts.append(f"<h3>{lst['text']}</h3>")
                if lst.get("content"):
                    parts.append(lst["content"])
            if j.get("additional"):
                parts.append(j["additional"])
            wp = (j.get("workplaceType") or "").lower()
            item = normalize_job(
                title=j.get("text", ""),
                company=name,
                url=j.get("hostedUrl") or j.get("applyUrl", ""),
                location=loc,
                published_raw=j.get("createdAt"),
                raw_html="\n".join(parts),
                source=f"{name} (Lever)",
                department=dept,
                is_remote_flag=(wp == "remote"),
            )
            if item:
                matched.append(item)
        return (
            {"name": name, "type": "lever", "status": "ok", "fetchedCount": len(raw_jobs), "matchedCount": len(matched), "error": None},
            matched,
        )
    except Exception as exc:
        return (
            {"name": name, "type": "lever", "status": "error", "fetchedCount": 0, "matchedCount": 0, "error": str(exc)[:160]},
            [],
        )


def fetch_smartrecruiters(entry: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    name = entry["name"]
    token = entry["token"]
    q = entry.get("query", "security")
    if q:
        url = f"https://api.smartrecruiters.com/v1/companies/{token}/postings?q={urllib.parse.quote(q)}&limit=100"
    else:
        url = f"https://api.smartrecruiters.com/v1/companies/{token}/postings?limit=100"
    try:
        payload = fetch_json(url)
        raw_jobs = payload.get("content", [])
        candidates = []
        for j in raw_jobs:
            title = j.get("name", "")
            dept = (j.get("department") or {}).get("label") or ""
            if is_cybersecurity_role(title, dept, []):
                candidates.append(j)
            if len(candidates) >= 24:
                break

        def load_detail(j: dict[str, Any]) -> dict[str, Any]:
            ref = j.get("ref")
            if not ref:
                return {}
            try:
                return fetch_json(ref)
            except Exception:
                return {}

        details: dict[str, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=6) as dpool:
            fmap = {dpool.submit(load_detail, j): j.get("id", "") for j in candidates}
            for fut in as_completed(fmap):
                details[fmap[fut]] = fut.result()

        matched: list[dict[str, Any]] = []
        for j in candidates:
            jid = j.get("id", "")
            det = details.get(jid, {})
            loc_obj = j.get("location") or {}
            country = loc_obj.get("country") or ""
            if len(country) == 2:
                country = country.upper()
            loc_parts = [loc_obj.get("city") or "", loc_obj.get("region") or "", country]
            loc_str = ", ".join(p for p in loc_parts if p)
            sections = ((det.get("jobAd") or {}).get("sections") or {})
            html_parts = []
            for key in ("companyDescription", "jobDescription", "qualifications", "additionalInformation"):
                sec = sections.get(key) or {}
                if sec.get("text"):
                    html_parts.append(sec["text"])
            item = normalize_job(
                title=j.get("name", ""),
                company=(j.get("company") or {}).get("name") or name,
                url=det.get("postingUrl") or f"https://jobs.smartrecruiters.com/{token}/{jid}",
                location=loc_str,
                published_raw=j.get("releasedDate"),
                raw_html="\n".join(html_parts),
                source=f"{name} (SmartRecruiters)",
                department=(j.get("department") or {}).get("label") or "",
                is_remote_flag=bool(loc_obj.get("remote")),
                force_include=True,
            )
            if item:
                matched.append(item)

        return (
            {"name": name, "type": "smartrecruiters", "status": "ok", "fetchedCount": len(raw_jobs), "matchedCount": len(matched), "error": None},
            matched,
        )
    except Exception as exc:
        return (
            {"name": name, "type": "smartrecruiters", "status": "error", "fetchedCount": 0, "matchedCount": 0, "error": str(exc)[:160]},
            [],
        )


def fetch_api_source(cfg: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    name = cfg["name"]
    src_type = cfg["type"]
    url = cfg["url"]
    try:
        matched: list[dict[str, Any]] = []
        fetched_count = 0

        if src_type == "wwr_rss":
            raw_bytes = fetch_bytes(url)
            root = ET.fromstring(raw_bytes)
            rss_items = root.findall(".//item")
            fetched_count = len(rss_items)
            for el in rss_items:
                raw_title = (el.findtext("title") or "").strip()
                if ":" in raw_title:
                    comp_part, role_part = raw_title.split(":", 1)
                else:
                    comp_part, role_part = "We Work Remotely", raw_title
                region_txt = el.findtext("region") or "Remote"
                cat_txt = el.findtext("category") or ""
                item = normalize_job(
                    title=role_part.strip(),
                    company=comp_part.strip(),
                    url=el.findtext("link") or "",
                    location=region_txt,
                    published_raw=el.findtext("pubDate"),
                    raw_html=el.findtext("description") or "",
                    source="We Work Remotely",
                    department=cat_txt,
                    is_remote_flag=True,
                )
                if item:
                    matched.append(item)
            return (
                {"name": name, "type": src_type, "status": "ok", "fetchedCount": fetched_count, "matchedCount": len(matched), "error": None},
                matched,
            )

        payload = fetch_json(url)

        if src_type == "remoteok":
            raw_jobs = [x for x in (payload if isinstance(payload, list) else []) if isinstance(x, dict) and x.get("position")]
            fetched_count = len(raw_jobs)
            for j in raw_jobs:
                min_s = j.get("salary_min")
                max_s = j.get("salary_max")
                sal = f"USD {min_s:,}–{max_s:,}" if min_s and max_s else ""
                item = normalize_job(
                    title=j.get("position", ""),
                    company=j.get("company", ""),
                    url=j.get("apply_url") or j.get("url", ""),
                    location=j.get("location") or "Remote",
                    published_raw=j.get("date") or j.get("epoch"),
                    raw_html=j.get("description", ""),
                    source="RemoteOK",
                    raw_tags=j.get("tags") or [],
                    salary=sal,
                    is_remote_flag=True,
                )
                if item:
                    matched.append(item)

        elif src_type == "remotive":
            raw_jobs = payload.get("jobs", [])
            fetched_count = len(raw_jobs)
            for j in raw_jobs:
                item = normalize_job(
                    title=j.get("title", ""),
                    company=j.get("company_name", ""),
                    url=j.get("url", ""),
                    location=j.get("candidate_required_location", "Remote"),
                    published_raw=j.get("publication_date"),
                    raw_html=j.get("description", ""),
                    source="Remotive",
                    department=j.get("category", ""),
                    raw_tags=j.get("tags") or [],
                    salary=j.get("salary", "") or "",
                    is_remote_flag=True,
                )
                if item:
                    matched.append(item)

        elif src_type == "arbeitnow":
            raw_jobs = payload.get("data", [])
            fetched_count = len(raw_jobs)
            for j in raw_jobs:
                item = normalize_job(
                    title=j.get("title", ""),
                    company=j.get("company_name", ""),
                    url=j.get("url", ""),
                    location=j.get("location", ""),
                    published_raw=j.get("created_at"),
                    raw_html=j.get("description", ""),
                    source=name,
                    raw_tags=j.get("tags") or [],
                    is_remote_flag=bool(j.get("remote")),
                )
                if item:
                    matched.append(item)

        elif src_type == "himalayas":
            raw_jobs = payload.get("jobs", [])
            fetched_count = len(raw_jobs)
            for j in raw_jobs:
                locs = j.get("locationRestrictions") or []
                loc_str = ", ".join(str(x) for x in locs[:3]) if locs else "Remote"
                min_s = j.get("minSalary")
                max_s = j.get("maxSalary")
                curr = j.get("currency") or "USD"
                sal = f"{curr} {min_s:,}–{max_s:,}" if min_s and max_s else ""
                item = normalize_job(
                    title=j.get("title", ""),
                    company=j.get("companyName", ""),
                    url=j.get("applicationLink") or j.get("guid", ""),
                    location=loc_str,
                    published_raw=j.get("pubDate"),
                    raw_html=j.get("description") or j.get("excerpt", ""),
                    source="Himalayas",
                    raw_tags=j.get("categories") or [],
                    salary=sal,
                    is_remote_flag=True,
                )
                if item:
                    matched.append(item)

        elif src_type == "jobicy":
            raw_jobs = payload.get("jobs", [])
            fetched_count = len(raw_jobs)
            for j in raw_jobs:
                min_s = j.get("annualSalaryMin")
                max_s = j.get("annualSalaryMax")
                curr = j.get("salaryCurrency") or "USD"
                sal = f"{curr} {min_s}–{max_s}" if min_s and max_s else ""
                item = normalize_job(
                    title=j.get("jobTitle", ""),
                    company=j.get("companyName", ""),
                    url=j.get("url", ""),
                    location=j.get("jobGeo", "Remote"),
                    published_raw=j.get("pubDate"),
                    raw_html=j.get("jobDescription") or j.get("jobExcerpt", ""),
                    source="Jobicy",
                    raw_tags=(j.get("jobIndustry") or []) + (j.get("jobType") or []),
                    salary=sal,
                    is_remote_flag=True,
                )
                if item:
                    matched.append(item)

        return (
            {"name": name, "type": src_type, "status": "ok", "fetchedCount": fetched_count, "matchedCount": len(matched), "error": None},
            matched,
        )
    except Exception as exc:
        return (
            {"name": name, "type": src_type, "status": "error", "fetchedCount": 0, "matchedCount": 0, "error": str(exc)[:160]},
            [],
        )


def build_briefing(jobs: list[dict[str, Any]]) -> dict[str, Any]:
    counts_by_track = {"ai-security": 0, "soc": 0, "edr": 0, "others": 0}
    counts_by_region = {"India": 0, "Dubai / UAE": 0, "Europe": 0, "Outside / Global": 0}
    counts_by_scope = {"India": 0, "Outside India": 0}
    role_counter: Counter[str] = Counter()
    skill_counter: Counter[str] = Counter()
    company_counter: Counter[str] = Counter()
    sources: set[str] = set()
    remote_count = 0

    for j in jobs:
        tr = j.get("track", "others")
        counts_by_track[tr if tr in counts_by_track else "others"] += 1
        regs = j.get("regions") or ["Outside / Global"]
        for reg in regs:
            if reg in counts_by_region:
                counts_by_region[reg] += 1
        scs = j.get("scopes") or classify_scopes(j.get("location", ""), j.get("title", ""), regs)
        for sc in scs:
            if sc in counts_by_scope:
                counts_by_scope[sc] += 1
        if j.get("workMode") == "Remote":
            remote_count += 1
        role_counter[j.get("roleType", "Cybersecurity Engineer")] += 1
        company_counter[j.get("company", "Unknown")] += 1
        sources.add(j.get("source", "Unknown"))
        for sk in j.get("skills", []):
            skill_counter[sk] += 1

    return {
        "totalJobs": len(jobs),
        "remoteCount": remote_count,
        "countsByTrack": counts_by_track,
        "countsByRegion": counts_by_region,
        "countsByScope": counts_by_scope,
        "topRoles": [[r, c] for r, c in role_counter.most_common(12)],
        "topSkills": [[s, c] for s, c in skill_counter.most_common(12)],
        "topCompanies": [[co, c] for co, c in company_counter.most_common(8)],
        "sources": sorted(sources),
    }


def write_sample_jobs() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    today = datetime.now(timezone.utc).date()
    d0 = today.strftime("%Y-%m-%d")
    d1 = (today - timedelta(days=1)).strftime("%Y-%m-%d")

    sample_defs = [
        (d0, "Senior AI Security Engineer", "Anthropic", "Bengaluru, India / Remote", "<ul><li>Evaluate LLM agent tool-use sandboxes against prompt injection and data exfiltration.</li><li>Build automated red-team harnesses for frontier models.</li><li>Experience with Python and AI safety evaluations required.</li></ul>", "AI Security"),
        (d0, "SOC Analyst (Tier 2) — Threat Detection & Triage", "Careem", "Dubai, UAE", "<ul><li>Monitor 24x7 SIEM and MDR alerts, investigate suspicious PowerShell and credential access.</li><li>Author KQL and Sigma detections mapped to MITRE ATT&CK.</li><li>2+ years experience in SOC triage or DFIR, CISSP or GCIH preferred.</li></ul>", "Security Operations"),
        (d0, "Staff EDR / Endpoint Security Engineer", "Elastic", "London, Europe / Remote", "<ul><li>Design kernel-level Linux and Windows telemetry sensors for EDR/XDR agents.</li><li>Optimize behavioral detection rules for ransomware and process hollowing.</li><li>Strong background in C++, Rust, eBPF, and Windows internals.</li></ul>", "Endpoint Engineering"),
        (d1, "Lead Cloud & Kubernetes Security Engineer", "Wiz", "New York, USA / Remote", "<ul><li>Harden multi-cloud AWS, GCP, and Kubernetes workloads via Terraform guardrails.</li><li>Lead threat modeling and vulnerability management across microservices.</li></ul>", "Cloud Security"),
    ]

    by_date: dict[str, list[dict[str, Any]]] = {}
    for day_str, title, company, loc, raw_html, dept in sample_defs:
        item = normalize_job(
            title=title,
            company=company,
            url=f"https://example.org/jobs/{day_str}/{make_id(title + company)}",
            location=loc,
            published_raw=f"{day_str}T12:00:00+00:00",
            raw_html=raw_html,
            source=f"{company} Careers (Sample)",
            department=dept,
        )
        if item:
            by_date.setdefault(day_str, []).append(item)

    now_iso = datetime.now(timezone.utc).isoformat()
    dates_index = []
    all_recent: list[dict[str, Any]] = []
    for day_str in sorted(by_date.keys(), reverse=True):
        jobs = by_date[day_str]
        all_recent.extend(jobs)
        briefing = build_briefing(jobs)
        (OUT_DIR / f"{day_str}.json").write_text(
            json.dumps({"date": day_str, "updatedAt": now_iso, "briefing": briefing, "jobs": jobs}, indent=2),
            encoding="utf-8",
        )
        dates_index.append({"date": day_str, "count": briefing["totalJobs"], "counts": briefing["countsByTrack"]})

    (OUT_DIR / "recent.json").write_text(
        json.dumps({"date": "recent", "updatedAt": now_iso, "briefing": build_briefing(all_recent), "jobs": all_recent}, indent=2),
        encoding="utf-8",
    )
    (OUT_DIR / "dates.json").write_text(json.dumps(dates_index, indent=2), encoding="utf-8")
    (OUT_DIR / "health.json").write_text(
        json.dumps({"updatedAt": now_iso, "mode": "sample", "sources": []}, indent=2),
        encoding="utf-8",
    )
    print(f"[SAMPLE] Wrote {len(dates_index)} job date files to {OUT_DIR}")


def run_ingest() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cfg = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))

    by_date: dict[str, dict[str, dict[str, Any]]] = {}
    seen_company_title: set[tuple[str, str]] = set()
    for existing_file in OUT_DIR.glob("20??-??-??.json"):
        try:
            payload = json.loads(existing_file.read_text(encoding="utf-8"))
            bucket = {}
            for job in payload.get("jobs", []):
                if "id" in job:
                    upgraded = backfill_job_schema(job)
                    bucket[upgraded["id"]] = upgraded
                    seen_company_title.add((upgraded.get("company", "").lower(), upgraded.get("title", "").lower()))
            by_date[existing_file.stem] = bucket
        except Exception:
            pass

    health_reports: list[dict[str, Any]] = []
    fetched_jobs: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = (
            [pool.submit(fetch_greenhouse, gh) for gh in cfg.get("greenhouse", [])]
            + [pool.submit(fetch_ashby, ab) for ab in cfg.get("ashby", [])]
            + [pool.submit(fetch_lever, lv) for lv in cfg.get("lever", [])]
            + [pool.submit(fetch_smartrecruiters, sr) for sr in cfg.get("smartrecruiters", [])]
            + [pool.submit(fetch_api_source, api) for api in cfg.get("apis", [])]
        )
        for fut in as_completed(futures):
            report, jobs = fut.result()
            health_reports.append(report)
            fetched_jobs.extend(jobs)
            tag = "OK" if report["status"] == "ok" else "ERR"
            print(
                f"[{tag}] {report['name']} ({report['type']}): "
                f"{report['matchedCount']} security jobs (from {report['fetchedCount']} scanned)"
                + (f" — {report['error']}" if report["error"] else "")
            )

    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=MAX_AGE_DAYS)
    for job in fetched_jobs:
        dt = parse_timestamp(job["publishedAt"])
        if dt < cutoff_dt:
            continue
        day_str = dt.strftime("%Y-%m-%d")
        bucket = by_date.setdefault(day_str, {})
        ct_key = (job["company"].lower(), job["title"].lower())
        if job["id"] in bucket:
            bucket[job["id"]] = job
            continue
        if ct_key in seen_company_title:
            continue
        seen_company_title.add(ct_key)
        bucket[job["id"]] = job

    now_iso = datetime.now(timezone.utc).isoformat()
    dates_index: list[dict[str, Any]] = []
    all_recent_jobs: list[dict[str, Any]] = []

    for day_str in sorted(by_date.keys(), reverse=True):
        jobs = sorted(
            by_date[day_str].values(),
            key=lambda x: (x.get("publishedAt", ""), x.get("company", "")),
            reverse=True,
        )
        if not jobs:
            continue
        all_recent_jobs.extend(jobs)
        briefing = build_briefing(jobs)
        day_payload = {
            "date": day_str,
            "updatedAt": now_iso,
            "briefing": briefing,
            "jobs": jobs,
        }
        (OUT_DIR / f"{day_str}.json").write_text(
            json.dumps(day_payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        dates_index.append(
            {
                "date": day_str,
                "count": briefing["totalJobs"],
                "counts": briefing["countsByTrack"],
            }
        )

    # Combined recent.json across all recent dates (capped at 800)
    recent_slice = sorted(all_recent_jobs, key=lambda x: x.get("publishedAt", ""), reverse=True)[:800]
    recent_briefing = build_briefing(recent_slice)
    (OUT_DIR / "recent.json").write_text(
        json.dumps(
            {
                "date": "recent",
                "updatedAt": now_iso,
                "briefing": recent_briefing,
                "jobs": recent_slice,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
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
                "sources": sorted(health_reports, key=lambda r: r["name"]),
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    ok_sources = sum(1 for r in health_reports if r["status"] == "ok")
    print(
        f"Summary: {ok_sources}/{len(health_reports)} portals OK | {len(dates_index)} dates | "
        f"{recent_briefing['totalJobs']} recent jobs | "
        f"Tracks(AI:{recent_briefing['countsByTrack']['ai-security']}, SOC:{recent_briefing['countsByTrack']['soc']}, "
        f"EDR:{recent_briefing['countsByTrack']['edr']}, Others:{recent_briefing['countsByTrack']['others']}) | "
        f"Scopes(India:{recent_briefing['countsByScope']['India']}, Outside:{recent_briefing['countsByScope']['Outside India']}) | "
        f"Regions(India:{recent_briefing['countsByRegion']['India']}, UAE:{recent_briefing['countsByRegion']['Dubai / UAE']}, "
        f"EU:{recent_briefing['countsByRegion']['Europe']}, Global:{recent_briefing['countsByRegion']['Outside / Global']})"
    )
    return 0 if ok_sources > 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberDaily jobs ingestion pipeline")
    parser.add_argument("--sample", action="store_true", help="Generate offline sample job datasets")
    args = parser.parse_args()
    if args.sample:
        write_sample_jobs()
        return 0
    return run_ingest()


if __name__ == "__main__":
    raise SystemExit(main())
