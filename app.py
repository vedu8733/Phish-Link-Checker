import os
import re
import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from flask import Flask, request, jsonify
from bs4 import BeautifulSoup
import tldextract
import requests
from dotenv import load_dotenv

# WHOIS: the 'whois' package is also known as python-whois on PyPI (install name: whois)
import whois  # type: ignore

# ------------------------------------------------------------
# phish-link-checker
# A tiny Flask service that extracts URLs/IPs, checks VirusTotal + WHOIS,
# applies simple scoring, and returns a labeled JSON result.
# Python 3.10+
# ------------------------------------------------------------

load_dotenv()  # Load .env if present

app = Flask(__name__)

VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()

# In-memory VT cache for process lifetime
vt_cache: Dict[str, Dict[str, Any]] = {}

# Suspicious TLDs per requirement
SUSPICIOUS_TLDS = {".xyz", ".club", ".info", ".top", ".pw"}

# Regexes for extraction
URL_REGEX = re.compile(r"https?://[^\s<>()\"']+", re.IGNORECASE)
DOMAIN_REGEX = re.compile(
    r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE
)
IPV4_REGEX = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


def strip_html_if_needed(text: str) -> str:
    if "<html" in text.lower() or "<body" in text.lower() or "</" in text.lower():
        soup = BeautifulSoup(text, "html.parser")
        return soup.get_text(separator=" ")
    return text


def extract_items(raw_text: str) -> Dict[str, List[str]]:
    text = strip_html_if_needed(raw_text)

    urls = URL_REGEX.findall(text)
    # Extract bare domains (avoid duplicates already present inside URLs)
    domains = DOMAIN_REGEX.findall(text)
    urls_domains = set(urls)

    # Filter domains to keep only registered domains using tldextract
    bare_domains = []
    for d in domains:
        # Skip if domain string is already included in any URL string
        if any(d in u for u in urls_domains):
            continue
        ext = tldextract.extract(d)
        if ext.registered_domain:
            bare_domains.append(ext.registered_domain)

    # De-duplicate while preserving order
    seen: set[str] = set()
    dedup_urls: List[str] = []
    for u in urls:
        if u not in seen:
            dedup_urls.append(u)
            seen.add(u)

    dedup_domains: List[str] = []
    seen.clear()
    for d in bare_domains:
        if d not in seen:
            dedup_domains.append(d)
            seen.add(d)

    ips = IPV4_REGEX.findall(text)
    dedup_ips: List[str] = []
    seen.clear()
    for ip in ips:
        if ip not in seen:
            dedup_ips.append(ip)
            seen.add(ip)

    # Limit to first 5
    dedup_urls = dedup_urls[:5]
    dedup_domains = dedup_domains[:5]
    dedup_ips = dedup_ips[:5]

    print(f"[extract] URLs: {dedup_urls}")
    print(f"[extract] Domains: {dedup_domains}")
    print(f"[extract] IPs: {dedup_ips}")

    return {"urls": dedup_urls, "domains": dedup_domains, "ips": dedup_ips}


def vt_headers() -> Dict[str, str]:
    return {"x-apikey": VT_API_KEY}


def vt_cache_get(key: str) -> Optional[Dict[str, Any]]:
    return vt_cache.get(key)


def vt_cache_set(key: str, value: Dict[str, Any]) -> None:
    vt_cache[key] = value


def vt_lookup_ip(ip: str) -> str:
    key = f"ip:{ip}"
    cached = vt_cache.get(key)
    if cached is not None:
        print(f"[vt] cache HIT for {key}")
        return cached.get("summary", "no data")
    print(f"[vt] cache MISS for {key}")

    if not VT_API_KEY:
        vt_summary = "no data"
        vt_cache_set(key, {"summary": vt_summary})
        return vt_summary

    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers=vt_headers(),
            timeout=10,
        )
        if resp.status_code == 429:
            vt_summary = "error: rate_limited"
        elif resp.status_code != 200:
            vt_summary = f"error: http_{resp.status_code}"
        else:
            data = resp.json()
            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            positives = int(stats.get("malicious", 0))
            vt_summary = f"{positives} positives" if positives > 0 else "0 positives"
    except requests.RequestException as e:
        vt_summary = f"error: {type(e).__name__}"

    vt_cache_set(key, {"summary": vt_summary})
    return vt_summary


def vt_lookup_url(url: str) -> str:
    key = f"url:{url}"
    cached = vt_cache.get(key)
    if cached is not None:
        print(f"[vt] cache HIT for {key}")
        return cached.get("summary", "no data")
    print(f"[vt] cache MISS for {key}")

    if not VT_API_KEY:
        vt_summary = "no data"
        vt_cache_set(key, {"summary": vt_summary})
        return vt_summary

    try:
        # Submit URL for analysis
        resp = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=vt_headers(),
            data={"url": url},
            timeout=10,
        )
        if resp.status_code == 429:
            vt_summary = "error: rate_limited"
            vt_cache_set(key, {"summary": vt_summary})
            return vt_summary
        if resp.status_code != 200:
            vt_summary = f"error: http_{resp.status_code}"
            vt_cache_set(key, {"summary": vt_summary})
            return vt_summary

        analysis_id = resp.json().get("data", {}).get("id")
        if not analysis_id:
            vt_summary = "no data"
            vt_cache_set(key, {"summary": vt_summary})
            return vt_summary

        # Fetch analysis result (single attempt; we avoid long polling for demo safety)
        time.sleep(0.4)  # small delay to reduce 429s
        result = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=vt_headers(),
            timeout=10,
        )
        if result.status_code == 429:
            vt_summary = "error: rate_limited"
        elif result.status_code != 200:
            vt_summary = f"error: http_{result.status_code}"
        else:
            rj = result.json()
            stats = (
                rj.get("data", {})
                .get("attributes", {})
                .get("stats", {})
            )
            positives = int(stats.get("malicious", 0))
            vt_summary = f"{positives} positives" if positives > 0 else "0 positives"

    except requests.RequestException as e:
        vt_summary = f"error: {type(e).__name__}"

    vt_cache_set(key, {"summary": vt_summary})
    return vt_summary


def whois_for_domain(registered_domain: str) -> Tuple[Optional[int], str]:
    try:
        record = whois.whois(registered_domain)
        creation = record.creation_date
        # creation_date may be list or single datetime
        if isinstance(creation, list):
            creation = next((c for c in creation if isinstance(c, datetime)), None)
        if not isinstance(creation, datetime):
            return None, "unknown"

        # Normalize tz
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)

        age_days = (datetime.now(timezone.utc) - creation).days
        registrar = record.registrar or "unknown"
        if isinstance(registrar, list) and registrar:
            registrar = registrar[0]
        registrar_str = str(registrar) if registrar else "unknown"
        return int(age_days), registrar_str
    except Exception:
        return None, "error"


def registered_domain_from_url(url_or_domain: str) -> str:
    ext = tldextract.extract(url_or_domain)
    return ext.registered_domain or ""


def tld_from_domain(registered_domain: str) -> str:
    if "." in registered_domain:
        return "." + registered_domain.split(".")[-1].lower()
    return ""


def compute_score(url_entries: List[Dict[str, Any]]) -> Tuple[int, Dict[str, int]]:
    score = 0
    reasons = {"vt": 0, "young": 0, "tld": 0}

    # +3 if any VT positives > 0
    def vt_positive(summary: str) -> bool:
        try:
            return int(summary.split(" ")[0]) > 0 and "positive" in summary
        except Exception:
            return False

    any_vt_positive = any(
        isinstance(e.get("vt_summary"), str) and vt_positive(e["vt_summary"]) for e in url_entries
    )
    if any_vt_positive:
        score += 3
        reasons["vt"] = 3

    # +2 if any domain age < 30 days
    any_young = any(
        isinstance(e.get("whois_age_days"), int) and e["whois_age_days"] < 30
        for e in url_entries
    )
    if any_young:
        score += 2
        reasons["young"] = 2

    # +1 if any TLD in suspicious set
    any_suspicious_tld = any(
        tld_from_domain(registered_domain_from_url(e.get("url", ""))) in SUSPICIOUS_TLDS
        for e in url_entries
    )
    if any_suspicious_tld:
        score += 1
        reasons["tld"] = 1

    print(f"[score] breakdown -> VT: {reasons['vt']}  Young: {reasons['young']}  TLD: {reasons['tld']}")
    return score, reasons


def label_from_score(score: int) -> str:
    if score >= 4:
        return "MALICIOUS"
    if 2 <= score <= 3:
        return "SUSPICIOUS"
    return "SAFE"


def deterministic_explanation(reasons: Dict[str, int]) -> str:
    # Order: VT positives > WHOIS young age > suspicious TLD
    if reasons.get("vt", 0) > 0:
        return "Virus scan found positives for linked items."
    if reasons.get("young", 0) > 0:
        return "Domain is very new, which is risky."
    if reasons.get("tld", 0) > 0:
        return "Uncommon domain ending increases risk."
    return "No strong risk signals found."


def call_llm_if_available(label: str, url_entries: List[Dict[str, Any]], ip_entries: List[Dict[str, Any]]) -> Optional[str]:
    if not OPENAI_API_KEY:
        return None

    # Prepare concise evidence summaries
    urls_str = ", ".join(e.get("url", "") for e in url_entries) or "none"
    ips_str = ", ".join(e.get("ip", "") for e in ip_entries) or "none"
    vt_sum = []
    for e in url_entries:
        vt_sum.append(e.get("vt_summary", "no data"))
    for e in ip_entries:
        vt_sum.append(e.get("vt_summary", "no data"))
    vt_summary = "; ".join(vt_sum) or "no data"

    whois_summary = []
    for e in url_entries:
        age = e.get("whois_age_days")
        reg = e.get("whois_registrar", "unknown")
        if isinstance(age, int):
            whois_summary.append(f"age {age} days via {reg}")
        elif reg == "error":
            whois_summary.append("whois error")
        else:
            whois_summary.append("age unknown")

    whois_summary_str = "; ".join(whois_summary) or "no data"

    # Exact prompt block (verbatim), placeholders replaced below
    prompt_template = """You are a friendly cybersecurity analyst. Given the following evidence, return exactly two lines:

Line 1: One short label — MALICIOUS, SUSPICIOUS, or SAFE.
Line 2: One simple sentence (<= 18 words) explaining why, pointing to the strongest single reason.

Evidence:
- URLs: {urls}
- IPs: {ips}
- VirusTotal summary: {vt_summary}  # one short phrase per item like "3 positives" or "no data"
- WHOIS summary: {whois_summary}    # one short phrase per domain like "age 5 days" or "age 1200 days"

Keep language non-technical and concise.
"""

    prompt = prompt_template.format(
        urls=urls_str, ips=ips_str, vt_summary=vt_summary, whois_summary=whois_summary_str
    )

    try:
        # OpenAI-compatible Chat Completions without extra dependency
        resp = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {OPENAI_API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": "You are a helpful assistant."},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.2,
                "max_tokens": 80,
            },
            timeout=12,
        )
        if resp.status_code != 200:
            print(f"[llm] http error: {resp.status_code}")
            return None
        data = resp.json()
        content = data["choices"][0]["message"]["content"].strip()
        parts = content.splitlines()
        if len(parts) >= 2:
            # Use the second line (<= 18 words) as explanation
            explanation = parts[1].strip()
            if len(explanation.split()) > 18:
                explanation = " ".join(explanation.split()[:18])
            return explanation
        print("[llm] parse error: not two lines")
        return None
    except Exception as e:
        print(f"[llm] error: {type(e).__name__}")
        return None


@app.route("/check", methods=["POST"])
def check():
    try:
        payload = request.get_json(force=True, silent=False)  # robust parsing
    except Exception:
        # Always return a valid response
        result = {
            "label": "SAFE",
            "score": 0,
            "explanation": "Could not parse request body.",
            "evidence": {"urls": [], "ips": []},
        }
        return jsonify(result)

    text = (payload or {}).get("text", "")
    if not isinstance(text, str) or not text.strip():
        result = {
            "label": "SAFE",
            "score": 0,
            "explanation": "Input text is empty.",
            "evidence": {"urls": [], "ips": []},
        }
        return jsonify(result)

    items = extract_items(text)
    urls = items["urls"]
    domains = items["domains"]
    ips = items["ips"]

    # Build evidence entries
    url_entries: List[Dict[str, Any]] = []
    ip_entries: List[Dict[str, Any]] = []

    # For URLs: VT + WHOIS
    for u in urls:
        vt_summary = vt_lookup_url(u)
        reg_domain = registered_domain_from_url(u)
        age_days, registrar = (None, "unknown")
        if reg_domain:
            age_days, registrar = whois_for_domain(reg_domain)
        url_entries.append(
            {
                "url": u,
                "vt_summary": vt_summary,
                "whois_age_days": age_days,
                "whois_registrar": registrar,
            }
        )

    # For bare domains: add as extra URL entries (WHOIS only, VT "no data")
    for d in domains:
        reg_domain = d
        age_days, registrar = whois_for_domain(reg_domain)
        url_entries.append(
            {
                "url": d,
                "vt_summary": "no data",
                "whois_age_days": age_days,
                "whois_registrar": registrar,
            }
        )
        # Keep overall limit to 5 URL-like entries total
        if len(url_entries) >= 5:
            url_entries = url_entries[:5]
            break

    # IP VT lookups
    for ip in ips[:5]:
        vt_summary = vt_lookup_ip(ip)
        ip_entries.append({"ip": ip, "vt_summary": vt_summary})

    # Scoring
    score, reasons = compute_score(url_entries)
    label = label_from_score(score)

    # Explanation
    explanation: Optional[str] = None
    if OPENAI_API_KEY:
        explanation = call_llm_if_available(label, url_entries, ip_entries)
    if not explanation:
        explanation = deterministic_explanation(reasons)

    # Ensure one sentence <= 18 words
    explanation_words = explanation.split()
    if len(explanation_words) > 18:
        explanation = " ".join(explanation_words[:18])

    result = {
        "label": label,
        "score": score,
        "explanation": explanation,
        "evidence": {
            "urls": url_entries,
            "ips": ip_entries,
        },
    }

    return jsonify(result)


if __name__ == "__main__":
    # For local demo only; in production use a real WSGI server
    port = int(os.getenv("PORT", "5000"))
    print(f"Starting phish-link-checker on http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)


