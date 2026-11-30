"""Small stateless Verdicom deployment for Vercel's free Python runtime."""
import base64
import gzip
import os
import re
import shutil
import sqlite3
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from xml.etree import ElementTree

import requests
from bs4 import BeautifulSoup
from flask import Flask, render_template, request

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(32).hex())
VT_API_KEY = os.environ.get("VT_API_KEY", "")
_cache = {}
DB_PATH = Path(__file__).parent / "data" / "threats.sqlite3"
DB_ARCHIVE = Path(__file__).parent / "data" / "threats.sqlite3.gz"
_extracted_db = None


def database_path():
    global _extracted_db
    if DB_PATH.exists():
        return DB_PATH
    if _extracted_db and _extracted_db.exists():
        return _extracted_db
    if not DB_ARCHIVE.exists():
        return None
    archive_stat = DB_ARCHIVE.stat()
    target = Path(tempfile.gettempdir()) / f"verdicom-{archive_stat.st_size}-{archive_stat.st_mtime_ns}.sqlite3"
    if not target.exists():
        temporary = target.with_suffix(f".{os.getpid()}.tmp")
        with gzip.open(DB_ARCHIVE, "rb") as source, temporary.open("wb") as output:
            shutil.copyfileobj(source, output)
        os.replace(temporary, target)
    _extracted_db = target
    return target


def cached(key, ttl, fetch):
    entry = _cache.get(key)
    if entry and time.time() - entry[0] < ttl:
        return entry[1]
    value = fetch()
    _cache[key] = (time.time(), value)
    return value


def parse_indicator(query):
    query = query.strip()
    parsed = urlparse(query if "://" in query else "//" + query)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    if re.fullmatch(r"[a-fA-F0-9]{32,128}", query):
        return "file", query, host
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", query):
        return "ip_addresses", query, host
    if query.startswith(("https://", "http://")):
        return "urls", base64.urlsafe_b64encode(query.encode()).decode().rstrip("="), host
    if host and re.fullmatch(r"[a-z0-9.-]+", host):
        return "domains", host, host
    return None, None, host


def vt_lookup(query):
    kind, identifier, host = parse_indicator(query)
    if not kind:
        return None, "כתובת לא תקינה"
    if not VT_API_KEY:
        return None, "מפתח VirusTotal חסר"

    def fetch():
        response = requests.get(
            f"https://www.virustotal.com/api/v3/{kind}/{identifier}",
            headers={"x-apikey": VT_API_KEY},
            timeout=7,
        )
        if response.status_code == 404 and kind == "urls" and host:
            response = requests.get(
                f"https://www.virustotal.com/api/v3/domains/{host}",
                headers={"x-apikey": VT_API_KEY},
                timeout=4,
            )
        response.raise_for_status()
        attrs = response.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        votes = attrs.get("total_votes", {})
        return {
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "community_score": int(votes.get("harmless", 0)) - int(votes.get("malicious", 0)),
        }

    try:
        return cached(("vt", query), 3600, fetch), None
    except requests.RequestException:
        return None, "לא ניתן לקבל תשובה מ־VirusTotal כרגע"


def rdap_lookup(query):
    kind, _, host = parse_indicator(query)
    if kind not in ("urls", "domains") or not host or "." not in host:
        return None

    def fetch():
        bootstrap = cached("rdap_bootstrap", 86400, lambda: requests.get(
            "https://data.iana.org/rdap/dns.json", timeout=3).json())
        labels = host.split(".")
        base_url = None
        for suffixes, servers in bootstrap.get("services", []):
            if any(host == suffix or host.endswith("." + suffix) for suffix in suffixes):
                candidates = [url for url in servers if url.startswith("https://")]
                if candidates:
                    base_url = candidates[0]
                    break
        if not base_url:
            return None

        for offset in range(min(len(labels) - 1, 4)):
            domain = ".".join(labels[offset:])
            url = base_url.rstrip("/") + "/domain/" + domain
            response = requests.get(url, headers={"Accept": "application/rdap+json"}, timeout=4)
            if response.status_code in (400, 404):
                continue
            response.raise_for_status()
            data = response.json()
            events = {event.get("eventAction"): event.get("eventDate")
                      for event in data.get("events", []) if event.get("eventDate")}

            def date_of(name):
                value = events.get(name)
                if not value:
                    return None
                try:
                    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
                except ValueError:
                    return None

            registered, expires = date_of("registration"), date_of("expiration")
            age_days = (datetime.now(timezone.utc) - registered).days if registered else None
            points = 0
            if age_days is not None and age_days >= 0:
                points = 25 if age_days < 7 else 15 if age_days < 30 else 7 if age_days < 90 else 0
            return {"domain": data.get("ldhName", domain).lower(),
                    "registered": registered.date().isoformat() if registered else None,
                    "expires": expires.date().isoformat() if expires else None,
                    "age_days": age_days if age_days is not None and age_days >= 0 else None,
                    "points": points, "url": url}
        return None

    try:
        return cached(("rdap", host), 21600, fetch)
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return None


def database_lookup(query):
    kind, _, host = parse_indicator(query)
    if not host or kind not in ("urls", "domains"):
        return []
    url = query.lower().rstrip("/") if kind == "urls" else ""
    try:
        path = database_path()
        if not path:
            return []
        with sqlite3.connect(path) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""SELECT kind, value, source, source_url, scope, last_seen
                FROM indicators WHERE (kind='host' AND value=?) OR (kind='url' AND value=?)
                ORDER BY CASE scope WHEN 'israel' THEN 0 ELSE 1 END LIMIT 5""",
                (host, url)).fetchall()
        return [dict(row) for row in rows]
    except (sqlite3.Error, OSError, EOFError):
        return []


def news():
    def fetch():
        response = requests.get("https://thehackernews.com/", timeout=3)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        items = []
        for title in soup.select("h3.home-title")[:20]:
            anchor = title.find_parent("a")
            if anchor and anchor.get("href"):
                items.append({"title": title.get_text(" ", strip=True), "link": anchor["href"]})
        return items
    try:
        return cached("news", 600, fetch)
    except requests.RequestException:
        return []


def erez_feed():
    def fetch():
        response = requests.get("https://cybersecurityil.co.il/rss.xml", timeout=4)
        response.raise_for_status()
        root = ElementTree.fromstring(response.content)
        items = []
        for post in root.findall("./channel/item")[:100]:
            title = post.findtext("title")
            link = post.findtext("link")
            description = post.findtext("description")
            if title and link:
                body = BeautifulSoup(description or "", "html.parser")
                items.append({"title": title.strip()[:240],
                              "body": body.get_text(" ", strip=True)[:5000],
                              "link": link.strip(), "source": "חדשות סייבר — ארז דסה"})
        return items
    try:
        return cached("erez_feed", 900, fetch)
    except (requests.RequestException, ElementTree.ParseError):
        return []


def telegram_channel(channel, pages=6):
    def fetch():
        items, seen, before = [], set(), None
        for _ in range(pages):
            url = f"https://t.me/s/{channel}" + (f"?before={before}" if before else "")
            try:
                response = requests.get(url, timeout=3)
                response.raise_for_status()
            except requests.RequestException:
                break
            soup = BeautifulSoup(response.text, "html.parser")
            posts = soup.select(".tgme_widget_message[data-post]")
            ids = []
            for post in posts:
                raw_id = post.get("data-post", "").split("/")[-1]
                if not raw_id.isdigit():
                    continue
                ids.append(int(raw_id))
                if raw_id in seen:
                    continue
                seen.add(raw_id)
                body = post.select_one(".tgme_widget_message_text")
                if body:
                    text = body.get_text(" ", strip=True)
                    items.append({"title": text[:180], "body": text[:5000],
                                  "link": f"https://t.me/{channel}/{raw_id}",
                                  "source": "מערך הסייבר הלאומי" if channel == "Israel_Cyber" else "חדשות סייבר — ארז דסה"})
            if not ids or before == min(ids):
                break
            before = min(ids)
        return items
    try:
        return cached(("telegram", channel), 900, fetch)
    except (requests.RequestException, ValueError):
        return []


def national_publications():
    def fetch():
        url = "https://portal.cyber.gov.il/api/public/publications"
        items = []
        for page in (0, 1):
            try:
                response = requests.post(url, json={"page": page, "pageSize": 50}, timeout=4)
                response.raise_for_status()
                data = response.json()
            except (requests.RequestException, ValueError):
                break
            for post in data.get("result", []):
                alert_id = post.get("alertId", "")
                if not re.fullmatch(r"[A-Za-z0-9-]{4,50}", alert_id):
                    continue
                items.append({"title": str(post.get("title") or "")[:240],
                              "body": str(post.get("summary") or post.get("content") or "")[:7000],
                              "link": f"https://portal.cyber.gov.il/publications/{alert_id}",
                              "source": "מערך הסייבר הלאומי"})
            if len(items) >= data.get("total", 0):
                break
        return items
    return cached("national_publications", 900, fetch)


def normalized_iocs(text):
    """Restore common defanged indicators without changing ordinary prose."""
    text = text.lower().replace("[.]", ".").replace("(.)", ".")
    text = text.replace("[:]", ":").replace("hxxps://", "https://").replace("hxxp://", "http://")
    return text


def evaluate(query, vt, cyber_news, erez_items, national_items, rdap=None, database_items=None):
    kind, _, host = parse_indicator(query)
    indicator = query.lower() if kind == "file" else host
    if not indicator:
        indicator = query.lower()

    def matches(items):
        found = []
        for item in items:
            raw = item["title"] + " " + item.get("body", "")
            text = normalized_iocs(raw)
            pattern = r"(?<![a-z0-9.\-])" + re.escape(indicator) + r"(?![a-z0-9.\-])"
            hit = re.search(pattern, text) if len(indicator) >= 4 else None
            if not hit:
                continue
            if kind == "file":
                direct = True
            else:
                defanged = re.escape(indicator).replace(r"\.", r"(?:\.|\[\.\]|\(\.\))")
                raw_hit = re.search(r"(?<![a-z0-9.\-])" + defanged + r"(?![a-z0-9.\-])", raw, re.IGNORECASE)
                direct = bool(raw_hit and re.search(r"\[\.\]|\(\.\)", raw_hit.group()))
                snippet = text[max(0, hit.start() - 100):hit.end() + 100]
                marked = bool(re.search(r"אינדיקטור|מזהים|קישור זדוני|כתובת זדונית|malicious (?:url|domain)|ioc", snippet))
                direct = direct or marked
                if indicator.endswith((".gov.il", ".cyber.gov.il")):
                    direct = False
            if direct:
                found.append({**item, "matched_terms": [indicator]})
        return found[:5]

    news_matches = matches(cyber_news)
    erez_matches = matches(erez_items)
    national_matches = matches(national_items)
    database_items = database_items or []
    context = {"news": news_matches, "erez": erez_matches, "national": national_matches,
               "database": database_items,
               "checked": {"news": len(cyber_news), "erez": len(erez_items), "national": len(national_items)}}
    vt = vt or {"malicious": 0, "suspicious": 0, "community_score": 0}
    score = min(70, vt["malicious"] * 9 + vt["suspicious"] * 4 + max(0, -vt["community_score"]) * 2)
    reason = None
    if host and not host.endswith(".gov.il"):
        labels = set(re.split(r"[.-]", host))
        if len(labels & {"rashut", "misim", "tax", "gov", "government", "bituach", "leumi", "police", "mishrad"}) >= 2:
            score = max(score, 65)
            reason = "סימני התחזות לגוף ממשלתי: שם הדומיין כולל מונחים רשמיים אך אינו דומיין ממשלתי."
    live_points = (25 if news_matches else 0) + (65 if erez_matches else 0) + (75 if national_matches else 0)
    database_points = max((70 if item["scope"] == "israel" else 35 for item in database_items), default=0)
    score = min(100, score + (rdap["points"] if rdap else 0) + max(live_points, database_points))
    tone = "danger" if score >= 70 else "warning" if score > 0 else "safe"
    label = "High risk" if score >= 70 else "Needs review" if score > 0 else "Low signal"
    return vt, context, {"score": score, "tone": tone, "label": label, "reason": reason, "rdap": rdap}


@app.get("/")
def home():
    return render_template("index.html", query="", result=None, vt=None, overall_risk=None, recent_history=[])


@app.post("/lookup")
def lookup():
    query = (request.form.get("query") or "").strip()[:2048]
    if not query:
        return render_template("index.html", query="", result="נא להזין כתובת לבדיקה", vt=None, overall_risk=None, recent_history=[])
    with ThreadPoolExecutor(max_workers=7) as pool:
        vt_job = pool.submit(vt_lookup, query)
        rdap_job = pool.submit(rdap_lookup, query)
        database_items = database_lookup(query)
        news_job = pool.submit(news)
        erez_job = pool.submit(erez_feed)
        erez_telegram_job = pool.submit(telegram_channel, "CyberSecurityIL")
        national_job = pool.submit(telegram_channel, "Israel_Cyber")
        national_publications_job = pool.submit(national_publications)
        vt, error = vt_job.result()
        erez_items = {item["link"].rsplit("/", 1)[-1]: item for item in erez_telegram_job.result()}
        erez_items.update({item["link"].rsplit("/", 1)[-1]: item for item in erez_job.result()})
        national_items = national_job.result() + national_publications_job.result()
        vt, context, risk = evaluate(query, vt, news_job.result(), list(erez_items.values()),
                                     national_items, rdap_job.result(), database_items)
    if error and risk["score"] == 0:
        risk.update(label="Inconclusive", tone="warning", reason="אין מספיק מידע לקבוע שהכתובת בסיכון נמוך.")
    vt["error"] = error
    return render_template("index.html", query=query, result=None, vt=vt, context=context,
                           overall_risk=risk, recent_history=[])
