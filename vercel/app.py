"""Small stateless Verdicom deployment for Vercel's free Python runtime."""
import base64
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from flask import Flask, render_template, request

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(32).hex())
VT_API_KEY = os.environ.get("VT_API_KEY", "")
_cache = {}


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


def telegram():
    def fetch():
        response = requests.get("https://t.me/s/CyberSecurityIL", timeout=3)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        items = []
        for post in soup.select(".tgme_widget_message"):
            body = post.select_one(".tgme_widget_message_text")
            date = post.select_one(".tgme_widget_message_date")
            if body:
                items.append({
                    "title": body.get_text(" ", strip=True)[:260],
                    "link": date.get("href") if date else "https://t.me/s/CyberSecurityIL",
                })
        return items
    try:
        return cached("telegram", 900, fetch)
    except requests.RequestException:
        return []


def evaluate(query, vt, cyber_news, posts):
    _, _, host = parse_indicator(query)
    terms = [query.lower()]
    if host:
        terms.append(host)

    def matches(items):
        found = []
        for item in items:
            text = (item["title"] + " " + item["link"]).lower()
            matching = [term for term in terms if len(term) >= 4 and term in text]
            if matching:
                found.append({**item, "matched_terms": matching[:2]})
        return found[:3]

    news_matches, telegram_matches = matches(cyber_news), matches(posts)
    context = {"news": news_matches, "telegram": telegram_matches}
    vt = vt or {"malicious": 0, "suspicious": 0, "community_score": 0}
    score = min(70, vt["malicious"] * 9 + vt["suspicious"] * 4 + max(0, -vt["community_score"]) * 2)
    score = min(100, score + min(45, len(news_matches) * 40) + min(50, len(telegram_matches) * 45))
    reason = None
    if host and not host.endswith(".gov.il"):
        labels = set(re.split(r"[.-]", host))
        if len(labels & {"rashut", "misim", "tax", "gov", "government", "bituach", "leumi", "police", "mishrad"}) >= 2:
            score = max(score, 65)
            reason = "סימני התחזות לגוף ממשלתי: שם הדומיין כולל מונחים רשמיים אך אינו דומיין ממשלתי."
    tone = "danger" if score >= 70 else "warning" if score >= 35 else "safe"
    label = "High risk" if score >= 70 else "Needs review" if score >= 35 else "Low signal"
    return vt, context, {"score": score, "tone": tone, "label": label, "reason": reason}


@app.get("/")
def home():
    return render_template("index.html", query="", result=None, vt=None, overall_risk=None, recent_history=[])


@app.post("/lookup")
def lookup():
    query = (request.form.get("query") or "").strip()[:2048]
    if not query:
        return render_template("index.html", query="", result="נא להזין כתובת לבדיקה", vt=None, overall_risk=None, recent_history=[])
    with ThreadPoolExecutor(max_workers=3) as pool:
        vt_job = pool.submit(vt_lookup, query)
        news_job = pool.submit(news)
        telegram_job = pool.submit(telegram)
        vt, error = vt_job.result()
        vt, context, risk = evaluate(query, vt, news_job.result(), telegram_job.result())
    if error and not risk["reason"] and not context["news"] and not context["telegram"]:
        risk.update(label="Inconclusive", tone="warning", reason="אין מספיק מידע לקבוע שהכתובת בסיכון נמוך.")
    vt["error"] = error
    return render_template("index.html", query=query, result=None, vt=vt, context=context,
                           overall_risk=risk, recent_history=[])
