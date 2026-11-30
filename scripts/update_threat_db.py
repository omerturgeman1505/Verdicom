"""Build the read-only threat snapshot bundled with the Vercel deployment."""
import argparse
import gzip
import json
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "vercel" / "data" / "threats.sqlite3"
ARCHIVE = ROOT / "vercel" / "data" / "threats.sqlite3.gz"
GLOBAL_FEED = "https://raw.githubusercontent.com/phishdestroy/destroylist/main/dns/active_domains.json"
GLOBAL_SOURCE = "https://phishdestroy.io/dataset"
DOMAIN = re.compile(r"(?<![a-z0-9.-])(?:[a-z0-9-]+(?:\[\.\]|\(\.\)))+[a-z]{2,}(?![a-z0-9.-])", re.I)
IOC_LABEL = re.compile(r"אינדיקטור|מזהים|קישור זדוני|כתובת זדונית|ioc", re.I)
PHISHING = re.compile(r"פישינג|דיוג|התחזות|מתחזה|הונאה|phishing|scam", re.I)
HOST = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def connect():
    DB.parent.mkdir(parents=True, exist_ok=True)
    if not DB.exists() and ARCHIVE.exists():
        with gzip.open(ARCHIVE, "rb") as source, DB.open("wb") as target:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                target.write(chunk)
    db = sqlite3.connect(DB)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS indicators (
            kind TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL,
            source_url TEXT NOT NULL, scope TEXT NOT NULL,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            PRIMARY KEY (kind, value, source_url)
        );
        CREATE INDEX IF NOT EXISTS indicator_lookup ON indicators(kind, value);
        CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    """)
    return db


def add(db, kind, value, source, source_url, scope, now):
    db.execute("""INSERT INTO indicators VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(kind, value, source_url) DO UPDATE SET last_seen=excluded.last_seen""",
        (kind, value, source, source_url, scope, now, now))


def valid_host(host):
    host = host.lower().strip(".")
    if not HOST.fullmatch(host) or host.endswith((".gov.il", ".cyber.gov.il",
                                                ".html", ".htm", ".php", ".js",
                                                ".css", ".json", ".pdf", ".png", ".jpg",
                                                ".py", ".apk")):
        return None
    if host in {"t.me", "cybersecurityil.co.il", "portal.cyber.gov.il", "www.gov.il",
                "bit.ly", "tinyurl.com", "rebrand.ly"}:
        return None
    return host


def extract_israeli_iocs(text):
    """Only explicit defanged host indicators or URLs in labelled IOC sections."""
    if not PHISHING.search(text):
        return set()
    found = set()
    for match in DOMAIN.finditer(text):
        host = valid_host(match.group().replace("[.]", ".").replace("(.)", "."))
        if host:
            found.add(("host", host))
    for line in text.splitlines():
        if not IOC_LABEL.search(line):
            continue
        for raw in re.findall(r"https?://[^\s<>\"']+", line, re.I):
            try:
                parsed = urlparse(raw.rstrip(".,;)]}"))
            except ValueError:
                continue
            host = valid_host(parsed.hostname or "")
            if host:
                kind = "url" if parsed.path not in ("", "/") or parsed.query else "host"
                value = parsed.geturl().rstrip("/").lower() if kind == "url" else host
                found.add((kind, value))
    return found


def update_channel(db, session, channel, max_pages, now):
    key = f"last_post_{channel}"
    row = db.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
    previous = int(row[0]) if row else 0
    before, newest, added = None, 0, 0
    for page in range(max_pages):
        url = f"https://t.me/s/{channel}" + (f"?before={before}" if before else "")
        try:
            response = session.get(url, timeout=8)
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
            post_id = int(raw_id)
            ids.append(post_id)
            newest = max(newest, post_id)
            if post_id <= previous:
                continue
            body = post.select_one(".tgme_widget_message_text")
            if not body:
                continue
            text = body.get_text("\n", strip=True)
            source_url = f"https://t.me/{channel}/{post_id}"
            source = "ארז דסה" if channel == "CyberSecurityIL" else "מערך הסייבר הלאומי"
            for kind, value in extract_israeli_iocs(text):
                add(db, kind, value, source, source_url, "israel", now)
                added += 1
        if not ids or min(ids) <= previous or before == min(ids):
            break
        before = min(ids)
        if (page + 1) % 100 == 0:
            print(f"{channel}: scanned {page + 1} pages, oldest post {before}", flush=True)
    if newest:
        db.execute("INSERT OR REPLACE INTO metadata VALUES (?, ?)", (key, str(newest)))
    print(f"{channel}: {page + 1} pages, {added} IOC references")


def update_global(db, session, now):
    response = session.get(GLOBAL_FEED, timeout=30)
    response.raise_for_status()
    domains = response.json()
    if not isinstance(domains, list) or len(domains) < 10000:
        raise ValueError("Global feed unexpectedly small; keeping previous snapshot")
    db.execute("DELETE FROM indicators WHERE source_url=?", (GLOBAL_SOURCE,))
    count = 0
    for raw in domains:
        if not isinstance(raw, str):
            continue
        host = valid_host(raw)
        if host:
            add(db, "host", host, "PhishDestroy — DNS-active", GLOBAL_SOURCE, "global", now)
            count += 1
    print(f"Global active domains: {count}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bootstrap", action="store_true", help="scan historical Israeli posts")
    args = parser.parse_args()
    now = datetime.now(timezone.utc).isoformat()
    session = requests.Session()
    session.headers.update({"User-Agent": "Verdicom/1.0 public threat snapshot"})
    db = connect()
    try:
        if args.bootstrap:
            db.execute("DELETE FROM indicators WHERE scope='israel'")
            db.execute("DELETE FROM metadata WHERE key LIKE 'last_post_%'")
        update_global(db, session, now)
        for channel, pages in (("CyberSecurityIL", 500 if args.bootstrap else 12),
                               ("Israel_Cyber", 30 if args.bootstrap else 6)):
            update_channel(db, session, channel, pages, now)
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('updated_at', ?)", (now,))
        db.commit()
        db.execute("VACUUM")
        print("Total indicators:", db.execute("SELECT COUNT(*) FROM indicators").fetchone()[0])
    finally:
        db.close()
    with DB.open("rb") as source, ARCHIVE.open("wb") as target:
        with gzip.GzipFile(fileobj=target, mode="wb", mtime=0) as compressed:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                compressed.write(chunk)
    print("Compressed snapshot bytes:", ARCHIVE.stat().st_size)


if __name__ == "__main__":
    main()
