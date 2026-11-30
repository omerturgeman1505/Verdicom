# Verdicom

Live site: https://verdicom.vercel.app/

The public mobile-first threat checker runs from the `vercel/` directory on Vercel's Hobby plan. It checks VirusTotal and recent cyber news, and warns users not to open links with a risk score above zero.

## Phishing database

The deployed app reads a compressed SQLite snapshot at `vercel/data/threats.sqlite3.gz`. It checks exact hosts and exact URLs before rendering a result; matches include a link to the reporting source. Israeli indicators are extracted from explicit phishing indicators in Erez Dasa's and the National Cyber Directorate's public posts. A broader, lower-weight fallback uses the [PhishDestroy DNS-active dataset](https://phishdestroy.io/dataset), released under CC0. A DNS-active entry is a historical/community signal, not proof that a site is still malicious.

Refresh locally with `python scripts/update_threat_db.py`. Use `--bootstrap` for a wider initial scan. The GitHub Actions workflow refreshes the snapshot weekly and deploys it through the existing Vercel Git integration. The app does not write to SQLite at request time, because Vercel functions are stateless.

## Deploy the public site

Import this GitHub repository into Vercel, select `vercel` as the root directory and Flask as the framework, and add `VT_API_KEY` as a sensitive environment variable for Production and Preview. Pushes to `main` deploy automatically. Keep the API key out of Git.

The older root Flask app and other tools remain in this repository for local use.

## Run locally

1. Create and activate a virtual environment:
   - PowerShell: `.\.venv\Scripts\Activate.ps1`
2. Install dependencies:
   - `pip install -r requirements.txt`
3. Create `.env` from `.env.example` and set your API keys.
4. Run:
   - `flask --app app.py --debug run`

## Legacy Render configuration

This repository includes `render.yaml` for one-click deployment.

1. Push this project to GitHub.
2. In Render, create a new Blueprint service from your repository.
3. Set environment variables in Render:
   - `VT_API_KEY`
   - `ABUSEIPDB_API_KEY`
   - `RAPIDAPI_KEY`
4. Deploy.

Render uses:
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app --bind 0.0.0.0:$PORT`
