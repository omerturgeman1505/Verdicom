# Verdicom

Live site: https://verdicom.vercel.app/

The public mobile-first threat checker runs from the `vercel/` directory on Vercel's Hobby plan. It checks VirusTotal and recent cyber news, and warns users not to open links with a risk score above zero.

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
