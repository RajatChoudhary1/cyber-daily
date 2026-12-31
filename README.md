# CyberDaily — Date-Based Cybersecurity News & Jobs Portal

A fast, static, date-indexed cybersecurity intelligence and jobs aggregator. Every day's threat news, CISA KEV advisories, CVEs, and open cybersecurity job listings are stored cleanly per date (`YYYY-MM-DD.json`) and rendered in your choice of 3 built-in visual styles (`SOC Dark`, `Editorial`, or `Minimal`).

## Project Structure

- `pipeline/feeds.json` — Curated RSS/Atom threat news feeds and CISA KEV API.
- `pipeline/ingest.py` — Zero-dependency Python 3 news collector, normalizer, CVE extractor, and daily briefing builder (`web/public/data/`).
- `pipeline/job_sources.json` — 47 public ATS boards (Greenhouse, Ashby, Lever, SmartRecruiters) and free remote job APIs/RSS (Remotive, RemoteOK, Arbeitnow EU/UK, Himalayas, Jobicy, We Work Remotely).
- `pipeline/ingest_jobs.py` — Zero-dependency Python 3 jobs collector that classifies roles into **4 tracks (`AI Security`, `SOC`, `EDR`, `Others`)** and **4 regions (`India`, `Dubai / UAE`, `Europe`, `Outside / Global`)**, extracts role guides, responsibilities, qualifications, certifications & skills, and writes date-indexed JSON files (`web/public/data/jobs/`).
- `web/` — React + TypeScript + Vite frontend with **Threat News** & **Cyber Jobs** views, date navigation, Role & JD Breakdown drawer, and 3 switchable themes (`web/src/styles/themes.css`).
- `.github/workflows/ingest.yml` — Automated GitHub Actions workflow running every 2 hours to refresh both news & jobs, commit fresh JSON datasets, build `web/dist`, and deploy straight to **GitHub Pages**.

## Go Live 100% Free on GitHub Pages (3 Steps)

1. **Create a Public repo on GitHub:** Go to https://github.com/new, name it `cyber-daily`, select **Public**, and click **Create repository**.
2. **Push this local repo to GitHub:**
   ```powershell
   cd "c:\Users\ASUS\Documents\Anti - Research for AI learning\cyber-daily"
   git remote add origin https://github.com/<YOUR-USERNAME>/cyber-daily.git
   git push -u origin main
   ```
3. **Enable GitHub Pages:** In your GitHub repo open **Settings → Pages** and set **Source** to **GitHub Actions**.

Within ~2 minutes your site will be live at:
`https://<YOUR-USERNAME>.github.io/cyber-daily/`
And GitHub Actions will keep refreshing news, jobs, and redeploying automatically every 2 hours.

## Quick Start (Local Development — Windows PowerShell)

1. **Pull live cybersecurity news & jobs:**
   ```powershell
   cd cyber-daily
   python pipeline/ingest.py
   python pipeline/ingest_jobs.py
   ```
   *(Tip: pass `--sample` to either script to generate offline sample datasets.)*

2. **Install frontend dependencies & start dev server:**
   ```powershell
   cd web
   npm.cmd install
   npm.cmd run dev
   ```
   *(On Windows PowerShell, `npm.cmd` avoids script execution policy blocks on `npm.ps1`.)*

## Customizing Sources & Style

- **Add/edit news feeds:** Update `pipeline/feeds.json` and re-run `python pipeline/ingest.py`.
- **Add/edit job boards:** Update `pipeline/job_sources.json` and re-run `python pipeline/ingest_jobs.py`.
- **Customize themes:** Edit CSS variables in `web/src/styles/themes.css` under `html[data-theme="soc"]`, `html[data-theme="editorial"]`, or `html[data-theme="minimal"]`.
