# Sindhu Heritage API — Deployment Guide

## Free Stack

| Layer | Service | Free Tier |
|-------|---------|-----------|
| **API** | [Render](https://render.com) | 750 hrs/mo, auto-sleep after 15 min inactivity |
| **Database** | SQLite (on Render disk) | Included — or upgrade to Render's Postgres ($7/mo) |
| **Audio storage** | [Cloudinary](https://cloudinary.com) | 25 GB storage + 25 GB bandwidth/mo |
| **Uptime monitor** | [UptimeRobot](https://uptimerobot.com) | Free, pings every 5 min (also prevents sleep!) |

---

## Step 1 — Cloudinary (audio storage)

1. Sign up at https://cloudinary.com (free)
2. Go to **Dashboard → Settings → Access Keys**
3. Copy your **Cloud Name**, **API Key**, and **API Secret**
4. You'll paste these into Render in Step 3

---

## Step 2 — Push to GitHub

```bash
git init
git add .
git commit -m "Sindhu Heritage API v3"
git remote add origin https://github.com/YOUR_USERNAME/sindhu-api.git
git push -u origin main
```

Make sure `.env` and `*.db` are in `.gitignore` ✅ (already done)

---

## Step 3 — Deploy on Render

1. Go to https://render.com → **New → Web Service**
2. Connect your GitHub repo
3. Render auto-detects `render.yaml` — click **Apply**
4. Under **Environment Variables**, add:
   - `CLOUDINARY_CLOUD_NAME` = (from Step 1)
   - `CLOUDINARY_API_KEY` = (from Step 1)
   - `CLOUDINARY_API_SECRET` = (from Step 1)
   - `ALLOWED_ORIGINS` = `https://yourfrontend.com` (or `*` while testing)
5. Click **Deploy**
6. Your API will be live at `https://sindhu-api.onrender.com`

> ⚠️ Free Render instances sleep after 15 min of inactivity. Set up UptimeRobot (Step 4) to keep it awake.

---

## Step 4 — Uptime Monitor (prevents sleep + alerts you if down)

1. Sign up at https://uptimerobot.com (free)
2. **New Monitor → HTTP(s)**
3. URL: `https://sindhu-api.onrender.com/health`
4. Interval: **5 minutes**
5. Add your email for alerts

This also keeps Render's free instance from sleeping.

---

## Step 5 — Update your frontend

Change `API_BASE` in your HTML/JS from:
```js
const API_BASE = "http://localhost:5000";
```
to:
```js
const API_BASE = "https://sindhu-api.onrender.com";
```

---

## Local development

```bash
# 1. Clone and install
pip install -r requirements.txt

# 2. Create .env from template
cp .env.example .env
# Edit .env and fill in your Cloudinary credentials

# 3. Run
python app.py
# → http://localhost:5000
```

---

## Scaling path (when you outgrow free)

| Users | Action | Cost |
|-------|--------|------|
| 0–500 | Current free setup | $0/mo |
| 500–5k | Upgrade Render to Starter ($7/mo) + Render Postgres ($7/mo) | $14/mo |
| 5k–50k | Add Redis caching, Cloudinary paid plan | ~$30/mo |
| 50k+ | Move to Railway or Fly.io with horizontal scaling | ~$100+/mo |

---

## What changed from v2

- **SQLite** replaces JSON files — concurrent-write safe, indexed, no corruption
- **Cloudinary** for audio — survives Render's ephemeral disk, CDN-delivered globally
- **Rate limiting** — upload capped at 30/hr per IP to prevent spam
- **`/health` endpoint** — for uptime monitoring
- **Gunicorn** — production WSGI server instead of Flask dev server
- **CORS restricted** — set `ALLOWED_ORIGINS` to your actual domain in production
