# Ching Jang Detection — AI-Powered Scam, Fraud & Cybersecurity Detection System

**Tagline:** Detect Scams. Protect Your Digital World.

Ching Jang Detection is an AI-Powered Scam, Fraud & Cybersecurity Detection System supporting **English** and **Khmer (ភាសាខ្មែរ)** across URLs, documents (`PDF`, `DOC`, `DOCX`, `TXT`, `JPG`, `JPEG`, `PNG`), images (OCR & receipt inspection), QR codes, and suspicious messages, with full UTF-8 / RFC 5987 Khmer filename preservation.

## System Architecture

1. **Live Full-Stack Web & Bot Engine (Root `/` — Port `3000`)**
   - `server.ts`: Express backend with Vite middleware, rate limiting, and `/api/scan/*` routes.
   - `server/ssrfFetch.ts`: DNS resolution check, private/loopback/metadata IP blocking, bounded redirects (`<= 3`), 7s timeout, 512 KB size limit, and TLS certificate validation.
   - `server/threatIntelService.ts`: Real integrations with VirusTotal v3, Google Safe Browsing v4, URLhaus, and PhishTank (reporting actual status or `"not_checked"`/`"unavailable"` without fabricating results).
   - `server/fileInspector.ts`: Magic-byte verification, isolated in-memory DOCX/TXT/PDF/DOC parsing (never executes macros or scripts), and QR decoding (`jsqr`).
   - `server/geminiService.ts`: Server-side `@google/genai` (`gemini-4-hydrogen`) structured JSON forensic analysis.
   - `server/telegramBot.ts`: Live Telegram Bot API polling & webhook handler supporting `/start`, `/help`, `/scan`, `/history`, `/settings`, `/language`, `/about`, and the 9-button inline menu.
   - `src/shared/riskEngine.ts`: Transparent, deduplicated, evidence-based `0–100` risk scorer (`LOW`, `POTENTIALLY_SUSPICIOUS`, `MEDIUM`, `HIGH`, `CRITICAL`, `INCONCLUSIVE`).
   - `firestore.rules` & `firebase-blueprint.json`: Hardened Firestore security rules and schema blueprint for scan history, user profiles, threat intelligence cache, system logs, and admin RBAC.

2. **Deployable Python / FastAPI / aiogram / PostgreSQL Kit (`/python_bot/`)**
   - Ready-to-deploy `FastAPI` + `aiogram` + `SQLAlchemy` + `PostgreSQL` + `Dockerfile` + `docker-compose.yml` stack for VPS/Docker deployments.

## Configuration

Copy `.env.example` to `.env` (or configure AI Studio Secrets):
- `GEMINI_API_KEY`: Required for AI forensic analysis.
- `TELEGRAM_BOT_TOKEN`: Optional; enables live Telegram Bot polling/webhook.
- `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`, `PHISHTANK_API_KEY`: Optional Threat Intelligence API credentials.

## Verification

```bash
npx --yes tsx --test src/shared/scanner.test.ts
npm run lint
npm run build
```
