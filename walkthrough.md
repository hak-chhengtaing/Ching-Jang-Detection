# Security Summary

**Reviewed Files**: 24
**Issues Resolved**: 10

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Unprotected Admin Telemetry | `server.ts` | 179 | Admin telemetry endpoints previously exposed full request metrics without checking Firebase user authentication or admin role. | High | Fixed | Split safe public API status (`GET /api/telemetry/status`) from verified admin routes (`GET /api/admin/telemetry`, `POST /api/admin/telemetry/probe`) protected by RSA-SHA256 Firebase ID token verification. |
| Bootstrap Admin Email Mismatch | `firestore.rules` | 30 | Rules and client store checked `chhengtaingtaing@gmail.com` instead of the active admin account `lyychhengtaing@gmail.com`, locking out the owner and breaking role checks. | High | Fixed | Updated bootstrap admin email in `firestore.rules` and `src/lib/firestoreStore.ts`; verified `firestore.rules` syntax with ESLint. |
| Rules Pending Manual Deploy | `firestore.rules` | 1 | Updated Firestore security rules cannot be pushed automatically from this sandbox because the environment lacks project rules-deploy permission. | Medium | Needs Follow-Up | Deploy the ESLint-verified `firestore.rules` from an authorized Firebase CLI or Firebase Console session before launch. |
| Overly Permissive CORS Policy | `server.ts` | 67 | Cross-origin rules were not enforced against a strict allowlist. | Medium | Fixed | Added `corsMiddleware` checking `Origin` against the service `Host`, `APP_URL`, and `http://localhost:3000`. |
| Unverified Telegram Webhook | `server.ts` | 327 | `/api/telegram/webhook` accepted requests even when `TELEGRAM_BOT_TOKEN` was missing or without checking `TELEGRAM_WEBHOOK_SECRET`. | Medium | Fixed | Enforced `503` when `TELEGRAM_BOT_TOKEN` is absent and `401` on `X-Telegram-Bot-Api-Secret-Token` mismatch when `TELEGRAM_WEBHOOK_SECRET` is set. |
| Missing Auth Gate on Scan History | `src/components/ScanHistoryView.tsx` | 44 | Signed-out visitors could view the history screen instead of hitting an authentication gate, and logout did not clear cached session scans. | Medium | Fixed | Required active Google sign-in on `ScanHistoryView` and cleared `history`, `activeReport`, `reportCache`, and `userProfile` immediately on sign-out in `src/App.tsx`. |
| Unchecked Suspended Account Writes | `firestore.rules` | 40 | Suspended users were only blocked from changing `accountStatus` on their profile, not from creating new scan records in Firestore. | Medium | Fixed | Added `isActiveUser()` enforcement across `scans`, `threatIntel`, and `systemLogs` creation/update rules and enforced read-only mode in `src/App.tsx`. |
| False API Status & Missing URLhaus Key Check | `server/threatIntelService.ts` | 62 | `URLhaus` reported as configured even when `URLHAUS_AUTH_KEY` was missing, hitting upstream HTTP 401 errors instead of reporting `Unavailable`. | Medium | Fixed | Required `URLHAUS_AUTH_KEY` before calling URLhaus and standardized all 6 services on explicit `Available`, `Unavailable`, `Error`, and `Checking` states. |
| False Clean Results on Uninspected Targets | `server/scannerOrchestrator.ts` | 358 | Unreachable URLs or image uploads without OCR/QR extraction could score `0/100` (`NO_THREAT_DETECTED`) when detection services could not verify them. | High | Fixed | Tracked real content inspection (`hasSufficientInspectionData` / `hasRealContentInspection`) and forced `INCONCLUSIVE` whenever no service verified the target. |
| PhishTank Historical Record False Positive | `server/threatIntelService.ts` | 518 | Historical PhishTank entries marked `verified: true, valid: false` (e.g., `example.com`) were treated as suspicious instead of non-active/clean. | Medium | Fixed | Updated PhishTank response mapping so only active (`valid: true`) or unverified pending entries elevate risk. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server/threatIntelService.ts` | External service API keys (`GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`, `TELEGRAM_BOT_TOKEN`) stay strictly in `process.env` on the server and are never returned to the browser. |
| SSRF Prevention | `server/ssrfFetch.ts` | Validates `http`/`https` schemes, resolves DNS records, rejects private/loopback/cloud-metadata IP ranges, and disables auto-redirects. |
| File Upload Handling | `server/fileInspector.ts` | Inspects files strictly in memory using magic bytes without writing to disk or executing macros/scripts, and preserves UTF-8 filenames safely via RFC 5987 headers. |
| Rate Limiting & Headers | `server.ts` | Enforces 30 req/min per-IP rate limits on `/api/scan/*`, `1 MB` JSON limit, `10 MB` file limit, `X-Content-Type-Options: nosniff`, and `Referrer-Policy`. |
| Dependency Security | `bun.lock` | `bun audit` checked all 472 installed packages and reported 0 known vulnerabilities. |

## PoC Verification

### Unauthenticated Access to Admin Telemetry & Connectivity Probe

#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Authentication & Role Check |
| Impact | High |
| Affected File | `server.ts:179` |
| Test Scenario | `GET /api/admin/telemetry` and `POST /api/admin/telemetry/probe` without an `Authorization: Bearer <token>` header or with a non-admin/forged JWT |

#### How It Was Fixed
Protected `/api/admin/telemetry` and `/api/admin/telemetry/probe` with `requireFirebaseAdmin` (`server/firebaseAuthVerify.ts`), which verifies the Firebase ID token signature against Google's X.509 public keys, validates issuer/audience/expiry, requires `email_verified === true`, and checks the email against the admin account.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request arrives at `GET /api/admin/telemetry` (`server.ts:180`) | Hits `requireFirebaseAdmin` middleware |
| 2 | `extractBearerToken` checks `Authorization: Bearer ...` (`server/firebaseAuthVerify.ts:103`) | Returns `null` for missing header or throws on invalid/forged JWT in `verifyFirebaseIdToken` (`server/firebaseAuthVerify.ts:62`) |
| 3 | Middleware responds (`server/firebaseAuthVerify.ts:105` / `:129`) | Returns `HTTP 401` (unauthenticated) or `HTTP 403` (non-admin) and never reads internal telemetry counters |

#### Conclusion
**Fix Verified** - Only a verified administrator holding a valid, cryptographically signed Firebase ID token can access admin telemetry or trigger live API probes.

---

### Unverified Image / Unreachable URL Returning False Clean Verdict

#### Summary
| Field | Value |
|---|---|
| Issue Type | Misleading Safe Verdict on Uninspected Input |
| Impact | High |
| Affected File | `server/scannerOrchestrator.ts:358` |
| Test Scenario | Uploading a 1x1 PNG in `qr` scan mode (no QR payload) or scanning an unreachable domain when VirusTotal/SafeBrowsing/URLhaus keys are absent |

#### How It Was Fixed
`scanUploadedFileTarget` (`server/scannerOrchestrator.ts:358`) and `scanUrlTarget` (`server/scannerOrchestrator.ts:110`) compute `hasRealContentInspection` / `hasSufficientInspectionData` from actual verification signals and ignore `limitation` informational notices (`src/shared/riskEngine.ts:95`). When false, the risk engine outputs `INCONCLUSIVE`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | 1x1 PNG uploaded to `POST /api/scan/file` with `mode=qr` | `inspectUploadedFile` decodes no QR payload (`qrText === ''`) |
| 2 | `hasRealContentInspection` evaluated (`server/scannerOrchestrator.ts:361`) | Evaluates to `false` (`Boolean(qrText)` is `false`) |
| 3 | Passed to `calculateEvidenceRiskScore` (`src/shared/riskEngine.ts:95`) | `insufficientData` is `true`; returns `detectionStatus: 'INCONCLUSIVE'`, `riskLevel: 'INCONCLUSIVE'` |

#### Conclusion
**Fix Verified** - Scans where no external intelligence or content inspection could complete can no longer emit a false `NO_THREAT_DETECTED` clean verdict.

---

### Disallowed Cross-Origin Request Blocked by CORS

#### Summary
| Field | Value |
|---|---|
| Issue Type | Permissive Cross-Origin Access |
| Impact | Medium |
| Affected File | `server.ts:88` |
| Test Scenario | `POST /api/scan/url` sent with `Origin: https://evil.example` |

#### How It Was Fixed
Added `corsMiddleware` (`server.ts:88`) which checks any incoming `Origin` header against an explicit allowlist derived from the current `Host`, configured `APP_URL`, and `http://localhost:3000`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request enters `corsMiddleware(req, res, next)` (`server.ts:88`) | Reads `Origin: https://evil.example` |
| 2 | Checked against `getAllowedOrigins(req)` (`server.ts:91`) | Not present in allowlist |
| 3 | Handler rejects request (`server.ts:92`) | Returns `HTTP 403` JSON error immediately without invoking route |

#### Conclusion
**Fix Verified** - Untrusted third-party origins cannot issue cross-origin API requests against the backend.
