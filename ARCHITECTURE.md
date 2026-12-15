# SayMe — Architecture & Technical Handoff

## 1. High-Level Overview

**SayMe** is a full-stack bilingual (`RU` / `KZ`) psychological support social platform delivered as a single Go binary with an embedded Single-Page Application (`//go:embed static/*`).

- **Zero external runtime dependencies**: built strictly on the Go standard library (`net/http`, `crypto/*`, `encoding/json`, `embed`, `sync`).
- **Clean initial state**: starts with an empty database (no pre-seeded demo users or posts).
- **Zero-friction testing mode**: supports instant self-registration for any tester via `DEV_MODE=true` or automatic Resend `403` sandbox fallback when `RESEND_FROM` is unset.

---

## 2. Package Structure

| Path | Responsibility |
| :--- | :--- |
| `main.go` | Loads `.env`, wires store/auth/AI/handlers, serves embedded SPA + `/uploads/`, adds panic recovery, API logging, and graceful shutdown (`SIGINT`/`SIGTERM`). |
| `internal/models/models.go` | Domain entities (`User`, `PublicUser`, `Post`, `Reply`, `ChatMessage`, `Report`, `EmailCode`, `ModerationResult`). |
| `internal/store/store.go` | Thread-safe (`sync.RWMutex`) persistence layer backed by atomic JSON file writes; enforces 3-strike `UnderReview` state transitions. |
| `internal/auth/auth.go` | 10,000-round salted SHA-256 password hashing, HMAC-SHA256 stateless session tokens, and email delivery (Resend HTTPS API + SMTP `465`/`587` + `ErrResendSandbox`). |
| `internal/ai/moderator.go` | Profile moderation (`CheckUsername`, `CheckAvatar`) via Gemini 2.0 Flash (`GEMINI_API_KEY`), external webhook (`AI_MODERATION_URL`), or deterministic `local-ai-guard`. |
| `internal/handlers/api.go` | REST API handlers, multipart image/screenshot uploads, role & restriction guards (`IsBanned`, `UnderReview`), and admin moderation endpoints. |
| `static/index.html`, `static/app.js` | Embedded mobile-first SPA with client-side AES-256-GCM chat encryption, bilingual i18n (`ru`/`kk`), and dual themes (`light-pink` / `dark-pink`). |

---

## 3. Security, Privacy & Moderation Architecture

### 3.1 Authentication & Roles
- **Self-registration** always assigns `role: "user"`.
- **Admin bootstrap**: matching `ADMIN_EMAIL` (case-insensitive) automatically promotes that account to `role: "admin"` on registration/login.
- **Psychologist verification**: only an `admin` can promote/demote a user to `"psychologist"` via `POST /api/admin/action`.
- **Sessions**: `HttpOnly`, `SameSite=Lax` cookie (`sayme_session`) signed with `AUTH_SECRET` via HMAC-SHA256.

### 3.2 Client-Side E2EE Chat (`AES-256-GCM`)
- Private chats are **not** scanned by AI to preserve user confidentiality.
- The browser derives a shared conversation key via **Web Crypto API** (`PBKDF2`, 100,000 iterations, SHA-256) from the sorted pair of user IDs (`min(idA, idB):max(idA, idB)`).
- Messages are encrypted client-side with `AES-256-GCM` and a random 12-byte IV.
- The Go server persists only `{ cipher, iv }` (`internal/models/models.go`) and never sees plaintext chat content.

### 3.3 AI Moderation Scope
- **Where AI runs**: `internal/ai/moderator.go` is invoked **synchronously before saving** on:
  1. Registration (`CheckUsername`)
  2. Profile updates (`CheckUsername` + `CheckAvatar` multimodal check on uploaded image bytes)
- **Fail-open behavior**: if `GEMINI_API_KEY` is missing or returns non-2xx, moderation degrades gracefully to `local-ai-guard` so registration/profile edits are not blocked by third-party outages.

### 3.4 3-Strike Trust & Safety Flow
1. Any user filing a report (`POST /api/reports`) **must** attach a screenshot (`multipart/form-data`, `screenshot` field, max 8 MB).
2. Each report increments `target.Strikes`.
3. At **`Strikes >= 3`**, `store.CreateReport` automatically sets `target.UnderReview = true`.
4. While `UnderReview == true` or `IsBanned == true`, `api.isRestricted` blocks:
   - Creating posts (`POST /api/posts`)
   - Replying (`POST /api/posts/reply`)
   - Sending chat messages (`POST /api/chats`)
   - Editing profile (`POST /api/profile`)
5. The Admin Panel (`POST /api/admin/action`) lets the admin inspect all reports + screenshots and execute `ban`, `unban`, `clear_review`, `make_psychologist`, or `make_user`.

---

## 4. REST API Contract

| Method & Path | Auth | Description |
| :--- | :--- | :--- |
| `GET /api/health` | Public | Healthcheck (`ok`, `devMode`) |
| `POST /api/auth/send-code` | Public | Sends 6-digit code via Resend/SMTP; returns `devCode` in `DEV_MODE` or Resend `403` sandbox fallback |
| `POST /api/auth/register` | Public | Verifies code, moderates username, creates `user` (or `admin` if `ADMIN_EMAIL`) |
| `POST /api/auth/login` | Public | Authenticates email + password, sets `sayme_session` cookie |
| `POST /api/auth/logout` | Session | Clears `sayme_session` cookie |
| `GET /api/me` | Session | Returns current user + reports filed against them (and all reports/users if `admin`) |
| `POST /api/settings` | Session | Updates `language` (`ru`/`kk`) and `theme` (`light-pink`/`dark-pink`) |
| `POST /api/profile` | Session | Updates `username`, `bio`, and `avatar` after AI moderation |
| `GET /api/users` | Session | Lists public user profiles (excludes emails and private report data) |
| `GET / POST /api/posts` | Session | Lists feed (optional `?authorId=`) or creates a post with optional photo |
| `POST /api/posts/like` | Session | Toggles like on a post |
| `POST /api/posts/reply` | Session | Adds a reply to a post |
| `GET / POST /api/chats` | Session | Fetches or stores E2EE chat messages (`cipher`, `iv`) |
| `GET / POST /api/reports` | Session | Lists user's filed reports or submits a new report with mandatory screenshot |
| `POST /api/admin/action` | Admin | Executes `ban`, `unban`, `clear_review`, `make_psychologist`, or `make_user` |

---

## 5. Production Readiness & Scaling Checklist

Current MVP uses local JSON (`./data/db.json`) and local disk (`./uploads/`), which reset on ephemeral free-tier containers (e.g., Render Free). Before public launch:

1. **Database**: Replace `internal/store/store.go` JSON persistence with **PostgreSQL** (`pgx`) while keeping the `Store` interface intact.
2. **Object Storage**: Store uploaded avatars, post photos, and report screenshots in **S3 / Cloudflare R2** instead of `./uploads/`.
3. **Email**: Verify a custom domain in **Resend**, set `RESEND_FROM="SayMe <noreply@yourdomain.kz>"`, and set `DEV_MODE=false`.
4. **E2EE Upgrade**: Move from deterministic pair-derived PBKDF2 keys to per-user asymmetric keypairs (ECDH P-256 / X25519) stored on registration so server admins cannot derive conversation keys.
5. **Secrets**: Rotate `AUTH_SECRET`, `RESEND_API_KEY`, and `GEMINI_API_KEY` before client handoff.
