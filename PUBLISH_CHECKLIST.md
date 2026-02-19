# Publish Checklist

## 1) Security and secrets

- Set a strong `SESSION_SECRET`.
- Set `MASTER_CODE`.
- Set `ADMIN_PASSWORD` (do not use default or weak password).
- Set SMTP variables:
  - `SMTP_ADDRESS`
  - `SMTP_PORT`
  - `SMTP_USERNAME`
  - `SMTP_PASSWORD`
  - `SMTP_FROM`
- (Optional) Set AI variables:
  - `OPENAI_API_KEY`
  - `OPENAI_MODEL`
- Never commit `.env` or secrets to version control.
- Rotate credentials if they were ever exposed.

## 2) Install and run

```powershell
bundle install
bundle exec ruby app.rb
```

## 3) Functional smoke test

- Open `http://localhost:4567`
- Register student (without master code)
- Register admin (with valid `MASTER_CODE`)
- Try creating 11th admin (must fail)
- Login with username/email + password
- Verify email access code flow and resend limit
- Confirm student can view content and cannot create content
- Confirm admin can create content using `POST /api/content`

## 4) Production notes

- Current storage is in-memory (`USERS`, `CONTENT_ITEMS`) and resets when server restarts.
- For real production, move users/content/challenges to a database.
- Run behind HTTPS reverse proxy (Nginx/Caddy/Cloudflare Tunnel).
- Configure SMTP provider with sender verification.
