# Access Code Setup (Ruby + Email)

This project now supports rotating email access codes on login, plus admin/student role rules.

## 1) Install gems

```bash
bundle install
```

## 2) Set environment variables

PowerShell:

```powershell
$env:MASTER_CODE="your_admin_master_code"
$env:SESSION_SECRET="change_this_to_a_long_random_value"
$env:OPENAI_API_KEY="sk-..."
$env:OPENAI_MODEL="gpt-4o-mini"
$env:ADMIN_EMAIL="admin@yourdomain.com"

$env:SMTP_ADDRESS="smtp.yourprovider.com"
$env:SMTP_PORT="587"
$env:SMTP_USERNAME="smtp_user"
$env:SMTP_PASSWORD="smtp_password"
$env:SMTP_FROM="no-reply@yourdomain.com"
```

## 3) Run server

```bash
bundle exec ruby app.rb
```

## Notes

- Access code is 6 digits and expires in 15 minutes.
- If SMTP vars are missing in development, the code is printed to server logs for local testing.
- Login always sends a new rotating access code and replaces old code.
- AI smart-access is enabled only when `OPENAI_API_KEY` is set; otherwise it falls back to local risk rules.
- If an API key is ever shared accidentally, rotate/revoke it immediately and replace the environment value.
- Login requests are rate-limited per IP (5-minute window), and repeated failed attempts lock the account temporarily.
- Access-code resend requests are rate-limited to prevent abuse.
- Registration rules:
	- No `masterCode` => create `student` (unlimited).
	- Valid `masterCode` => create `admin` (max 10).
	- Wrong `masterCode` or admin count >= 10 => blocked.
- Content permissions:
	- `POST /api/content` => admin only.
	- `GET /api/content` => both admin and student can view.
