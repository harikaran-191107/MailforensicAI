# MailForensic AI backend

The Node.js server serves the `frontend/` directory and provides admin login,
password changes, and one-time email password-reset links.

## Start the app on Windows

Double-click `Start-MailForensicAI.bat` in the project root. The first run
creates `backend/.env` from the example and opens it in Notepad. Set a real
`ADMIN_EMAIL` and unique `ADMIN_INITIAL_PASSWORD`, save it, then double-click
the launcher again. SMTP values are needed for email-based password recovery.

The launcher starts the backend in the background, waits until its health
endpoint responds, and opens the login page in your browser. The backend stays
running after the browser is closed. Run `Stop-MailForensicAI.ps1` from the
project root when you want to stop it.

## Manual setup

1. Copy `.env.example` to `.env`.
2. Set `ADMIN_EMAIL` to the admin's recovery mailbox and choose a strong
   `ADMIN_INITIAL_PASSWORD`.
3. Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`,
   and `SMTP_FROM` with your mail provider's SMTP settings.
4. From this directory, run:

   ```powershell
   npm install
   npm start
   ```

5. Open `http://localhost:3000/html/login.html`.

The first launch writes a salted scrypt password hash to the ignored
`backend/data/admin.json` file. Reset links expire after 15 minutes and are
single-use. Do not commit `.env` or `backend/data/`.

The project-user accounts are still a browser-side prototype; this backend
secures the administrator account and its password-recovery flow, not
multi-user production authentication.
