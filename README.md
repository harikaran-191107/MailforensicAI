# MailForensicAI

### AI-Powered Email Forensics Platform

MailForensicAI is an email forensics project designed to support the examination and analysis of email messages. It provides a web-based application with an administrative interface and backend services.

---

## Overview

Email is widely used for personal and professional communication, but it can also be used to distribute phishing messages and other suspicious content.

MailForensicAI aims to provide a platform for working with email-related forensic analysis. The project includes a frontend interface, a Node.js backend, and administrative account management.

## Key Features

- **Email Forensics:** Platform for email-related forensic analysis.
- **Web Interface:** Frontend application for interacting with the platform.
- **Admin Authentication:** Administrator login functionality.
- **Password Management:** Administrator password-change functionality.
- **Password Recovery:** One-time email password-reset links.
- **SMTP Integration:** Email configuration for password recovery.
- **Windows Launchers:** Scripts for starting and stopping the application.

*Add further verified analysis capabilities here as your project features are finalized.*

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Node.js |
| Frontend | HTML, CSS, JavaScript |
| Email configuration | SMTP |
| Application scripts | Windows Batch and PowerShell |

## Project Structure

```text
MailForensicAI/
│
├── backend/
│   ├── data/
│   ├── .env.example
│   ├── .gitignore
│   ├── README.md
│   ├── package.json
│   ├── package-lock.json
│   └── server.js
│
├── frontend/
│   ├── assets/
│   ├── css/
│   ├── html/
│   └── js/
│
├── Start-MailForensicAI.bat
├── Start-MailForensicAI.ps1
└── Stop-MailForensicAI.ps1
```

## Installation and Setup

### Requirements

- Windows operating system
- Node.js and npm
- A web browser
- SMTP account and configuration for email-based password recovery

### Step 1: Download the Project

Download or clone the repository and extract the project folder.

### Step 2: Configure Environment Variables

Navigate to the `backend` folder.

Create a `.env` file using `.env.example` as the template.

Configure the required application settings:

- `HOST`
- `PORT`
- `APP_ORIGIN`
- `ADMIN_USERNAME`
- `ADMIN_EMAIL`
- `ADMIN_INITIAL_PASSWORD`
- SMTP configuration variables

Use your own administrator credentials and SMTP settings. Never share these values publicly.

### Step 3: Start the Application

For Windows, double-click:

```text
Start-MailForensicAI.bat
```

On the first run, the launcher creates the backend environment configuration from the example and opens it for editing.

Configure the required values, save the file, and run the launcher again.

The launcher starts the backend, waits for its health endpoint, and opens the application in your browser.

### Step 4: Stop the Application

To stop the running application, use:

```text
Stop-MailForensicAI.ps1
```

Refer to `backend/README.md` for additional setup instructions.

## Security Guidelines

- Never upload `.env` files.
- Never commit administrator passwords, password hashes, or password salts.
- Keep API keys and SMTP credentials private.
- Do not upload confidential email evidence or personal information.
- Keep `admin.json` and other sensitive runtime files out of version control.
- Use strong, unique administrator passwords.

## Repository

**Project:** MailForensicAI  
**Repository Visibility:** Private  
**Platform:** GitHub

## Author

**Developed by:** Harikaran

---

*MailForensicAI – Exploring Email Forensics Through Technology.*
