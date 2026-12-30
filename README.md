![MailForensicAI Banner](frontend/assets/banner.png)
# 📧 MailForensicAI

### AI-Powered Email Forensics Platform.

MailForensicAI is a web-based email forensics platform designed to support the examination and analysis of email messages. It provides an administrative interface, backend services, and email configuration capabilities to support email-related forensic workflows.

## ✨ Key Features

- 📧 **Email Forensics** – Platform for examining and analyzing email messages.
- 🔐 **Admin Authentication** – Secure administrator login functionality.
- 🔑 **Password Management** – Allows administrators to change their passwords.
- 📩 **Password Recovery** – Supports one-time email password-reset links.
- ⚙️ **SMTP Integration** – Configure email services for password recovery.
- 🌐 **Web Interface** – User-friendly frontend for interacting with the application.
- 🚀 **Application Launcher** – Windows scripts for starting the application.
- 🛑 **Application Stopper** – Script to stop the running backend application.

## 🛠️ Technologies Used

### Frontend
- HTML5
- CSS3
- JavaScript

### Backend
- Node.js
- SMTP (Email Integration)
- Environment Variables for Configuration

### Application Tools
- Windows Batch
- PowerShell
- npm

## 📂 Project Structure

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

## 🚀 Getting Started

### 1. Download the Repository

Download the project from GitHub and extract the ZIP file.

### 2. Navigate to the Project

Open the extracted `MailForensicAI` project folder.

### 3. Configure Environment Variables

Navigate to the `backend` folder.

Create a `.env` file using the `.env.example` file as a reference.

Configure the required application settings:

- `HOST`
- `PORT`
- `APP_ORIGIN`
- `ADMIN_USERNAME`
- `ADMIN_EMAIL`
- `ADMIN_INITIAL_PASSWORD`
- `SMTP_HOST`
- `SMTP_PORT`
- `SMTP_SECURE`
- `SMTP_USER`
- `SMTP_PASS`
- `SMTP_FROM`

Use your own administrator credentials and SMTP configuration.

### 4. Start the Application

Double-click the following file from the project root directory:

```text
Start-MailForensicAI.bat
```

The launcher starts the backend in the background, waits for the health endpoint, and opens the application in your web browser.

### 5. Stop the Application

To stop the running application, execute:

```text
Stop-MailForensicAI.ps1
```

Refer to `backend/README.md` for additional setup instructions.

## 🎯 Project Objective

The objective of MailForensicAI is to provide a web-based platform for email forensics by combining a user-friendly interface with backend services and administrative account management.

The project aims to support the examination of email-related information and provide a foundation for further development of email security and forensic analysis capabilities.

## 📸 Project Screenshots

### 1. Main Dashboard

![MailForensicAI Dashboard](frontend/assets/dashboard.png)

### 2. Email Analysis

![Email Analysis](frontend/assets/email-analysis.png)

### 3. Forensic Results

![Forensic Results](frontend/assets/forensics-repot.png)

### 4. Admin Login

![Admin Login](frontend/assets/Admin-login.png)

*Replace these screenshot paths with the actual image filenames available in your project.*

## 👨‍💻 Developer

Developed by **Harikaran**.

---

⭐ If you find this project interesting, consider giving the repository a star!
