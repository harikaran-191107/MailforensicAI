const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { promisify } = require("node:util");
const nodemailer = require("nodemailer");

const scrypt = promisify(crypto.scrypt);
const ROOT = path.resolve(__dirname, "..");
const FRONTEND = path.join(ROOT, "frontend");
const ACCOUNT_PAGE_RELATIVE_PATH = path
  .join("html", "account.html")
  .toLowerCase();
const DATA_DIR = path.join(__dirname, "data");
const ADMIN_FILE = path.join(DATA_DIR, "admin.json");
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const RESET_TTL_MS = 15 * 60 * 1000;
const PASSWORD_MIN_LENGTH = 8;
const sessions = new Map();
const limits = new Map();
const mimeTypes = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
};

function loadEnvFile() {
  const envPath = path.join(__dirname, ".env");
  if (!fs.existsSync(envPath)) return;

  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (!match || match[1] in process.env) continue;

    let value = match[2].trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    } else {
      value = value.replace(/\s+#.*$/, "");
    }
    process.env[match[1]] = value;
  }
}

function requiredEnv(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing required backend setting: ${name}`);
  return value;
}

function parseBoolean(name, defaultValue = false) {
  const value = process.env[name];
  if (value === undefined) return defaultValue;
  return value.toLowerCase() === "true";
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

async function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = await scrypt(password, salt, 64);
  return { salt, hash: derived.toString("hex") };
}

async function passwordMatches(password, record) {
  const { hash } = await hashPassword(password, record.passwordSalt);
  const expected = Buffer.from(record.passwordHash, "hex");
  const actual = Buffer.from(hash, "hex");
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

function saveAdmin(admin) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tempFile = `${ADMIN_FILE}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(admin, null, 2), {
    encoding: "utf8",
    mode: 0o600,
  });
  fs.renameSync(tempFile, ADMIN_FILE);
}

async function initializeAdmin() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(ADMIN_FILE)) {
    return JSON.parse(fs.readFileSync(ADMIN_FILE, "utf8"));
  }

  const username = requiredEnv("ADMIN_USERNAME");
  const email = requiredEnv("ADMIN_EMAIL").toLowerCase();
  const password = requiredEnv("ADMIN_INITIAL_PASSWORD");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error("ADMIN_EMAIL must be a valid email address");
  }
  if (password.length < PASSWORD_MIN_LENGTH) {
    throw new Error(
      `ADMIN_INITIAL_PASSWORD must be at least ${PASSWORD_MIN_LENGTH} characters`,
    );
  }

  const credential = await hashPassword(password);
  const admin = {
    username,
    email,
    displayName: "Administrator",
    organization: "Security Operations",
    passwordSalt: credential.salt,
    passwordHash: credential.hash,
    resetTokenHash: null,
    resetExpiresAt: null,
  };
  saveAdmin(admin);
  return admin;
}

function safeAdmin(admin) {
  return {
    username: admin.username,
    email: admin.email,
    displayName: admin.displayName,
    organization: admin.organization,
    role: "admin",
  };
}

function readAdmin() {
  return JSON.parse(fs.readFileSync(ADMIN_FILE, "utf8"));
}

function jsonResponse(response, status, payload, headers = {}) {
  response.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    ...headers,
  });
  response.end(JSON.stringify(payload));
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.setEncoding("utf8");
    request.on("data", (chunk) => {
      body += chunk;
      if (body.length > 16_384) {
        reject(new Error("Request body is too large"));
        request.destroy();
      }
    });
    request.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch {
        reject(new Error("Request body must be valid JSON"));
      }
    });
    request.on("error", reject);
  });
}

function checkRateLimit(request, key, max, windowMs) {
  const now = Date.now();
  const client = request.socket.remoteAddress || "unknown";
  const bucketKey = `${key}:${client}`;
  const current = limits.get(bucketKey);
  if (!current || now > current.resetAt) {
    limits.set(bucketKey, { count: 1, resetAt: now + windowMs });
    return true;
  }
  current.count += 1;
  return current.count <= max;
}

function sessionCookie(sessionId) {
  const secure = parseBoolean("COOKIE_SECURE");
  return `mf_session=${sessionId}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secure ? "; Secure" : ""}`;
}

function clearSessionCookie() {
  const secure = parseBoolean("COOKIE_SECURE");
  return `mf_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure ? "; Secure" : ""}`;
}

function getSession(request) {
  const cookie = request.headers.cookie || "";
  const sessionId = cookie
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("mf_session="))
    ?.slice("mf_session=".length);
  if (!sessionId) return null;

  const session = sessions.get(sessionId);
  if (!session || session.expiresAt < Date.now()) {
    sessions.delete(sessionId);
    return null;
  }
  session.expiresAt = Date.now() + SESSION_TTL_MS;
  return { sessionId, session };
}

function sendResetEmail(admin, resetToken) {
  const host = process.env.SMTP_HOST?.trim();
  const user = process.env.SMTP_USER?.trim();
  const password = process.env.SMTP_PASS;
  const sender = process.env.SMTP_FROM?.trim();
  if (!host || !user || !password || !sender) {
    throw new Error("SMTP settings are incomplete; check backend/.env");
  }

  const port = Number(process.env.SMTP_PORT || 587);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("SMTP_PORT must be a valid TCP port");
  }
  const origin = (process.env.APP_ORIGIN || "http://localhost:3000").replace(
    /\/+$/,
    "",
  );
  const resetUrl = `${origin}/html/reset-password.html?token=${encodeURIComponent(resetToken)}`;
  const transporter = nodemailer.createTransport({
    host,
    port,
    secure: parseBoolean("SMTP_SECURE", port === 465),
    auth: { user, pass: password },
  });

  return transporter.sendMail({
    from: sender,
    to: admin.email,
    subject: "Reset your MailForensic AI admin password",
    text: `A password reset was requested for your MailForensic AI admin account.\n\nUse this one-time link within 15 minutes:\n${resetUrl}\n\nIf you did not request this, you can ignore this message.`,
    html: `<p>A password reset was requested for your MailForensic AI admin account.</p><p><a href="${resetUrl}">Reset admin password</a></p><p>This one-time link expires in 15 minutes. If you did not request this, ignore this message.</p>`,
  });
}

async function handleApi(request, response, url) {
  if (request.method === "GET" && url.pathname === "/api/health") {
    jsonResponse(response, 200, { status: "ok" });
    return;
  }

  if (request.method !== "POST") {
    jsonResponse(response, 405, { error: "Method not allowed" });
    return;
  }

  if (!checkRateLimit(request, url.pathname, 10, 60_000)) {
    jsonResponse(response, 429, { error: "Too many requests. Try again shortly." });
    return;
  }

  const body = await readBody(request);

  if (url.pathname === "/api/auth/login") {
    const admin = readAdmin();
    const identity = String(body.username || "").trim().toLowerCase();
    if (
      !identity ||
      !body.password ||
      ![admin.username.toLowerCase(), admin.email.toLowerCase()].includes(identity) ||
      !(await passwordMatches(String(body.password), admin))
    ) {
      jsonResponse(response, 401, { error: "Invalid username or password" });
      return;
    }

    const sessionId = crypto.randomBytes(32).toString("base64url");
    sessions.set(sessionId, {
      expiresAt: Date.now() + SESSION_TTL_MS,
      role: "admin",
    });
    jsonResponse(
      response,
      200,
      { account: safeAdmin(admin) },
      { "Set-Cookie": sessionCookie(sessionId) },
    );
    return;
  }

  if (url.pathname === "/api/auth/forgot-password") {
    if (!checkRateLimit(request, "forgot-password", 4, 15 * 60_000)) {
      jsonResponse(response, 429, { error: "Too many reset requests. Try again later." });
      return;
    }
    const email = String(body.email || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      jsonResponse(response, 400, { error: "Enter a valid email address." });
      return;
    }

    const admin = readAdmin();
    if (email !== admin.email.toLowerCase()) {
      jsonResponse(response, 202, {
        message: "If that address is registered, a reset link will be sent.",
      });
      return;
    }

    const resetToken = crypto.randomBytes(32).toString("base64url");
    admin.resetTokenHash = hashToken(resetToken);
    admin.resetExpiresAt = Date.now() + RESET_TTL_MS;
    saveAdmin(admin);
    try {
      await sendResetEmail(admin, resetToken);
    } catch (error) {
      admin.resetTokenHash = null;
      admin.resetExpiresAt = null;
      saveAdmin(admin);
      console.error("Password reset email delivery failed:", error.message);
      jsonResponse(response, 503, {
        error: "Password reset email could not be sent. Check the SMTP configuration.",
      });
      return;
    }
    jsonResponse(response, 202, {
      message: "If that address is registered, a reset link will be sent.",
    });
    return;
  }

  if (url.pathname === "/api/auth/reset-password") {
    const token = String(body.token || "");
    const password = String(body.password || "");
    if (password.length < PASSWORD_MIN_LENGTH) {
      jsonResponse(response, 400, {
        error: `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`,
      });
      return;
    }

    const admin = readAdmin();
    if (
      !token ||
      !admin.resetTokenHash ||
      !admin.resetExpiresAt ||
      admin.resetExpiresAt < Date.now() ||
      hashToken(token) !== admin.resetTokenHash
    ) {
      jsonResponse(response, 400, {
        error: "This reset link is invalid or expired. Request a new one.",
      });
      return;
    }

    const credential = await hashPassword(password);
    admin.passwordSalt = credential.salt;
    admin.passwordHash = credential.hash;
    admin.resetTokenHash = null;
    admin.resetExpiresAt = null;
    saveAdmin(admin);
    sessions.clear();
    jsonResponse(response, 200, { message: "Admin password updated. Sign in with your new password." });
    return;
  }

  if (url.pathname === "/api/auth/change-password") {
    const currentSession = getSession(request);
    if (!currentSession || currentSession.session.role !== "admin") {
      jsonResponse(response, 401, { error: "Admin sign-in required" });
      return;
    }
    const currentPassword = String(body.currentPassword || "");
    const newPassword = String(body.newPassword || "");
    if (newPassword.length < PASSWORD_MIN_LENGTH) {
      jsonResponse(response, 400, {
        error: `Password must be at least ${PASSWORD_MIN_LENGTH} characters.`,
      });
      return;
    }
    const admin = readAdmin();
    if (!(await passwordMatches(currentPassword, admin))) {
      jsonResponse(response, 401, { error: "Current password is incorrect" });
      return;
    }
    const credential = await hashPassword(newPassword);
    admin.passwordSalt = credential.salt;
    admin.passwordHash = credential.hash;
    saveAdmin(admin);
    jsonResponse(response, 200, { message: "Password updated." });
    return;
  }

  if (url.pathname === "/api/auth/verify-password") {
    const currentSession = getSession(request);
    if (!currentSession || currentSession.session.role !== "admin") {
      jsonResponse(response, 401, { error: "Admin sign-in required" });
      return;
    }
    const admin = readAdmin();
    const valid = await passwordMatches(String(body.password || ""), admin);
    jsonResponse(response, 200, { valid });
    return;
  }

  if (url.pathname === "/api/auth/profile") {
    const currentSession = getSession(request);
    if (!currentSession || currentSession.session.role !== "admin") {
      jsonResponse(response, 401, { error: "Admin sign-in required" });
      return;
    }
    const username = String(body.username || "").trim();
    const displayName = String(body.displayName || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const organization = String(body.organization || "").trim();
    if (!username || username.length > 40 || !displayName || displayName.length > 60) {
      jsonResponse(response, 400, { error: "Username and display name are required." });
      return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      jsonResponse(response, 400, { error: "Enter a valid recovery email address." });
      return;
    }

    const admin = readAdmin();
    admin.username = username;
    admin.displayName = displayName;
    admin.email = email;
    admin.organization = organization.slice(0, 80);
    saveAdmin(admin);
    jsonResponse(response, 200, { account: safeAdmin(admin) });
    return;
  }

  if (url.pathname === "/api/auth/logout") {
    const currentSession = getSession(request);
    if (currentSession) sessions.delete(currentSession.sessionId);
    jsonResponse(response, 200, { message: "Signed out." }, {
      "Set-Cookie": clearSessionCookie(),
    });
    return;
  }

  jsonResponse(response, 404, { error: "API route not found" });
}

function serveStatic(request, response, url) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    response.writeHead(405, { Allow: "GET, HEAD" });
    response.end("Method not allowed");
    return;
  }
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(url.pathname);
  } catch {
    response.writeHead(400);
    response.end("Invalid path");
    return;
  }
  const requestedPath = decodedPath === "/" ? "/html/login.html" : decodedPath;
  const filePath = path.resolve(FRONTEND, `.${requestedPath}`);
  if (!filePath.startsWith(`${FRONTEND}${path.sep}`)) {
    response.writeHead(403);
    response.end("Forbidden");
    return;
  }

  if (
    path.relative(FRONTEND, filePath).toLowerCase() ===
    ACCOUNT_PAGE_RELATIVE_PATH
  ) {
    const currentSession = getSession(request);
    if (!currentSession || currentSession.session.role !== "admin") {
      response.writeHead(302, {
        "Cache-Control": "no-store",
        Location: "/html/overview.html",
      });
      response.end();
      return;
    }
  }

  fs.readFile(filePath, (error, content) => {
    if (error) {
      response.writeHead(error.code === "ENOENT" ? 404 : 500);
      response.end(error.code === "ENOENT" ? "Not found" : "Unable to read file");
      return;
    }
    response.writeHead(200, {
      "Cache-Control": "no-cache",
      "Content-Type": mimeTypes[path.extname(filePath)] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "same-origin",
    });
    response.end(request.method === "HEAD" ? undefined : content);
  });
}

async function main() {
  loadEnvFile();
  await initializeAdmin();
  const server = http.createServer((request, response) => {
    let url;
    try {
      url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
    } catch {
      jsonResponse(response, 400, { error: "Invalid request URL" });
      return;
    }

    if (url.pathname.startsWith("/api/")) {
      handleApi(request, response, url).catch((error) => {
        console.error("Request failed:", error.message);
        if (!response.headersSent) {
          jsonResponse(response, 400, { error: error.message });
        } else {
          response.destroy();
        }
      });
      return;
    }
    serveStatic(request, response, url);
  });

  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || "127.0.0.1";
  server.listen(port, host, () => {
    console.log(`MailForensic AI available at http://${host}:${port}`);
  });
}

main().catch((error) => {
  console.error("Backend startup failed:", error.message);
  process.exitCode = 1;
});
