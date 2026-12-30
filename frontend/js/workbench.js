/* ============================================================
   MAILFORENSIC AI — client-side forensic engine (prototype)
   Implements: header parsing, SPF/DKIM/DMARC read-out, heuristic
   NLP threat scoring, IOC extraction, best-effort IP geolocation,
   correlation graph, relay timeline, SHA-256 hash-chained
   chain-of-custody ledger, PDF / JSON report export.
   Everything runs in-browser; only the Infrastructure stage makes
   an optional outbound lookup, and it degrades gracefully offline.
   ============================================================ */

(function () {
  /* ---------------------------------------------------------
     STATE
  --------------------------------------------------------- */
  const state = {
    caseId: null,
    rawEmail: "",
    evidenceHash: null,
    parsed: null,
    ai: null,
    infra: null,
    risk: null,
    custody: [], // hash-linked ledger
  };
  const CASE_STORAGE_PREFIX = "mailforensic-current-case:";

  function getSessionAccount() {
    try {
      return JSON.parse(
        sessionStorage.getItem("mailforensic-account") || "null",
      );
    } catch {
      return null;
    }
  }

  function getCaseStorageKey() {
    const account = getSessionAccount();
    const username = account?.username;
    return typeof username === "string" && username.trim()
      ? `${CASE_STORAGE_PREFIX}${account.role === "admin" ? "admin" : "user"}:${username
          .trim()
          .toLowerCase()}`
      : null;
  }

  /* ---------------------------------------------------------
     SAMPLE EVIDENCE
  --------------------------------------------------------- */
  const SAMPLES = {
    phish: `Delivered-To: analyst@org-example.com
Return-Path: <bounce@paypa1-secure.com>
Received: from mail.paypa1-secure.com (unknown [185.220.101.47])
        by mx.org-example.com with ESMTP id 7f3a; Tue, 25 Aug 2026 03:14:22 +0000
Received: from smtp-relay.hosting-cheap.ru (smtp-relay.hosting-cheap.ru [45.155.205.12])
        by mail.paypa1-secure.com with ESMTP id 91bd; Tue, 25 Aug 2026 03:13:50 +0000
Authentication-Results: mx.org-example.com;
        spf=fail (sender IP is 185.220.101.47) smtp.mailfrom=paypa1-secure.com;
        dkim=none (message not signed);
        dmarc=fail action=quarantine header.from=paypa1-secure.com
From: "PayPal Account Security" <support@paypa1-secure.com>
Reply-To: recovery-team@secure-verify-paypal.com
To: analyst@org-example.com
Subject: URGENT: Your account will be suspended within 24 hours
Date: Tue, 25 Aug 2026 03:14:00 +0000
Message-ID: <a1b2c3d4@paypa1-secure.com>
Content-Type: text/html; charset="UTF-8"

Dear Valued Customer,

We have detected unusual activity on your account. Your account will be
suspended within 24 hours unless you verify your identity immediately.

Click here to verify your account now: http://185.220.101.47/paypal-verify/login.php
Or visit: https://secure-verify-paypal.com/account/confirm?id=88213

Failure to act immediately will result in permanent suspension of your account.
This is your final notice. Act now to avoid losing access.

Please provide your username, password and card details to restore access.

Regards,
PayPal Account Security Team`,

    bec: `Delivered-To: finance@org-example.com
Return-Path: <ceo.office@0rg-example.com>
Received: from mail-relay-09.freehost-mail.net (198.51.100.77)
        by mx.org-example.com with ESMTP id 4d2e; Wed, 26 Aug 2026 14:02:11 +0000
Authentication-Results: mx.org-example.com;
        spf=softfail smtp.mailfrom=0rg-example.com;
        dkim=none (message not signed);
        dmarc=fail header.from=0rg-example.com
From: "Michael Reyes - CEO" <m.reyes@0rg-example.com>
Reply-To: michael.reyes.ceo@outlook-verify.com
To: finance@org-example.com
Subject: Confidential - urgent wire transfer needed today
Date: Wed, 26 Aug 2026 14:02:00 +0000
Message-ID: <9f8e7d6c@0rg-example.com>
Content-Type: text/plain; charset="UTF-8"

Hi,

I'm in a closed-door meeting and can't take calls right now. I need you to
process a wire transfer of $48,500 to a new vendor before end of day, it's
time sensitive and confidential so please don't discuss with anyone else
on the team yet. Reply here and I'll send the account details.

This needs to be handled quietly and quickly.

Thanks,
Michael`,

    clean: `Delivered-To: harikaran@org-example.com
Return-Path: <notifications@github.com>
Received: from mail-sor-f41.google.com (mail-sor-f41.google.com [209.85.220.41])
        by mx.org-example.com with ESMTPS id 2c1a; Thu, 27 Aug 2026 09:00:03 +0000
Received: from smtp.github.com (smtp.github.com [140.82.112.22])
        by mail-sor-f41.google.com with SMTP id 5b2c; Thu, 27 Aug 2026 08:59:40 +0000
Authentication-Results: mx.org-example.com;
        spf=pass smtp.mailfrom=github.com;
        dkim=pass header.i=@github.com;
        dmarc=pass header.from=github.com
From: "GitHub" <notifications@github.com>
To: harikaran@org-example.com
Subject: [SIH26106] New comment on your issue
Date: Thu, 27 Aug 2026 09:00:00 +0000
Message-ID: <cd1234ef@github.com>
Content-Type: text/plain; charset="UTF-8"

Hi Harikaran,

Someone commented on the issue you opened in the mailforensic-ai repository.

View it here: https://github.com/example-org/mailforensic-ai/issues/14#comment

You are receiving this because you authored the thread.

Thanks,
The GitHub Team`,
  };

  /* ---------------------------------------------------------
     DOM READY
  --------------------------------------------------------- */
  document.addEventListener("DOMContentLoaded", () => {
    const page = document.body.dataset.page;

    const isAuthenticated =
      sessionStorage.getItem("mailforensic-authenticated") === "true";

    if (!isAuthenticated) {
      sessionStorage.removeItem("mailforensic-authenticated");
      window.location.replace("login.html");
      return;
    }

    const account = getSessionAccount();
    if (typeof account?.username !== "string" || !account.username.trim()) {
      sessionStorage.removeItem("mailforensic-authenticated");
      sessionStorage.removeItem("mailforensic-account");
      window.location.replace("login.html");
      return;
    }

    const isAdmin = account.role === "admin";
    document
      .querySelectorAll("#openAccount, .sidenav__item[data-tab='account']")
      .forEach((item) => {
        item.hidden = !isAdmin;
      });

    if (page === "account" && !isAdmin) {
      window.location.replace("overview.html");
      return;
    }

    document.body.classList.add("authenticated");
    restoreCaseState();
    if (page === "add-email" && state.rawEmail) {
      document.getElementById("rawEmail").value = state.rawEmail;
    }
    renderCurrentPage(page);

    const sidenav = document.getElementById("sidenav");
    if (sidenav) {
      const switchUserButton = document.createElement("button");
      switchUserButton.type = "button";
      switchUserButton.className = "sidenav__switch-user";
      switchUserButton.textContent = "Switch user";

      const logoutButton = document.createElement("button");
      logoutButton.type = "button";
      logoutButton.className = "sidenav__logout";
      logoutButton.textContent = "Log out";

      const returnToLogin = async (rememberUsername) => {
        let account = null;
        try {
          account = JSON.parse(
            sessionStorage.getItem("mailforensic-account") || "null",
          );
        } catch {
          account = null;
        }

        if (rememberUsername && account?.username) {
          localStorage.setItem("mailforensic-last-user", account.username);
        } else if (!rememberUsername) {
          localStorage.removeItem("mailforensic-last-user");
        }

        sessionStorage.removeItem("mailforensic-authenticated");
        sessionStorage.removeItem("mailforensic-account");
        try {
          await fetch("/api/auth/logout", {
            method: "POST",
            credentials: "same-origin",
          });
        } catch {
          // Local project accounts can still switch when the optional backend is offline.
        }
        window.location.replace("login.html");
      };

      switchUserButton.addEventListener("click", () =>
        returnToLogin(true),
      );
      logoutButton.addEventListener("click", () => returnToLogin(false));
      sidenav.appendChild(switchUserButton);
      sidenav.appendChild(logoutButton);
    }

    document.querySelectorAll(".sidenav__item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Subtle 3D tilt on cards following cursor
    document.addEventListener("mousemove", (e) => {
      const card = e.target.closest(".card");
      if (!card) return;
      const rect = card.getBoundingClientRect();
      const x = (e.clientX - rect.left) / rect.width - 0.5;
      const y = (e.clientY - rect.top) / rect.height - 0.5;
      card.style.transform = `perspective(900px) translateY(-3px) rotateX(${(-y * 4).toFixed(2)}deg) rotateY(${(x * 4).toFixed(2)}deg)`;
    });
    document.addEventListener(
      "mouseleave",
      (e) => {
        if (e.target.classList && e.target.classList.contains("card")) {
          e.target.style.transform = "";
        }
      },
      true,
    );

    if (page === "add-email") {
      document
        .getElementById("loadPhish")
        .addEventListener("click", () => loadSample("phish"));
      document
        .getElementById("loadBec")
        .addEventListener("click", () => loadSample("bec"));
      document
        .getElementById("loadClean")
        .addEventListener("click", () => loadSample("clean"));
      document.getElementById("clearIntake").addEventListener("click", () => {
        document.getElementById("rawEmail").value = "";
        document.getElementById("intakeStatus").textContent = "";
        document.getElementById("emailFile").value = "";
        document.getElementById("emailFileStatus").textContent =
          "Supported files: .eml and .txt";
      });
      document
        .getElementById("emailFile")
        .addEventListener("change", async (event) => {
          const file = event.target.files?.[0];
          if (!file) return;

          const fileStatus = document.getElementById("emailFileStatus");
          const extension = file.name.toLowerCase().match(/\.[^.]+$/)?.[0];
          if (extension !== ".eml" && extension !== ".txt") {
            fileStatus.textContent = "Choose an .eml or .txt email file.";
            event.target.value = "";
            return;
          }

          try {
            const contents = await file.text();
            if (!contents.trim()) {
              fileStatus.textContent = "The selected file is empty.";
              event.target.value = "";
              return;
            }

            document.getElementById("rawEmail").value = contents;
            document.getElementById("intakeStatus").textContent = "";
            fileStatus.textContent = `Loaded ${file.name}. Review it, then click Check email.`;
          } catch {
            fileStatus.textContent = `Could not read ${file.name}. Choose another file.`;
            event.target.value = "";
          }
        });
      document
        .getElementById("runAnalysis")
        .addEventListener("click", runAnalysis);
    }
  });

  function loadSample(key) {
    document.getElementById("rawEmail").value = SAMPLES[key];
    document.getElementById("emailFile").value = "";
    document.getElementById("emailFileStatus").textContent =
      "Supported files: .eml and .txt";
  }

  function switchTab(tab) {
    const pageNames = {
      intake: "add-email",
      overview: "overview",
      headers: "headers",
      ai: "message-signs",
      infra: "server-location",
      graph: "connection-map",
      timeline: "email-path",
      evidence: "proof-record",
      report: "download-report",
      account: "account",
    };
    window.location.href = `${pageNames[tab] || "add-email"}.html`;
  }

  function saveCaseState() {
    const storageKey = getCaseStorageKey();
    if (!storageKey) return;

    sessionStorage.setItem(
      storageKey,
      JSON.stringify({
        caseId: state.caseId,
        rawEmail: state.rawEmail,
        evidenceHash: state.evidenceHash,
        parsed: state.parsed,
        ai: state.ai,
        infra: state.infra,
        risk: state.risk,
        custody: state.custody,
      }),
    );
  }

  function restoreCaseState() {
    const storageKey = getCaseStorageKey();
    if (!storageKey) return;

    try {
      const saved = JSON.parse(
        sessionStorage.getItem(storageKey) || "null",
      );
      if (!saved) return;
      Object.assign(state, saved);
      if (
        state.parsed &&
        state.parsed.headers &&
        state.parsed.headers.received
      ) {
        state.parsed.headers.received.forEach((h) => {
          if (h.timestamp) h.timestamp = new Date(h.timestamp);
        });
      }
    } catch (error) {
      sessionStorage.removeItem(storageKey);
    }
  }

  function renderCurrentPage(page) {
    if (!state.risk) return;
    renderCaseBar();
    if (page === "overview") renderOverview();
    if (page === "headers") renderHeaders();
    if (page === "message-signs") renderAi();
    if (page === "server-location") renderInfra();
    if (page === "connection-map") renderGraph();
    if (page === "email-path") renderTimeline();
    if (page === "proof-record") renderEvidence();
    if (page === "download-report") renderReport();
  }

  /* ---------------------------------------------------------
     MAIN PIPELINE
  --------------------------------------------------------- */
  async function runAnalysis() {
    const raw = document.getElementById("rawEmail").value.trim();
    const status = document.getElementById("intakeStatus");
    if (!raw) {
      status.textContent = "Paste an email or email details first.";
      status.style.color = "var(--red)";
      return;
    }
    status.style.color = "var(--text-muted)";
    status.textContent = "Reading email details…";

    state.rawEmail = raw;
    state.caseId = generateCaseId();
    state.custody = [];

    // 1. Evidence hash (SHA-256 of raw source) — anchors the custody chain
    state.evidenceHash = await sha256Hex(raw);
    await ledgerEvent(
      "EMAIL_ADDED",
      `Email saved for checking (${raw.length} characters)`,
    );

    // 2. Parse
    state.parsed = parseEmail(raw);
    await ledgerEvent(
      "EMAIL_READ",
      `Found ${state.parsed.headers.received.length} mail server(s), ${state.parsed.iocs.urls.length} link(s), and ${state.parsed.iocs.ips.length} server address(es)`,
    );

    // 3. AI / NLP heuristic pass
    status.textContent = "Checking message warning signs…";
    state.ai = analyzeNlp(state.parsed);
    await ledgerEvent(
      "WARNING_CHECK",
      `Warning sign score ${state.ai.score}/100 across ${state.ai.flags.length} warning(s)`,
    );

    // 4. Infra enrichment (best effort, async)
    status.textContent = "Checking email server details…";
    state.infra = await enrichInfra(state.parsed.iocs.ips);
    await ledgerEvent(
      "SERVER_CHECK",
      `Location found for ${state.infra.results.filter((r) => r.ok).length}/${state.infra.results.length} server address(es)`,
    );

    // 5. Fuse risk score
    state.risk = computeRisk(state.parsed, state.ai, state.infra);
    await ledgerEvent(
      "RISK_CHECK",
      `Danger level ${state.risk.score}/100 — ${state.risk.classLabel}`,
    );

    // 6. Save state and navigate to Overview
    renderCaseBar();

    status.style.color = "var(--green)";
    status.textContent = `Check complete — case ${state.caseId}.`;
    saveCaseState();
    window.location.href = "overview.html";
  }

  function generateCaseId() {
    const d = new Date();
    const stamp = d.toISOString().replace(/[-:T]/g, "").slice(0, 14);
    const rand = Math.floor(Math.random() * 900 + 100);
    return `MF-${stamp}-${rand}`;
  }

  /* ---------------------------------------------------------
     PARSING
  --------------------------------------------------------- */
  function parseEmail(raw) {
    const splitIdx = raw.search(/\r?\n\r?\n/);
    const headerBlock = splitIdx !== -1 ? raw.slice(0, splitIdx) : raw;
    const body = splitIdx !== -1 ? raw.slice(splitIdx).trim() : "";

    // unfold headers (lines starting with whitespace continue previous header)
    const lines = headerBlock.split(/\r?\n/);
    const unfolded = [];
    lines.forEach((line) => {
      if (/^[ \t]/.test(line) && unfolded.length) {
        unfolded[unfolded.length - 1] += " " + line.trim();
      } else {
        unfolded.push(line);
      }
    });

    const headerMap = {}; // lowercase key -> array of values
    unfolded.forEach((line) => {
      const m = line.match(/^([A-Za-z\-]+):\s*(.*)$/);
      if (m) {
        const key = m[1].toLowerCase();
        (headerMap[key] = headerMap[key] || []).push(m[2].trim());
      }
    });

    const get = (k) => (headerMap[k] && headerMap[k][0]) || "";
    const getAll = (k) => headerMap[k] || [];

    // Received chain — extract IP + hostname + timestamp per hop
    const received = getAll("received").map((hop, i) => {
      const ipMatch = hop.match(/\[?((?:\d{1,3}\.){3}\d{1,3})\]?/);
      const hostMatch = hop.match(/from\s+([a-zA-Z0-9.\-]+)/);
      const dateMatch = hop.match(/;\s*(.+)$/);
      let ts = null;
      if (dateMatch) {
        const d = new Date(dateMatch[1].trim());
        if (!isNaN(d.getTime())) ts = d;
      }
      return {
        index: i,
        raw: hop,
        host: hostMatch ? hostMatch[1] : null,
        ip: ipMatch ? ipMatch[1] : null,
        timestamp: ts,
      };
    });

    // Authentication-Results
    const authRaw = getAll("authentication-results").join(" ; ");
    const spf = (authRaw.match(/spf=(\w+)/i) || [, "none"])[1].toLowerCase();
    const dkim = (authRaw.match(/dkim=(\w+)/i) || [, "none"])[1].toLowerCase();
    const dmarc = (authRaw.match(/dmarc=(\w+)/i) || [
      ,
      "none",
    ])[1].toLowerCase();

    const fromHeader = get("from");
    const fromDomain = extractDomain(fromHeader);
    const returnPath = get("return-path");
    const returnDomain = extractDomain(returnPath);
    const replyTo = get("reply-to");
    const replyDomain = extractDomain(replyTo);

    const domainMismatch =
      !!(replyDomain && fromDomain && replyDomain !== fromDomain) ||
      !!(returnDomain && fromDomain && returnDomain !== fromDomain);

    // IOCs — body + headers
    const urlRe = /https?:\/\/[^\s"'<>)]+/g;
    const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
    const urls = Array.from(new Set(body.match(urlRe) || []));
    const bodyIps = body.match(ipRe) || [];
    const headerIps = received.map((r) => r.ip).filter(Boolean);
    const ips = Array.from(new Set([...headerIps, ...bodyIps]));
    const urlDomains = urls.map(extractDomain).filter(Boolean);
    const domains = Array.from(
      new Set(
        [fromDomain, replyDomain, returnDomain, ...urlDomains].filter(Boolean),
      ),
    );

    return {
      headers: {
        from: fromHeader,
        to: get("to"),
        subject: get("subject"),
        date: get("date"),
        messageId: get("message-id"),
        replyTo,
        returnPath,
        received,
      },
      auth: { spf, dkim, dmarc, raw: authRaw },
      domainAlignment: {
        fromDomain,
        replyDomain,
        returnDomain,
        mismatch: domainMismatch,
      },
      body,
      iocs: { urls, ips, domains },
    };
  }

  function extractDomain(str) {
    if (!str) return null;
    const m =
      str.match(/@([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})/) ||
      str.match(/https?:\/\/([a-zA-Z0-9.\-]+)/);
    return m ? m[1].toLowerCase() : null;
  }

  /* ---------------------------------------------------------
     AI / NLP HEURISTIC SIGNAL
     (stand-in for the TF-IDF / ML classifier in the pitch —
      transparent, explainable weighted rules)
  --------------------------------------------------------- */
  const LEXICONS = {
    urgency: {
      weight: 12,
      words: [
        "urgent",
        "immediately",
        "within 24 hours",
        "act now",
        "final notice",
        "suspend",
        "suspended",
        "right away",
        "asap",
        "time sensitive",
        "time-sensitive",
      ],
    },
    credential: {
      weight: 18,
      words: [
        "verify your account",
        "confirm your identity",
        "username and password",
        "password and card",
        "click here to verify",
        "login to confirm",
        "restore access",
      ],
    },
    financial: {
      weight: 16,
      words: [
        "wire transfer",
        "bank details",
        "account number",
        "payment details",
        "invoice attached",
        "routing number",
        "gift card",
      ],
    },
    secrecy: {
      weight: 14,
      words: [
        "don't discuss",
        "do not discuss",
        "confidential",
        "quietly",
        "can't take calls",
        "closed-door",
      ],
    },
    generic_greeting: {
      weight: 6,
      words: [
        "dear customer",
        "dear valued customer",
        "dear user",
        "dear account holder",
      ],
    },
    threat: {
      weight: 10,
      words: [
        "permanent suspension",
        "legal action",
        "account closed",
        "loss of access",
        "failure to act",
      ],
    },
  };

  function analyzeNlp(parsed) {
    const text = (parsed.headers.subject + " \n " + parsed.body).toLowerCase();
    const flags = [];
    let score = 0;

    Object.entries(LEXICONS).forEach(([cat, def]) => {
      def.words.forEach((w) => {
        if (text.includes(w)) {
          score += def.weight;
          flags.push({ category: cat, snippet: w });
        }
      });
    });

    // display-vs-target link mismatch (anchor text like a real bank vs random host)
    const suspiciousTldRe = /\.(ru|top|xyz|zip|country|click|gq|tk)(\/|$)/i;
    parsed.iocs.urls.forEach((u) => {
      if (suspiciousTldRe.test(u)) {
        score += 10;
        flags.push({
          category: "infrastructure",
          snippet: `link uses high-risk TLD: ${u}`,
        });
      }
      if (/^https?:\/\/(?:\d{1,3}\.){3}\d{1,3}/.test(u)) {
        score += 14;
        flags.push({
          category: "infrastructure",
          snippet: `raw-IP link (no domain): ${u}`,
        });
      }
    });

    // brand impersonation via lookalike domain (digit/letter swap, e.g. paypa1)
    const brandTargets = [
      "paypal",
      "microsoft",
      "google",
      "apple",
      "amazon",
      "bankofamerica",
      "office365",
    ];
    const fromDomain = parsed.domainAlignment.fromDomain || "";
    brandTargets.forEach((brand) => {
      const lookalike = fromDomain.replace(/1/g, "l").replace(/0/g, "o");
      if (lookalike.includes(brand) && fromDomain !== `${brand}.com`) {
        score += 20;
        flags.push({
          category: "impersonation",
          snippet: `sender domain "${fromDomain}" mimics "${brand}"`,
        });
      }
    });

    if (parsed.domainAlignment.mismatch) {
      score += 12;
      flags.push({
        category: "alignment",
        snippet: `Reply-To / Return-Path domain differs from From domain`,
      });
    }

    score = Math.min(100, score);

    const categoryTotals = {};
    flags.forEach((f) => {
      categoryTotals[f.category] = (categoryTotals[f.category] || 0) + 1;
    });

    return { score, flags, categoryTotals };
  }

  /* ---------------------------------------------------------
     INFRASTRUCTURE ENRICHMENT (best-effort, offline-safe)
  --------------------------------------------------------- */
  async function enrichInfra(ips) {
    const limited = ips.slice(0, 6);
    const results = await Promise.all(
      limited.map(async (ip) => {
        if (isPrivateIp(ip)) {
          return {
            ip,
            ok: false,
            reason: "private/internal range — not geolocated",
          };
        }
        try {
          const resp = await fetch(
            `https://ip-api.com/json/${ip}?fields=status,country,regionName,city,isp,org,as,query`,
            {
              signal: AbortSignal.timeout
                ? AbortSignal.timeout(4000)
                : undefined,
            },
          );
          if (!resp.ok) throw new Error("bad response");
          const data = await resp.json();
          if (data.status !== "success") throw new Error("lookup failed");
          return {
            ip,
            ok: true,
            country: data.country,
            region: data.regionName,
            city: data.city,
            isp: data.isp,
            org: data.org,
            asn: data.as,
          };
        } catch (e) {
          return {
            ip,
            ok: false,
            reason: "lookup unavailable (offline demo mode / rate limit)",
          };
        }
      }),
    );
    return { results };
  }

  function isPrivateIp(ip) {
    return /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[0-1])\.|^127\./.test(ip);
  }

  /* ---------------------------------------------------------
     RISK FUSION
  --------------------------------------------------------- */
  function computeRisk(parsed, ai, infra) {
    let score = 0;
    const contributors = [];

    // Auth failures
    const authPenalty = {
      pass: 0,
      none: 6,
      neutral: 8,
      softfail: 14,
      fail: 22,
      permerror: 10,
      temperror: 6,
    };
    const authContributorText = {
      spf: {
        fail: "The server that sent this email is not allowed",
        softfail: "The server that sent this email is not clearly allowed",
        none: "No sender server check was found",
        neutral: "No clear rule for this sender server",
        permerror: "Sender server check had an error",
        temperror: "Sender server check had an error",
      },
      dkim: {
        fail: "The email security stamp is invalid",
        none: "No email security stamp was found",
        neutral: "No email security stamp was found",
        permerror: "Email security stamp had an error",
        temperror: "Email security stamp had an error",
      },
      dmarc: {
        fail: "The sender name and server do not match",
        none: "No fake-sender rule was found",
        neutral: "No fake-sender rule was found",
        permerror: "Fake-sender rule had an error",
        temperror: "Fake-sender rule had an error",
      },
    };
    ["spf", "dkim", "dmarc"].forEach((k) => {
      const v = parsed.auth[k];
      const p = authPenalty[v] ?? 8;
      if (p > 0) {
        score += p;
        const label =
          (authContributorText[k] && authContributorText[k][v]) ||
          `${k.toUpperCase()} check failed`;
        contributors.push({ label, weight: p });
      }
    });

    // NLP signal contributes at 0.5x into the fused score, capped
    const nlpContribution = Math.round(ai.score * 0.5);
    score += nlpContribution;
    if (nlpContribution)
      contributors.push({
        label: `Found ${ai.flags.length} warning word(s) or trick(s) in the message`,
        weight: nlpContribution,
      });

    // Domain alignment mismatch
    if (parsed.domainAlignment.mismatch) {
      score += 8;
      contributors.push({
        label: "The reply address does not match the sender",
        weight: 8,
      });
    }

    // raw IP relay right before delivery
    if (
      parsed.headers.received[0] &&
      parsed.headers.received[0].ip &&
      !isPrivateIp(parsed.headers.received[0].ip)
    ) {
      score += 4;
      contributors.push({
        label: "Sent directly from an unknown computer",
        weight: 4,
      });
    }

    score = Math.max(0, Math.min(100, score));

    let classLabel, level;
    if (score >= 65) {
      classLabel = ai.flags.some(
        (f) => f.category === "financial" || f.category === "secrecy",
      )
        ? "Very risky — fake money request"
        : "Very risky — fake email";
      level = "high";
    } else if (score >= 35) {
      classLabel = "Suspicious — be careful";
      level = "medium";
    } else {
      classLabel = "Low risk — likely safe";
      level = "low";
    }

    return { score, classLabel, level, contributors };
  }

  /* ---------------------------------------------------------
     RENDER: CASE BAR
  --------------------------------------------------------- */
  function renderCaseBar() {
    document.getElementById("caseId").textContent = state.caseId;
    document.getElementById("caseHash").textContent = shortHash(
      state.evidenceHash,
    );
    document.getElementById("riskScore").textContent = state.risk.score;
    document.getElementById("riskClass").textContent = state.risk.classLabel;
    const ring = document.getElementById("riskRing");
    ring.dataset.level = state.risk.level;
  }

  function shortHash(h) {
    return h ? h.slice(0, 10) + "…" + h.slice(-8) : "—";
  }

  /* ---------------------------------------------------------
     RENDER: OVERVIEW
  --------------------------------------------------------- */
  function renderOverview() {
    const el = document.getElementById("overviewGrid");
    const p = state.parsed,
      r = state.risk,
      ai = state.ai;

    el.innerHTML = `
      <div class="card">
        <div class="card__label">Risk score</div>
        <div class="card__value" style="color:${riskColor(r.level)}">${r.score}<span style="font-size:14px;color:var(--text-dim)"> /100</span></div>
        <div class="card__sub">${r.classLabel}</div>
      </div>
      <div class="card">
        <div class="card__label">Sender check result</div>
        <div class="card__value" style="font-size:13px; display:flex; flex-wrap:wrap; gap:6px;">
          ${authBadge("Server check", p.auth.spf)} ${authBadge("Email stamp", p.auth.dkim)} ${authBadge("Name rule", p.auth.dmarc)}
        </div>
        <div class="card__sub">Sender: ${escapeHtml(p.domainAlignment.fromDomain || "unknown")}</div>
      </div>
      <div class="card">
        <div class="card__label">Mail servers found</div>
        <div class="card__value">${p.headers.received.length}</div>
        <div class="card__sub">${p.iocs.ips.length} server address(es) · ${p.iocs.domains.length} website(s)</div>
      </div>

      <div class="card card--span3">
        <div class="card__label">Why this result was given</div>
        ${
          r.contributors
            .map(
              (c) => `
          <div class="signal-bar-row">
            <div class="signal-label">${escapeHtml(c.label)}</div>
            <div class="signal-bar-track"><div class="signal-bar-fill" style="width:${Math.min(100, c.weight * 3)}%; background:${riskColor(r.level)}"></div></div>
            <div class="signal-bar-val">+${c.weight}</div>
          </div>
        `,
            )
            .join("") ||
          '<div class="empty-state">No risk contributors identified.</div>'
        }
      </div>

      <div class="card card--span2">
        <div class="card__label">Email summary</div>
        <table class="kv-table">
          <tr><td>Subject</td><td>${escapeHtml(p.headers.subject || "—")}</td></tr>
          <tr><td>From</td><td>${escapeHtml(p.headers.from || "—")}</td></tr>
          <tr><td>Reply-To</td><td>${escapeHtml(p.headers.replyTo || "— (none present)")}</td></tr>
          <tr><td>To</td><td>${escapeHtml(p.headers.to || "—")}</td></tr>
          <tr><td>Date</td><td>${escapeHtml(p.headers.date || "—")}</td></tr>
          <tr><td>Message-ID</td><td>${escapeHtml(p.headers.messageId || "—")}</td></tr>
        </table>
      </div>
      <div class="card">
        <div class="card__label">Most important warning signs</div>
        ${
          Object.entries(ai.categoryTotals)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 5)
            .map(
              ([cat, n]) => `
          <div style="display:flex;justify-content:space-between;font-size:12.5px;padding:6px 0;border-bottom:1px solid var(--line-soft);">
            <span style="color:var(--text-muted);text-transform:capitalize">${cat.replace("_", " ").replace("credential", "password request").replace("impersonation", "fake brand").replace("infrastructure", "suspicious server")}</span><span class="mono">${n}</span>
          </div>`,
            )
            .join("") || '<div class="card__sub">No warning words found.</div>'
        }
      </div>
    `;
  }

  function riskColor(level) {
    return level === "high"
      ? "var(--red)"
      : level === "medium"
        ? "var(--amber)"
        : "var(--green)";
  }
  function simpleAuthStatus(val) {
    if (val === "pass") return "OK";
    if (val === "fail") return "Failed";
    if (val === "softfail") return "Weak";
    if (val === "none") return "Missing";
    if (val === "neutral") return "Unclear";
    return "Error";
  }
  function authBadge(name, val) {
    const cls =
      val === "pass"
        ? "badge--pass"
        : val === "fail" || val === "softfail"
          ? "badge--fail"
          : "badge--warn";
    return `<span class="badge ${cls}">${name}: ${simpleAuthStatus(val)}</span>`;
  }

  /* ---------------------------------------------------------
     RENDER: HEADERS / AUTH
  --------------------------------------------------------- */
  function renderHeaders() {
    const p = state.parsed;
    const authDesc = {
      spf: {
        pass: "This sender server is allowed to send email for this name.",
        fail: "This sender server is NOT allowed — the email may be fake.",
        softfail: "This sender server is not clearly allowed.",
        none: "No SPF check was found.",
        neutral: "The name makes no clear sender rule.",
      },
      dkim: {
        pass: "The email has a valid security stamp and was not changed.",
        none: "The email had no security stamp.",
        fail: "The security stamp is present but is invalid.",
      },
      dmarc: {
        pass: "The sender name and email server match correctly.",
        fail: "The sender name and email server do not match — it may be fake.",
        none: "No DMARC rule was found.",
      },
    };
    const authTitles = {
      spf: "Allowed Sender (SPF)",
      dkim: "Email Stamp (DKIM)",
      dmarc: "Name Match Rule (DMARC)",
    };
    const el = document.getElementById("headersContent");
    el.innerHTML = `
      <div class="auth-grid">
        ${["spf", "dkim", "dmarc"]
          .map((k) => {
            const v = p.auth[k];
            const cls =
              v === "pass"
                ? "badge--pass"
                : v === "fail" || v === "softfail"
                  ? "badge--fail"
                  : "badge--warn";
            const desc =
              (authDesc[k] && (authDesc[k][v] || authDesc[k].none)) ||
              "No data.";
            return `<div class="auth-card card">
            <h3>${authTitles[k]}</h3>
            <span class="badge ${cls}">${simpleAuthStatus(v)}</span>
            <p>${desc}</p>
          </div>`;
          })
          .join("")}
      </div>

      <div class="section-title">Sender name match</div>
      <table class="kv-table">
        <tr><td>Sender website name</td><td>${escapeHtml(p.domainAlignment.fromDomain || "—")}</td></tr>
        <tr><td>Return website name</td><td>${escapeHtml(p.domainAlignment.returnDomain || "—")}</td></tr>
        <tr><td>Reply website name</td><td>${escapeHtml(p.domainAlignment.replyDomain || "—")}</td></tr>
        <tr><td>Name match</td><td>${p.domainAlignment.mismatch ? '<span class="badge badge--fail">Names do not match</span>' : '<span class="badge badge--pass">Names match</span>'}</td></tr>
      </table>

      <div class="section-title">Sender check details</div>
      <div class="hash-block" style="color:var(--text-muted)">${escapeHtml(p.auth.raw || "No sender check details were found.")}</div>

      <div class="section-title">Email servers passed through (${p.headers.received.length})</div>
      <table class="kv-table">
        ${
          p.headers.received
            .map(
              (h, i) => `<tr>
            <td>Hop ${i + 1}${i === 0 ? " (nearest)" : ""}</td>
            <td>${escapeHtml(h.host || "unknown host")} ${h.ip ? `— <span style="color:var(--blue)">${h.ip}</span>` : ""} ${h.timestamp ? `<br><span style="color:var(--text-dim)">${h.timestamp.toUTCString()}</span>` : ""}</td>
          </tr>`,
            )
            .join("") ||
          '<tr><td colspan="2">No Received headers found.</td></tr>'
        }
      </table>
    `;
  }

  /* ---------------------------------------------------------
     RENDER: AI / NLP
  --------------------------------------------------------- */
  function renderAi() {
    const ai = state.ai;
    const el = document.getElementById("aiContent");
    const catNames = {
      urgency: "Rushes you",
      credential: "Asks for password",
      financial: "Asks for money",
      secrecy: "Asks to keep secret",
      generic_greeting: "No real name used",
      threat: "Uses threats",
      infrastructure: "Suspicious link/server",
      impersonation: "Fake brand name",
      alignment: "Sender name mismatch",
    };

    el.innerHTML = `
      <div class="card" style="margin-bottom:20px;">
        <div class="card__label">Warning sign score</div>
        <div class="card__value" style="color:${ai.score >= 50 ? "var(--red)" : ai.score >= 25 ? "var(--amber)" : "var(--green)"}">${ai.score}<span style="font-size:14px;color:var(--text-dim)"> /100</span></div>
        <div class="card__sub">${ai.flags.length} warning(s) found</div>
      </div>

      <div class="section-title">Warning sign details</div>
      ${
        Object.entries(ai.categoryTotals)
          .map(
            ([cat, n]) => `
        <div class="signal-bar-row">
          <div class="signal-label">${catNames[cat] || cat}</div>
          <div class="signal-bar-track"><div class="signal-bar-fill" style="width:${Math.min(100, n * 22)}%"></div></div>
          <div class="signal-bar-val">${n}</div>
        </div>`,
          )
          .join("") ||
        '<div class="empty-state">No warning signs were found in this message.</div>'
      }

      <div class="section-title">Warning details found</div>
      <div class="flag-list">
        ${
          ai.flags
            .map(
              (f) =>
                `<div class="flag-item"><span class="dot dot--warn"></span><div><strong>${catNames[f.category] || f.category}:</strong> <span class="snippet">"${escapeHtml(f.snippet)}"</span></div></div>`,
            )
            .join("") ||
          '<div class="empty-state">No warning words found.</div>'
        }
      </div>
      <p style="font-size:11.5px;color:var(--text-dim);margin-top:18px;">
        Warning words and tricks add to the risk score.
      </p>
    `;
  }

  /* ---------------------------------------------------------
     RENDER: INFRASTRUCTURE
  --------------------------------------------------------- */
  function renderInfra() {
    const el = document.getElementById("infraContent");
    const infra = state.infra;
    if (!infra.results.length) {
      el.innerHTML =
        '<div class="empty-state">No server addresses were found in the email.</div>';
      return;
    }
    el.innerHTML =
      infra.results
        .map((r) => {
          if (!r.ok) {
            return `<div class="ip-card">
          <div><div class="ip-addr">${r.ip}</div><div class="ip-meta">${escapeHtml(r.reason)}</div></div>
          <div class="ip-geo"><span class="badge badge--neutral">no context</span></div>
        </div>`;
          }
          return `<div class="ip-card">
        <div><div class="ip-addr">${r.ip}</div><div class="ip-meta">${escapeHtml(r.isp || "")} ${r.asn ? "· " + escapeHtml(r.asn) : ""}</div></div>
        <div class="ip-geo"><strong>${escapeHtml(r.city || "")}${r.city && r.region ? ", " : ""}${escapeHtml(r.region || "")}</strong>${escapeHtml(r.country || "")}</div>
      </div>`;
        })
        .join("") +
      `<p style="font-size:11.5px;color:var(--text-dim);margin-top:14px;">
      This shows the server's location, not who the sender really is. VPNs, proxies, and rented servers
      can make the location misleading. Location details may not be available when this page is offline.
    </p>`;
  }

  /* ---------------------------------------------------------
     RENDER: CORRELATION GRAPH (SVG)
  --------------------------------------------------------- */
  function renderGraph() {
    const el = document.getElementById("graphContent");
    const p = state.parsed;
    const nodes = [];
    const edges = [];

    nodes.push({
      id: "email",
      label: "This Email\n" + truncate(p.headers.subject || "(no subject)", 22),
      type: "email",
    });
    p.headers.received.slice(0, 4).forEach((h, i) => {
      const id = "hop" + i;
      nodes.push({
        id,
        label: h.host || h.ip || "Mail server",
        type: i === p.headers.received.length - 1 ? "origin" : "relay",
      });
      edges.push({ from: i === 0 ? "email" : "hop" + (i - 1), to: id });
    });
    const domainNodes = p.iocs.domains.slice(0, 5);
    domainNodes.forEach((d, i) => {
      const id = "dom" + i;
      const risky = state.ai.flags.some((f) => f.snippet.includes(d));
      nodes.push({ id, label: d, type: risky ? "risk" : "domain" });
      edges.push({ from: "email", to: id });
    });

    el.innerHTML = `<div class="graph-wrap">${buildGraphSvg(nodes, edges)}</div>
      <div class="graph-legend">
        <span><span class="dot" style="background:var(--amber)"></span> This email</span>
        <span><span class="dot" style="background:var(--blue)"></span> Passed through server</span>
        <span><span class="dot" style="background:var(--red)"></span> First server or risky link</span>
        <span><span class="dot" style="background:var(--text-dim)"></span> Website link in email</span>
      </div>`;
  }

  function buildGraphSvg(nodes, edges) {
    const W = 900,
      colGap = 190;
    const pos = {};
    let hopI = 0,
      domI = 0;
    nodes.forEach((n) => {
      if (n.type === "email") {
        pos[n.id] = { x: 90, y: 160 };
      } else if (n.type === "relay" || n.type === "origin") {
        pos[n.id] = { x: 90 + colGap * (hopI + 1), y: 80 };
        hopI++;
      } else {
        pos[n.id] = { x: 90 + colGap * (domI + 1), y: 260 };
        domI++;
      }
    });
    const H = 340;

    const colorFor = (t) =>
      t === "email"
        ? "var(--amber)"
        : t === "origin" || t === "risk"
          ? "var(--red)"
          : t === "relay"
            ? "var(--blue)"
            : "var(--text-dim)";

    const edgeSvg = edges
      .map((e) => {
        const a = pos[e.from],
          b = pos[e.to];
        if (!a || !b) return "";
        return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#33393f" stroke-width="1.5" />`;
      })
      .join("");

    const nodeSvg = nodes
      .map((n) => {
        const c = pos[n.id];
        if (!c) return "";
        const color = colorFor(n.type);
        const lines = String(n.label).split("\n");
        return `<g>
        <circle cx="${c.x}" cy="${c.y}" r="9" fill="${color}" />
        ${lines.map((l, i) => `<text x="${c.x}" y="${c.y + 22 + i * 13}" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#B7BCC3">${escapeHtml(truncate(l, 20))}</text>`).join("")}
      </g>`;
      })
      .join("");

    return `<svg viewBox="0 0 ${W} ${H}" width="100%" style="max-width:900px;display:block;margin:0 auto;">${edgeSvg}${nodeSvg}</svg>`;
  }

  function truncate(s, n) {
    s = String(s);
    return s.length > n ? s.slice(0, n - 1) + "…" : s;
  }

  /* ---------------------------------------------------------
     RENDER: TIMELINE
  --------------------------------------------------------- */
  function renderTimeline() {
    const el = document.getElementById("timelineContent");
    const hops = state.parsed.headers.received;
    if (!hops.length) {
      el.innerHTML =
        '<div class="empty-state">No email travel details were found.</div>';
      return;
    }
    const ordered = [...hops].reverse();
    el.innerHTML = `<div class="timeline">
      ${ordered
        .map(
          (h, i) => `
        <div class="timeline-item ${i === 0 ? "is-origin" : ""}">
          <div class="t-when">${h.timestamp ? h.timestamp.toUTCString() : "timestamp unavailable"}</div>
          <div class="t-hop">${i === 0 ? "Origin hop — " : "Relay hop — "}${escapeHtml(h.host || "unknown host")}</div>
          <div class="t-detail">${h.ip ? h.ip : "server address unavailable"}${i === 0 ? "  ·  where the email first appears to have started" : ""}</div>
        </div>
      `,
        )
        .join("")}
    </div>`;
  }

  /* ---------------------------------------------------------
     RENDER: EVIDENCE / CHAIN OF CUSTODY
  --------------------------------------------------------- */
  function renderEvidence() {
    const el = document.getElementById("evidenceContent");
    el.innerHTML = `
      <div class="section-title">Unique email fingerprint</div>
      <div class="hash-block">${state.evidenceHash}</div>

      <div class="section-title">Found links and server addresses</div>
      <table class="kv-table">
        <tr><td>URLs</td><td>${state.parsed.iocs.urls.map(escapeHtml).join("<br>") || "— none —"}</td></tr>
        <tr><td>Server addresses</td><td>${state.parsed.iocs.ips.join("<br>") || "— none —"}</td></tr>
        <tr><td>Domains</td><td>${state.parsed.iocs.domains.map(escapeHtml).join("<br>") || "— none —"}</td></tr>
      </table>

      <div class="section-title">Change record</div>
      ${state.custody
        .map(
          (entry) => `
        <div class="ticket">
          <div class="ticket__main">
            <div class="ticket__title">${entry.action.replace(/_/g, " ")}</div>
            <div class="ticket__meta">${entry.time}</div>
            <div style="font-size:12px;color:var(--text-muted);margin-top:6px;">${escapeHtml(entry.detail)}</div>
            <div class="ticket__hash">entry hash · ${shortHash(entry.hash)}</div>
          </div>
          <div class="ticket__stub">
            <div class="seq">${String(entry.seq).padStart(2, "0")}</div>
            <div class="seq-label">Record number</div>
          </div>
        </div>
      `,
        )
        .join("")}
      <p style="font-size:11.5px;color:var(--text-dim);margin-top:8px;">
        Each record includes the previous record, so any old change can be detected. This does not
        need an internet account or a public blockchain.
      </p>
    `;
  }

  async function ledgerEvent(action, detail) {
    const prevHash = state.custody.length
      ? state.custody[state.custody.length - 1].hash
      : state.evidenceHash;
    const time = new Date().toISOString();
    const seq = state.custody.length + 1;
    const payload = `${state.caseId}|${seq}|${action}|${detail}|${time}|${prevHash}`;
    const hash = await sha256Hex(payload);
    state.custody.push({ seq, action, detail, time, prevHash, hash });
  }

  /* ---------------------------------------------------------
     RENDER: REPORT
  --------------------------------------------------------- */
  function renderReport() {
    const el = document.getElementById("reportContent");
    const p = state.parsed,
      r = state.risk;
    el.innerHTML = `
      <div class="report-actions">
        <button class="btn btn--primary" id="exportPdf">Export PDF report</button>
        <button class="btn btn--ghost" id="exportJson">Download data file</button>
      </div>
      <div class="report-preview" id="reportPreview">
        <h2>MailForensic AI — Case Report</h2>
        <div class="rp-meta">Case ${state.caseId} · Generated ${new Date().toUTCString()} · Evidence hash ${shortHash(state.evidenceHash)}</div>

        <h4>Final result</h4>
        <p><strong>${r.classLabel}</strong> — fused risk score ${r.score}/100.</p>

        <h4>Message details</h4>
        <table>
          <tr><td>Subject</td><td>${escapeHtml(p.headers.subject || "—")}</td></tr>
          <tr><td>From</td><td>${escapeHtml(p.headers.from || "—")}</td></tr>
          <tr><td>Reply-To</td><td>${escapeHtml(p.headers.replyTo || "—")}</td></tr>
          <tr><td>Date</td><td>${escapeHtml(p.headers.date || "—")}</td></tr>
          <tr><td>SPF / DKIM / DMARC</td><td>${p.auth.spf} / ${p.auth.dkim} / ${p.auth.dmarc}</td></tr>
        </table>

        <h4>Key findings</h4>
        <ul>
          ${r.contributors.map((c) => `<li>${escapeHtml(c.label)} (+${c.weight})</li>`).join("")}
        </ul>

        <h4>Found links and server addresses</h4>
        <p>${p.iocs.urls.length} link(s), ${p.iocs.ips.length} server address(es), and ${p.iocs.domains.length} website(s) found. Download the data file for the full list.</p>

        <h4>Proof record</h4>
        <p>${state.custody.length} change records linked to the email fingerprint.</p>
      </div>
    `;
    document.getElementById("exportPdf").addEventListener("click", exportPdf);
    document.getElementById("exportJson").addEventListener("click", exportJson);
  }

  function exportPdf() {
    if (!window.jspdf) {
      alert("The PDF tool could not load. Please use the data file instead.");
      return;
    }
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: "pt", format: "a4" });
    const p = state.parsed,
      r = state.risk;
    let y = 50;
    doc.setFont("helvetica", "bold");
    doc.setFontSize(16);
    doc.text("MailForensic AI — Case Report", 40, y);
    y += 22;
    doc.setFont("helvetica", "normal");
    doc.setFontSize(9);
    doc.setTextColor(100);
    doc.text(
      `Case ${state.caseId}  ·  Generated ${new Date().toUTCString()}`,
      40,
      y,
    );
    y += 14;
    doc.text(`Evidence hash: ${state.evidenceHash}`, 40, y);
    y += 24;

    doc.setTextColor(0);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(12);
    doc.text(`Result: ${r.classLabel}  (${r.score}/100)`, 40, y);
    y += 20;

    doc.setFont("helvetica", "bold");
    doc.setFontSize(11);
    doc.text("Message details", 40, y);
    y += 16;
    doc.setFont("helvetica", "normal");
    doc.setFontSize(9.5);
    [
      ["Subject", p.headers.subject],
      ["From", p.headers.from],
      ["Reply-To", p.headers.replyTo],
      ["Date", p.headers.date],
      [
        "SPF / DKIM / DMARC",
        `${p.auth.spf} / ${p.auth.dkim} / ${p.auth.dmarc}`,
      ],
    ].forEach(([k, v]) => {
      doc.text(`${k}: ${v || "—"}`, 40, y);
      y += 14;
    });

    y += 8;
    doc.setFont("helvetica", "bold");
    doc.setFontSize(11);
    doc.text("Key risk contributors", 40, y);
    y += 16;
    doc.setFont("helvetica", "normal");
    doc.setFontSize(9.5);
    r.contributors.forEach((c) => {
      doc.text(`• ${c.label}  (+${c.weight})`, 44, y);
      y += 14;
    });

    y += 8;
    doc.setFont("helvetica", "bold");
    doc.setFontSize(11);
    doc.text("Links and server addresses", 40, y);
    y += 16;
    doc.setFont("helvetica", "normal");
    doc.setFontSize(9);
    const iocLines = [
      ...p.iocs.urls.map((u) => `URL: ${u}`),
      ...p.iocs.ips.map((i) => `IP: ${i}`),
      ...p.iocs.domains.map((d) => `Domain: ${d}`),
    ];
    iocLines.slice(0, 20).forEach((l) => {
      if (y > 780) {
        doc.addPage();
        y = 50;
      }
      doc.text(l, 44, y);
      y += 13;
    });

    y += 10;
    if (y > 760) {
      doc.addPage();
      y = 50;
    }
    doc.setFont("helvetica", "bold");
    doc.setFontSize(11);
    doc.text("Proof record", 40, y);
    y += 16;
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8.5);
    state.custody.forEach((e) => {
      if (y > 780) {
        doc.addPage();
        y = 50;
      }
      doc.text(`#${e.seq} ${e.action}  ${e.time}`, 44, y);
      y += 11;
      doc.setTextColor(120);
      doc.text(`hash ${e.hash}`, 44, y);
      doc.setTextColor(0);
      y += 14;
    });

    doc.save(`${state.caseId}_report.pdf`);
  }

  function exportJson() {
    const pkg = {
      caseId: state.caseId,
      generatedAt: new Date().toISOString(),
      evidenceHash: state.evidenceHash,
      risk: state.risk,
      auth: state.parsed.auth,
      headers: {
        from: state.parsed.headers.from,
        replyTo: state.parsed.headers.replyTo,
        returnPath: state.parsed.headers.returnPath,
        subject: state.parsed.headers.subject,
        date: state.parsed.headers.date,
        messageId: state.parsed.headers.messageId,
        receivedChain: state.parsed.headers.received.map((h) => ({
          host: h.host,
          ip: h.ip,
          timestamp: h.timestamp ? h.timestamp.toISOString() : null,
        })),
      },
      ai: state.ai,
      infrastructure: state.infra.results,
      iocs: state.parsed.iocs,
      chainOfCustody: state.custody,
    };
    const blob = new Blob([JSON.stringify(pkg, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${state.caseId}_evidence.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  /* ---------------------------------------------------------
     UTILITIES
  --------------------------------------------------------- */
  async function sha256Hex(str) {
    const enc = new TextEncoder().encode(str);
    const buf = await crypto.subtle.digest("SHA-256", enc);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function escapeHtml(s) {
    return String(s ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    );
  }
})();
