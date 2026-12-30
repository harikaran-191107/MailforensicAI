const CREATED_ACCOUNTS_KEY = "mailforensic-created-accounts";
const ACCOUNT_PROFILE_KEY = "mailforensic-account-profile";
const LOGIN_HISTORY_KEY = "mailforensic-login-history";

function readJson(key, fallback) {
  try {
    return JSON.parse(localStorage.getItem(key) || JSON.stringify(fallback));
  } catch {
    return fallback;
  }
}

function getCreatedAccounts() {
  return readJson(CREATED_ACCOUNTS_KEY, []);
}

function removeRequestedAccounts() {
  const cleanupKey = "mailforensic-removed-accounts-v1";
  if (localStorage.getItem(cleanupKey) === "done") return;

  const removedUsernames = new Set(["harikaran", "hari"]);
  const matchesRemovedAccount = (account) =>
    [account?.username, account?.name, account?.displayName].some(
      (value) =>
        typeof value === "string" &&
        removedUsernames.has(value.trim().toLowerCase()),
    );

  const accounts = getCreatedAccounts();
  if (Array.isArray(accounts)) {
    localStorage.setItem(
      CREATED_ACCOUNTS_KEY,
      JSON.stringify(accounts.filter((account) => !matchesRemovedAccount(account))),
    );
  }

  const history = readJson(LOGIN_HISTORY_KEY, []);
  if (Array.isArray(history)) {
    localStorage.setItem(
      LOGIN_HISTORY_KEY,
      JSON.stringify(
        history.filter(
          (entry) =>
            typeof entry?.username !== "string" ||
            !removedUsernames.has(entry.username.trim().toLowerCase()),
        ),
      ),
    );
  }

  if (matchesRemovedAccount(readJson(ACCOUNT_PROFILE_KEY, null))) {
    localStorage.removeItem(ACCOUNT_PROFILE_KEY);
  }

  const lastUsername = localStorage.getItem("mailforensic-last-user");
  if (lastUsername && removedUsernames.has(lastUsername.trim().toLowerCase())) {
    localStorage.removeItem("mailforensic-last-user");
  }
  localStorage.setItem(cleanupKey, "done");
}

function getLocationDetails() {
  return new Promise((resolve) => {
    if (!navigator.geolocation) {
      resolve({
        place: "Location unavailable",
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown",
      });
      return;
    }

    const timeoutId = window.setTimeout(() => {
      resolve({
        place: "Location permission timed out",
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown",
      });
    }, 5000);

    navigator.geolocation.getCurrentPosition(
      (position) => {
        window.clearTimeout(timeoutId);
        resolve({
          latitude: position.coords.latitude,
          longitude: position.coords.longitude,
          accuracyMeters: Math.round(position.coords.accuracy),
          place: `${position.coords.latitude.toFixed(5)}, ${position.coords.longitude.toFixed(5)}`,
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown",
        });
      },
      () => {
        window.clearTimeout(timeoutId);
        resolve({
          place: "Location not provided",
          timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown",
        });
      },
      { enableHighAccuracy: true, timeout: 4500, maximumAge: 300000 },
    );
  });
}

function recordLogin(account) {
  const history = readJson(LOGIN_HISTORY_KEY, []);
  const entry = {
    username: account.username,
    status: "SIGNED IN",
    timestamp: new Date().toISOString(),
  };

  getLocationDetails().then((location) => {
    history.unshift({ ...entry, location });
    localStorage.setItem(
      LOGIN_HISTORY_KEY,
      JSON.stringify(history.slice(0, 100)),
    );
  });
}

document.addEventListener("DOMContentLoaded", () => {
  const $ = (id) => document.getElementById(id);
  const toggleLamp = () => {
    const lit = document.body.dataset.lit !== "true";
    document.body.dataset.lit = String(lit);
    document.documentElement.dataset.lit = String(lit);
    localStorage.setItem("mailforensic-lamp", lit ? "on" : "off");
    $("litBtn").textContent = lit ? "Lamp: On" : "Lamp: Off";
    $("litBtn").setAttribute("aria-pressed", String(lit));
  };

  sessionStorage.removeItem("mailforensic-authenticated");
  sessionStorage.removeItem("mailforensic-account");
  sessionStorage.removeItem("mailforensic-current-case");
  $("authForm").reset();
  removeRequestedAccounts();

  const savedUsernames = new Map();
  const addUser = (account) => {
    if (typeof account?.username !== "string" || !account.username.trim()) {
      return;
    }
    const username = account.username.trim();
    const key = username.toLowerCase();
    if (!savedUsernames.has(key)) {
      savedUsernames.set(key, username);
    }
  };

  getCreatedAccounts().forEach(addUser);
  addUser(readJson(ACCOUNT_PROFILE_KEY, null));

  const userSelect = $("loginUserSelect");
  savedUsernames.forEach((username) => {
    const option = document.createElement("option");
    option.value = username;
    option.textContent = username;
    userSelect.appendChild(option);
  });

  const lastUsername = localStorage.getItem("mailforensic-last-user");
  if (lastUsername) {
    const lastOption = Array.from(userSelect.options).find(
      (option) => option.value.toLowerCase() === lastUsername.toLowerCase(),
    );
    if (lastOption) {
      userSelect.value = lastOption.value;
      $("emailIn").value = lastOption.value;
    }
  } else if (userSelect.value) {
    $("emailIn").value = userSelect.value;
  }

  userSelect.addEventListener("change", () => {
    if (userSelect.value) {
      $("emailIn").value = userSelect.value;
      $("emailIn").dispatchEvent(new Event("input", { bubbles: true }));
    }
  });

  $("litBtn").addEventListener("click", toggleLamp);
  $("cordBtn").addEventListener("click", toggleLamp);
  $("cordBtn").addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      toggleLamp();
    }
  });

  $("eyeBtn").addEventListener("click", () => {
    const show = $("passIn").type === "password";
    $("passIn").type = show ? "text" : "password";
    $("eyeBtn").textContent = show ? "Hide" : "Show";
    $("eyeBtn").setAttribute("aria-pressed", String(show));
  });

  ["emailIn", "passIn"].forEach((id) => {
    $(id).addEventListener("input", () => {
      $("emailField").classList.remove("bad");
      $("passField").classList.remove("bad");
      $("emailErr").textContent = "";
      $("passErr").textContent = "";
      $("status").hidden = true;
    });
  });

  $("authForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const loginValue = $("emailIn").value.trim();
    const password = $("passIn").value;
    const okLogin = loginValue.length > 0;
    const okPass = password.length > 0;

    $("emailField").classList.toggle("bad", !okLogin);
    $("passField").classList.toggle("bad", !okPass);
    $("emailErr").textContent = okLogin ? "" : "Username or email required";
    $("passErr").textContent = okPass ? "" : "Password required";
    if (!okLogin || !okPass) return;

    let matchedAccount = null;
    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ username: loginValue, password }),
      });

      if (response.ok) {
        const result = await response.json();
        matchedAccount = result.account;
      } else if (response.status !== 401 && response.status !== 404) {
        const result = await response.json().catch(() => ({}));
        $("status").textContent =
          result.error || "Admin sign-in service is unavailable.";
        $("status").hidden = false;
        return;
      }
    } catch {
      // Local project users can still sign in when the optional backend is offline.
    }

    if (!matchedAccount) {
      const localAccount = getCreatedAccounts().find(
        (account) =>
          (account.username?.toLowerCase() === loginValue.toLowerCase() ||
            account.email?.toLowerCase() === loginValue.toLowerCase()) &&
          account.password === password,
      );
      if (localAccount) {
        matchedAccount = {
          ...localAccount,
          displayName: localAccount.name || localAccount.displayName,
          role: localAccount.role || "user",
        };
      }
    }

    if (!matchedAccount) {
      $("status").textContent =
        "Sign-in failed — check your username or password.";
      $("status").hidden = false;
      $("passIn").value = "";
      $("passIn").focus();
      return;
    }

    sessionStorage.setItem("mailforensic-authenticated", "true");
    sessionStorage.setItem(
      "mailforensic-account",
      JSON.stringify(matchedAccount),
    );
    localStorage.setItem("mailforensic-last-user", matchedAccount.username);
    if (matchedAccount.role === "admin") {
      localStorage.setItem(
        ACCOUNT_PROFILE_KEY,
        JSON.stringify(matchedAccount),
      );
    }
    recordLogin(matchedAccount);
    window.location.href = "add-email.html";
  });
});
