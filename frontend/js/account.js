const ACCOUNT_STORAGE_KEY = "mailforensic-account-profile";
const CREATED_ACCOUNTS_KEY = "mailforensic-created-accounts";
const LOGIN_HISTORY_KEY = "mailforensic-login-history";

const DEFAULT_ACCOUNT = {
  username: "",
  displayName: "Email Checker",
  email: "analyst@org.example",
  organization: "Security Operations",
  role: "user",
};

function readJson(key, fallback) {
  try {
    return JSON.parse(localStorage.getItem(key) || JSON.stringify(fallback));
  } catch {
    return fallback;
  }
}

function getCurrentAccount() {
  let sessionAccount = null;
  try {
    sessionAccount = JSON.parse(
      sessionStorage.getItem("mailforensic-account") || "null",
    );
  } catch {
    sessionAccount = null;
  }

  const profile =
    sessionAccount?.role === "admin" ? readJson(ACCOUNT_STORAGE_KEY, {}) : {};
  return {
    ...DEFAULT_ACCOUNT,
    ...profile,
    ...(sessionAccount || {}),
    role: sessionAccount?.role === "admin" ? "admin" : "user",
  };
}

function getCreatedAccounts() {
  return readJson(CREATED_ACCOUNTS_KEY, []);
}

function saveCreatedAccounts(accounts) {
  localStorage.setItem(CREATED_ACCOUNTS_KEY, JSON.stringify(accounts));
}

function getLoginHistory(username) {
  return readJson(LOGIN_HISTORY_KEY, []).filter(
    (item) =>
      !username ||
      item.username?.toLowerCase() === username.toLowerCase(),
  );
}

function formatLoginTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Time unavailable";
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(date);
}

function updateIdentity(account) {
  const name = account.displayName || account.username || "Email Checker";
  const nameElement = document.getElementById("accountDisplayName");
  const headingElement = document.getElementById("accountHeading");
  const avatarElement = document.getElementById("accountAvatar");
  const usernameElement = document.getElementById("accountUsername");
  const roleElement = document.getElementById("accountRoleValue");

  if (nameElement) nameElement.textContent = name;
  if (headingElement) headingElement.textContent = name;
  if (usernameElement) usernameElement.textContent = account.username;
  if (roleElement) {
    roleElement.textContent =
      account.role === "admin" ? "ADMINISTRATOR" : "PROJECT USER";
  }
  if (avatarElement) {
    avatarElement.textContent =
      name
        .trim()
        .split(/\s+/)
        .map((part) => part[0])
        .join("")
        .slice(0, 2)
        .toUpperCase() || "EC";
  }
}

function requestLocation(account) {
  const status = document.getElementById("accountStatus");
  if (!navigator.geolocation) {
    status.textContent = "LOCATION NOT SUPPORTED";
    return;
  }

  status.textContent = "REQUESTING LOCATION...";
  navigator.geolocation.getCurrentPosition(
    (position) => {
      const location = {
        latitude: position.coords.latitude,
        longitude: position.coords.longitude,
        accuracyMeters: Math.round(position.coords.accuracy),
        place: `${position.coords.latitude.toFixed(5)}, ${position.coords.longitude.toFixed(5)}`,
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown",
      };
      const history = readJson(LOGIN_HISTORY_KEY, []);
      history.unshift({
        username: account.username,
        status: "LOCATION CAPTURED",
        timestamp: new Date().toISOString(),
        location,
      });
      localStorage.setItem(
        LOGIN_HISTORY_KEY,
        JSON.stringify(history.slice(0, 100)),
      );
      status.textContent = "LOCATION SAVED";
      renderLoginHistory(account.username);
    },
    (error) => {
      status.textContent =
        error.code === 1
          ? "LOCATION PERMISSION DENIED"
          : "LOCATION UNAVAILABLE";
    },
    { enableHighAccuracy: true, timeout: 10000, maximumAge: 300000 },
  );
}

function renderLoginHistory(username) {
  const container = document.getElementById("loginHistory");
  if (!container) return;

  const history = getLoginHistory(username);
  if (!history.length) {
    container.innerHTML =
      '<p class="login-history__empty">No login activity recorded.</p>';
    return;
  }

  container.innerHTML = history
    .map((item) => {
      const location = item.location;
      const place = location?.place
        ? `${location.place}${location.timezone ? ` · ${location.timezone}` : ""}`
        : "Location not provided";
      return `
        <div class="login-history__item">
          <span class="login-history__status">${item.status || "SIGNED IN"}</span>
          <span class="login-history__time">${formatLoginTime(item.timestamp)}</span>
          <span class="login-history__place">${place}</span>
        </div>`;
    })
    .join("");
}

document.addEventListener("DOMContentLoaded", () => {
  let sessionAccount = null;
  try {
    sessionAccount = JSON.parse(
      sessionStorage.getItem("mailforensic-account") || "null",
    );
  } catch {
    sessionAccount = null;
  }
  const isAdmin =
    sessionStorage.getItem("mailforensic-authenticated") === "true" &&
    sessionAccount?.role === "admin";
  const page = document.body.dataset.page;
  const account = getCurrentAccount();
  const form = document.getElementById("accountForm");
  updateIdentity(account);

  const openAccountButton = document.getElementById("openAccount");
  if (openAccountButton) {
    openAccountButton.hidden = !isAdmin;
    if (isAdmin) {
      openAccountButton.addEventListener("click", () => {
        window.location.href = "account.html";
      });
    }
  }

  if (page === "account" && !isAdmin) {
    window.location.replace("overview.html");
    return;
  }

  if (!form) return;

  const status = document.getElementById("accountStatus");
  const oldUsername = account.username;
  document.getElementById("accountUsernameField").value = account.username;
  document.getElementById("accountDisplayNameField").value = account.displayName;
  document.getElementById("accountEmailField").value = account.email;
  document.getElementById("accountOrganizationField").value =
    account.organization;
  renderLoginHistory(account.username);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const username = document
      .getElementById("accountUsernameField")
      .value.trim();
    if (!username) {
      status.textContent = "USERNAME REQUIRED";
      return;
    }

    const nextAccount = {
      ...account,
      username,
      displayName:
        document.getElementById("accountDisplayNameField").value.trim() ||
        account.displayName,
      email: document.getElementById("accountEmailField").value.trim(),
      organization: document
        .getElementById("accountOrganizationField")
        .value.trim(),
    };

    if (account.role === "admin") {
      try {
        const response = await fetch("/api/auth/profile", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(nextAccount),
        });
        const result = await response.json();
        if (!response.ok) {
          status.textContent = result.error || "PROFILE UPDATE FAILED";
          return;
        }
        Object.assign(nextAccount, result.account);
        localStorage.setItem(ACCOUNT_STORAGE_KEY, JSON.stringify(nextAccount));
      } catch {
        status.textContent = "PROFILE SERVICE UNAVAILABLE";
        return;
      }
    }
    sessionStorage.setItem(
      "mailforensic-account",
      JSON.stringify(nextAccount),
    );

    if (username.toLowerCase() !== oldUsername.toLowerCase()) {
      const oldCaseKey = `mailforensic-current-case:${account.role}:${oldUsername.toLowerCase()}`;
      const newCaseKey = `mailforensic-current-case:${account.role}:${username.toLowerCase()}`;
      const savedCase = sessionStorage.getItem(oldCaseKey);
      if (savedCase !== null) {
        sessionStorage.setItem(newCaseKey, savedCase);
        sessionStorage.removeItem(oldCaseKey);
      }
    }

    const accounts = getCreatedAccounts();
    const accountIndex = accounts.findIndex(
      (item) =>
        item.username?.toLowerCase() === oldUsername.toLowerCase() ||
        item.email?.toLowerCase() === account.email.toLowerCase(),
    );
    if (accountIndex >= 0) {
      accounts[accountIndex] = {
        ...accounts[accountIndex],
        username,
        name: nextAccount.displayName,
        email: nextAccount.email,
        organization: nextAccount.organization,
      };
      saveCreatedAccounts(accounts);
    }

    if (username.toLowerCase() !== oldUsername.toLowerCase()) {
      const history = readJson(LOGIN_HISTORY_KEY, []);
      history.forEach((item) => {
        if (item.username?.toLowerCase() === oldUsername.toLowerCase()) {
          item.username = username;
        }
      });
      localStorage.setItem(LOGIN_HISTORY_KEY, JSON.stringify(history));
    }

    updateIdentity(nextAccount);
    renderLoginHistory(username);
    status.textContent = "PROFILE SAVED";
    window.setTimeout(() => {
      status.textContent = "";
    }, 2500);
  });

  document.getElementById("locationButton")?.addEventListener("click", () => {
    requestLocation(account);
  });

  document.getElementById("logoutButton")?.addEventListener("click", async () => {
    sessionStorage.removeItem("mailforensic-authenticated");
    sessionStorage.removeItem("mailforensic-account");
    try {
      await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin",
      });
    } catch {
      // Local users can still be signed out when the optional backend is offline.
    }
    window.location.href = "login.html";
  });

  const passwordDialog = document.getElementById("passwordDialog");
  const adminUserDialog = document.getElementById("adminUserDialog");
  const openPasswordDialog = document.getElementById("openPasswordDialog");
  const openCreateUserDialog = document.getElementById("openCreateUserDialog");

  if (isAdmin) {
    openPasswordDialog?.addEventListener("click", () =>
      passwordDialog?.showModal(),
    );
    openCreateUserDialog?.addEventListener("click", () =>
      adminUserDialog?.showModal(),
    );
  }

  document.querySelectorAll("[data-close-dialog]").forEach((button) => {
    button.addEventListener("click", () => {
      button.closest("dialog")?.close();
    });
  });

  [passwordDialog, adminUserDialog].forEach((dialog) => {
    if (!dialog) return;
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
    dialog.addEventListener("close", () => {
      dialog.querySelector("form")?.reset();
      dialog.querySelectorAll(".account-status").forEach((message) => {
        message.textContent = "";
      });
    });
  });

  const adminCard = document.getElementById("adminUserDialog");
  if (adminCard) {
    adminCard.hidden = account.role !== "admin";
  }

  document
    .getElementById("passwordChangeForm")
    ?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const currentPassword = document.getElementById(
        "currentPasswordField",
      ).value;
      const newPassword = document.getElementById("newPasswordField").value;
      const confirmPassword = document.getElementById(
        "confirmPasswordField",
      ).value;
      const passwordStatus = document.getElementById("passwordStatus");

      if (newPassword.length < 8) {
        passwordStatus.textContent = "NEW PASSWORD MUST BE AT LEAST 8 CHARACTERS";
        return;
      }
      if (newPassword !== confirmPassword) {
        passwordStatus.textContent = "NEW PASSWORDS DO NOT MATCH";
        return;
      }

      if (account.role === "admin") {
        try {
          const response = await fetch("/api/auth/change-password", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ currentPassword, newPassword }),
          });
          const result = await response.json();
          if (!response.ok) {
            passwordStatus.textContent =
              result.error || "PASSWORD UPDATE FAILED";
            return;
          }
        } catch {
          passwordStatus.textContent = "PASSWORD SERVICE UNAVAILABLE";
          return;
        }
      } else {
        const accounts = getCreatedAccounts();
        const user = accounts.find(
          (item) =>
            item.username?.toLowerCase() === account.username.toLowerCase(),
        );
        if (!user || user.password !== currentPassword) {
          passwordStatus.textContent = "CURRENT PASSWORD IS INCORRECT";
          return;
        }
        user.password = newPassword;
        saveCreatedAccounts(accounts);
      }

      event.target.reset();
      passwordStatus.textContent = "PASSWORD UPDATED";
    });

  document
    .getElementById("adminUserForm")
    ?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const adminPassword = document
        .getElementById("adminPasswordField")
        .value;
      const statusElement = document.getElementById("adminUserStatus");

      try {
        const response = await fetch("/api/auth/verify-password", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: adminPassword }),
        });
        const result = await response.json();
        if (!response.ok || !result.valid) {
          statusElement.textContent =
            result.error || "INVALID ADMIN PASSWORD";
          return;
        }
      } catch {
        statusElement.textContent = "ADMIN AUTHENTICATION SERVICE UNAVAILABLE";
        return;
      }

      const username = document
        .getElementById("newUserName")
        .value.trim();
      const name = document
        .getElementById("newUserDisplayName")
        .value.trim();
      const email = document
        .getElementById("newUserEmail")
        .value.trim();
      const password = document
        .getElementById("newUserPassword")
        .value;
      const accounts = getCreatedAccounts();

      const duplicate = accounts.find(
        (item) =>
          item.username?.toLowerCase() === username.toLowerCase() ||
          item.email?.toLowerCase() === email.toLowerCase(),
      );
      if (duplicate) {
        statusElement.textContent = "USERNAME OR EMAIL ALREADY EXISTS";
        return;
      }

      accounts.push({
        username,
        name,
        email,
        password,
        role: "user",
      });
      saveCreatedAccounts(accounts);
      event.target.reset();
      statusElement.textContent = `USER ${username} CREATED`;
    });
});
