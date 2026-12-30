document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("resetPasswordForm");
  const status = document.getElementById("resetStatus");
  const token = new URLSearchParams(window.location.search).get("token");

  if (!token) {
    status.textContent = "This reset link is missing its token.";
    form.querySelector("button[type='submit']").disabled = true;
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const password = document.getElementById("newPassword").value;
    const confirmation = document.getElementById("confirmPassword").value;
    if (password.length < 8) {
      status.textContent = "Use a password with at least 8 characters.";
      return;
    }
    if (password !== confirmation) {
      status.textContent = "The passwords do not match.";
      return;
    }

    const button = form.querySelector("button[type='submit']");
    button.disabled = true;
    status.textContent = "Updating password...";
    try {
      const response = await fetch("/api/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, password }),
      });
      const result = await response.json();
      if (!response.ok) {
        status.textContent = result.error || "Password reset failed.";
        button.disabled = false;
        return;
      }

      form.reset();
      status.textContent = result.message;
    } catch {
      status.textContent =
        "Cannot reach the password reset service. Start the backend and try again.";
      button.disabled = false;
    }
  });
});
