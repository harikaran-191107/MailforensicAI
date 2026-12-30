document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("forgotPasswordForm");
  const input = document.getElementById("recoveryEmail");
  const status = document.getElementById("forgotStatus");
  const button = form.querySelector("button[type='submit']");

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const email = input.value.trim();
    if (!input.validity.valid) {
      status.textContent = "Enter a valid email address.";
      input.focus();
      return;
    }

    button.disabled = true;
    status.textContent = "Requesting reset link...";
    try {
      const response = await fetch("/api/auth/forgot-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      });
      const result = await response.json();
      if (!response.ok) {
        status.textContent = result.error || "Could not send the reset email.";
        button.disabled = false;
        return;
      }

      status.textContent = result.message;
      form.reset();
    } catch {
      status.textContent =
        "Cannot reach the reset service. Start the backend and try again.";
      button.disabled = false;
    }
  });
});
