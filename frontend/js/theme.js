(function () {
  const STORAGE_KEY = "mailforensic-lamp";

  const getLampState = () =>
    localStorage.getItem(STORAGE_KEY) === "on";

  const applyLampState = (lit) => {
    document.documentElement.dataset.lit = lit ? "true" : "false";
    if (document.body) {
      document.body.dataset.lit = lit ? "true" : "false";
    }

    const loginButton = document.getElementById("litBtn");
    if (loginButton) {
      loginButton.textContent = lit ? "Lamp: On" : "Lamp: Off";
      loginButton.setAttribute("aria-pressed", String(lit));
    }

  };

  applyLampState(getLampState());

  document.addEventListener("DOMContentLoaded", () => {
    applyLampState(getLampState());
  });

  window.setMailforensicLamp = (lit) => {
    localStorage.setItem(STORAGE_KEY, lit ? "on" : "off");
    applyLampState(lit);
  };

  window.toggleMailforensicLamp = () => {
    const nextLit = document.body.dataset.lit !== "true";
    window.setMailforensicLamp(nextLit);
  };

  window.addEventListener("storage", (event) => {
    if (event.key === STORAGE_KEY) {
      applyLampState(getLampState());
    }
  });
})();
