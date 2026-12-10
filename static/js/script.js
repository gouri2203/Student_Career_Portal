// Mobile nav toggle
const navToggle = document.getElementById("navToggle");
const navMenu = document.getElementById("navMenu");
if (navToggle && navMenu) {
  navToggle.addEventListener("click", () => navMenu.classList.toggle("open"));
}

// Dismissable alerts (+ auto-hide non-error messages)
document.querySelectorAll(".alert").forEach((alert) => {
  const close = alert.querySelector(".alert-close");
  if (close) close.addEventListener("click", () => alert.remove());
  if (!alert.classList.contains("alert-danger")) {
    setTimeout(() => alert.remove(), 6000);
  }
});

// Confirm dialogs for destructive forms: <form data-confirm="Are you sure?">
document.querySelectorAll("form[data-confirm]").forEach((form) => {
  form.addEventListener("submit", (e) => {
    if (!confirm(form.dataset.confirm)) e.preventDefault();
  });
});

// Registration form: client-side password checks (server re-validates everything)
const registerForm = document.getElementById("registerForm");
if (registerForm) {
  const pw = document.getElementById("password");
  const confirmPw = document.getElementById("confirm");
  const hint = document.getElementById("pwHint");

  const problem = (v) => {
    if (v.length < 8) return "At least 8 characters.";
    if (!/[A-Z]/.test(v)) return "Add an uppercase letter.";
    if (!/[a-z]/.test(v)) return "Add a lowercase letter.";
    if (!/\d/.test(v)) return "Add a number.";
    return "";
  };

  pw.addEventListener("input", () => {
    const p = problem(pw.value);
    hint.textContent = p || "Looks good ✔";
    hint.style.color = p ? "#b45309" : "#15803d";
  });

  registerForm.addEventListener("submit", (e) => {
    if (problem(pw.value)) {
      e.preventDefault();
      hint.textContent = problem(pw.value);
      hint.style.color = "#b91c1c";
      pw.focus();
    } else if (pw.value !== confirmPw.value) {
      e.preventDefault();
      alert("Passwords do not match.");
      confirmPw.focus();
    }
  });
}

// Resume upload: check type and size before submitting
const resumeInput = document.getElementById("resumeInput");
if (resumeInput) {
  resumeInput.addEventListener("change", () => {
    const f = resumeInput.files[0];
    if (!f) return;
    const okType = /\.(pdf|docx)$/i.test(f.name);
    if (!okType || f.size > 2 * 1024 * 1024) {
      alert("Resume must be a PDF or DOCX file under 2 MB.");
      resumeInput.value = "";
    }
  });
}

// Home page: Featured companies filter pills (All / Remote / On-site)
const pills = document.querySelectorAll("#companyPills .pill");
if (pills.length) {
  pills.forEach((pill) => {
    pill.addEventListener("click", () => {
      pills.forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      const f = pill.dataset.filter;
      document.querySelectorAll("#companyGrid .company-card").forEach((card) => {
        card.classList.toggle("hide", f !== "all" && card.dataset.type !== f);
      });
    });
  });
}