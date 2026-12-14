const show = (selector, visible) => document.querySelectorAll(selector).forEach((el) => el.classList.toggle("hidden", !visible));

// The examples should work when copied, wherever the app is hosted.
document.querySelectorAll("[data-origin]").forEach((el) => { el.textContent = location.origin; });

if (localStorage.getItem("rm_token")) {
  document.querySelector("[data-account]").textContent = "Open dashboard";
  show(".signed-out", false);
  show(".signed-in", true);
} else {
  const guest = await fetch("/api/v1/auth/guest").then((r) => (r.ok ? r.json() : null)).catch(() => null);
  show(".guest-link", Boolean(guest));
}
