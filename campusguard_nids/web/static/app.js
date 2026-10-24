// Small progressive enhancements. Every page works without JavaScript.
document.addEventListener("DOMContentLoaded", () => {
  // "select all" checkbox on the alerts table
  document.querySelectorAll("[data-checkall]").forEach((master) => {
    master.addEventListener("change", () => {
      document.querySelectorAll(`input[name="${master.dataset.checkall}"]`)
        .forEach((box) => { box.checked = master.checked; });
    });
  });

  // suppression form: keep the hidden IP in step with "source"/"target"
  document.querySelectorAll("[data-track-ip]").forEach((ip) => {
    const select = ip.form.querySelector("select[name=track]");
    select.addEventListener("change", () => {
      ip.value = select.value === "by_dst" ? ip.dataset.dst : ip.dataset.src;
    });
  });

  // confirmation for destructive actions
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (!window.confirm(form.dataset.confirm)) e.preventDefault();
    });
  });

  // dashboard auto-refresh (paused while the tab is hidden)
  const auto = document.querySelector("[data-autorefresh]");
  if (auto) {
    const seconds = parseInt(auto.dataset.autorefresh, 10) || 60;
    setInterval(() => { if (!document.hidden) window.location.reload(); }, seconds * 1000);
  }
});
