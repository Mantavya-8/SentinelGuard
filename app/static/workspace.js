"use strict";
const themeToggle = document.querySelector("#theme-toggle");
const savedTheme = (() => {
  try { return localStorage.getItem("sentinelguard-theme"); } catch { return null; }
})();
if (savedTheme === "light" || savedTheme === "dark") {
  document.documentElement.dataset.theme = savedTheme;
}
function updateThemeButton() {
  const light = document.documentElement.dataset.theme === "light";
  themeToggle?.setAttribute("aria-pressed", String(light));
  themeToggle?.setAttribute("aria-label", light ? "Switch to dark theme" : "Switch to light theme");
}
updateThemeButton();
themeToggle?.addEventListener("click", () => {
  const theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem("sentinelguard-theme", theme); } catch { /* Storage can be disabled. */ }
  updateThemeButton();
});

document.documentElement.classList.add("enhanced");

const shell = document.querySelector(".shell");
const menu = document.querySelector(".mobile-menu");
function setMenu(open) {
  shell.classList.toggle("nav-open", open);
  menu?.setAttribute("aria-expanded", String(open));
}
menu?.addEventListener("click", () => setMenu(!shell.classList.contains("nav-open")));
document.addEventListener("click", (event) => {
  if (!event.target.closest("#sidebar, .mobile-menu")) setMenu(false);
  if (event.target.closest("[data-dismiss]")) event.target.closest(".notice").remove();
});
const dialog = document.querySelector("#jump");
const shortcuts = document.querySelector("#shortcuts");
const query = document.querySelector("#page-query");
const results = document.querySelector("#page-results");
const links = Array.from(document.querySelectorAll("nav .nav-item"));
let searchRequest = 0;
function addResult(href, label, meta, kind) {
  const link = document.createElement("a");
  link.href = href;
  link.className = "search-result";
  const title = document.createElement("strong");
  title.textContent = label;
  const detail = document.createElement("small");
  detail.textContent = [kind, meta].filter(Boolean).join(" · ");
  link.append(title, detail);
  results.append(link);
}
function filterPages() {
  results.replaceChildren();
  for (const link of links) {
    if (link.textContent.toLowerCase().includes(query.value.trim().toLowerCase())) {
      const match = link.cloneNode(true);
      match.removeAttribute("aria-current");
      results.append(match);
    }
  }
}
async function searchWorkspace() {
  filterPages();
  const term = query.value.trim();
  if (term.length < 2) {
    if (!results.children.length) results.textContent = "Type at least two characters to search.";
    return;
  }
  const requestId = ++searchRequest;
  const status = document.createElement("p");
  status.textContent = "Searching workspace…";
  results.append(status);
  try {
    const response = await fetch("/search?q=" + encodeURIComponent(term), {
      headers: {"Accept": "application/json"},
    });
    if (!response.ok) throw new Error("Search unavailable");
    const data = await response.json();
    if (requestId !== searchRequest) return;
    status.remove();
    for (const result of data.results) addResult(result.href, result.label, result.meta, result.kind);
    if (!results.children.length) results.textContent = "No matching pages or records.";
  } catch {
    if (requestId === searchRequest) status.textContent = "Search unavailable. Try again.";
  }
}
function openSearch() {
  if (!dialog || dialog.open) return;
  query.value = "";
  filterPages();
  dialog.showModal();
  query.focus();
}
document.querySelector("#open-search")?.addEventListener("click", openSearch);
document.querySelector("[data-close]")?.addEventListener("click", () => dialog.close());
document.querySelector("#shortcut-help")?.addEventListener("click", () => shortcuts?.showModal());
document.querySelector("[data-close-shortcuts]")?.addEventListener("click", () => shortcuts?.close());
query?.addEventListener("input", searchWorkspace);
query?.addEventListener("keydown", (event) => {
  if (event.key === "Enter") results.querySelector("a")?.click();
});
document.addEventListener("keydown", (event) => {
  if (dialog && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    openSearch();
  }
  if (event.key === "Escape" && shell.classList.contains("nav-open")) {
    setMenu(false);
    menu.focus();
  }
  if (event.key === "?" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
    event.preventDefault();
    shortcuts?.showModal();
  }
  if (shortcuts?.open || dialog?.open || ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) return;
  if (event.key === "j" || event.key === "k") {
    const rows = Array.from(document.querySelectorAll("main table tbody tr")).filter(
      (row) => row.querySelector("a")
    );
    const currentRow = document.activeElement.closest("tr");
    const index = rows.indexOf(currentRow);
    const next = Math.max(0, Math.min(rows.length - 1, index + (event.key === "j" ? 1 : -1)));
    rows[next]?.querySelector("a")?.focus();
  }
  if (event.key === "n") document.querySelector("textarea[name=note]")?.focus();
  if (["a", "e", "c"].includes(event.key)) {
    const form = document.querySelector("form[action*='/case/']");
    const status = form?.querySelector("select[name=status]");
    const wanted = {a: "Acknowledged", e: "Investigating", c: "Resolved"}[event.key];
    if (status && Array.from(status.options).some((option) => option.value === wanted)) {
      status.value = wanted;
      status.focus();
    }
  }
});
const bucketLabel = document.querySelector("#bucket-label");
for (const bucket of document.querySelectorAll(".buckets button")) {
  function inspect() {
    bucketLabel.textContent = bucket.getAttribute("aria-label");
    document.querySelector(".buckets [aria-pressed=true]")?.removeAttribute("aria-pressed");
    bucket.setAttribute("aria-pressed", "true");
  }
  bucket.addEventListener("focus", inspect);
  bucket.addEventListener("click", inspect);
}
document.addEventListener("submit", async (event) => {
  const form = event.target;
  const button = event.submitter;
  const predicate = button?.name === "action" && button.value === "test";
  if (!predicate && !form.hasAttribute("data-lookup")) return;
  event.preventDefault();
  if (form.getAttribute("aria-busy") === "true") return;
  form.setAttribute("aria-busy", "true");
  let output = form.querySelector("pre.result");
  if (!output) {
    output = document.createElement("pre");
    output.className = "result";
    output.setAttribute("role", "status");
    form.append(output);
  }
  output.textContent = "Loading result…";
  try {
    const data = new FormData(form);
    if (button?.name) data.set(button.name, button.value);
    const response = await fetch(form.getAttribute("action"), {method: "POST", body: data});
    if (!response.ok) {
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      throw new Error(page.querySelector("p")?.textContent || "Request failed (" + response.status + ")");
    }
    if (response.redirected || !response.headers.get("content-type")?.includes("application/json")) {
      throw new Error("Your session may have expired. Refresh this page and sign in again.");
    }
    output.textContent = JSON.stringify(await response.json(), null, 2);
  } catch (error) {
    output.textContent = error.message;
  } finally {
    form.removeAttribute("aria-busy");
  }
});
document.querySelector("#rule-search")?.addEventListener("input", (event) => {
  const term = event.target.value.toLowerCase().trim();
  let visible = 0;
  for (const rule of document.querySelectorAll("details.panel")) {
    rule.hidden = !rule.querySelector("summary").textContent.toLowerCase().includes(term);
    if (!rule.hidden) visible++;
  }
  document.querySelector("#no-rules").hidden = visible > 0;
});

const liveEvents = document.querySelector("#live-events");
const liveToggle = document.querySelector("#live-toggle");
const liveSeverity = document.querySelector("#live-severity");
let liveAfter = 0;
let livePaused = false;
function renderLiveEvent(event) {
  const item = document.createElement("article");
  item.className = "live-event";
  const heading = document.createElement("strong");
  heading.textContent = `${event.host || "unknown host"} · ${event.action || "observed"}`;
  const meta = document.createElement("small");
  meta.textContent = `${event.severity || "info"} · ${event.message || ""}`;
  item.append(heading, meta);
  liveEvents.prepend(item);
}
async function pollLiveEvents() {
  if (!liveEvents || livePaused) return;
  const severity = liveSeverity?.value || "";
  const response = await fetch(`/events/live?after=${liveAfter}&severity=${encodeURIComponent(severity)}`);
  if (!response.ok) return;
  const data = await response.json();
  for (const event of data.events) {
    liveAfter = Math.max(liveAfter, event.id);
    renderLiveEvent(event);
  }
  while (liveEvents.children.length > 50) liveEvents.lastElementChild.remove();
  if (data.events.length && liveEvents.querySelector(".empty")) liveEvents.querySelector(".empty").remove();
}
liveToggle?.addEventListener("click", () => {
  livePaused = !livePaused;
  liveToggle.textContent = livePaused ? "Resume stream" : "Pause stream";
  liveToggle.setAttribute("aria-pressed", String(livePaused));
  if (!livePaused) pollLiveEvents();
});
liveSeverity?.addEventListener("change", () => {
  liveAfter = 0;
  liveEvents.replaceChildren();
  pollLiveEvents();
});
if (liveEvents) {
  pollLiveEvents();
  window.setInterval(pollLiveEvents, 5000);
}

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const revealItems = document.querySelectorAll(".page-head,.panel,.metric,.pipeline-panel");
if (reduceMotion || !("IntersectionObserver" in window)) {
  revealItems.forEach((item) => item.classList.add("is-visible"));
} else {
  const revealObserver = new IntersectionObserver((entries, observer) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("is-visible");
      observer.unobserve(entry.target);
    });
  }, {threshold: 0.08});
  revealItems.forEach((item, index) => {
    item.classList.add("reveal");
    item.style.transitionDelay = `${Math.min(index * 60, 360)}ms`;
    revealObserver.observe(item);
  });
}

function countUp(element) {
  const target = Number(element.dataset.count);
  if (!Number.isFinite(target) || reduceMotion) return;
  const start = performance.now();
  const duration = 700;
  const frame = (now) => {
    const progress = Math.min((now - start) / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    element.textContent = Math.round(target * eased).toLocaleString();
    if (progress < 1) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}
const countItems = document.querySelectorAll("[data-count]");
if (countItems.length) {
  if (reduceMotion || !("IntersectionObserver" in window)) {
    countItems.forEach((item) => countUp(item));
  } else {
    const countObserver = new IntersectionObserver((entries, observer) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        countUp(entry.target);
        observer.unobserve(entry.target);
      });
    }, {threshold: 0.5});
    countItems.forEach((item) => countObserver.observe(item));
  }
}

document.querySelectorAll("[role=tab]").forEach((tab) => {
  tab.addEventListener("click", () => {
    const group = tab.closest("[role=tablist]");
    group?.querySelector("[aria-selected=true]")?.setAttribute("aria-selected", "false");
    tab.setAttribute("aria-selected", "true");
  });
  tab.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight"].includes(event.key)) return;
    const tabs = [...tab.closest("[role=tablist]").querySelectorAll("[role=tab]")];
    const next = tabs[(tabs.indexOf(tab) + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length];
    next.focus();
    next.click();
  });
});
