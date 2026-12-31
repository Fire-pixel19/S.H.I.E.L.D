/* AgentShield SOC Console — lightweight UI interactions (no inline scripts). */

(function () {
  "use strict";

  function initSidebar() {
    const sidebar = document.getElementById("sidebar");
    const toggle = document.getElementById("sidebar-toggle");
    if (!sidebar || !toggle) {
      return;
    }
    try {
      if (window.localStorage.getItem("agentshield_sidebar") === "collapsed") {
        sidebar.classList.add("collapsed");
      }
    } catch (_err) {
      // Ignore storage access errors in restricted browsers.
    }

    toggle.addEventListener("click", function () {
      if (window.innerWidth <= 820) {
        sidebar.classList.toggle("mobile-open");
        return;
      }
      const isCollapsed = sidebar.classList.toggle("collapsed");
      try {
        window.localStorage.setItem("agentshield_sidebar", isCollapsed ? "collapsed" : "expanded");
      } catch (_err) {
        // Ignore storage access errors.
      }
    });
  }

  function initTabs() {
    document.addEventListener("click", function (event) {
      const btn = event.target.closest("[data-tab-target]");
      if (!btn) {
        return;
      }
      const targetId = btn.getAttribute("data-tab-target");
      const group = btn.closest("[data-tab-group]") || document;
      group.querySelectorAll("[data-tab-target]").forEach(function (el) {
        el.classList.toggle("active", el === btn);
      });
      group.querySelectorAll(".tab-pane").forEach(function (pane) {
        pane.classList.toggle("active", pane.id === targetId);
      });
    });
  }

  function initSearchDismiss() {
    document.addEventListener("click", function (event) {
      const results = document.getElementById("search-results");
      if (!results) {
        return;
      }
      if (!event.target.closest(".search-form")) {
        results.innerHTML = "";
      }
    });
  }

  function initIcons() {
    if (window.lucide && typeof window.lucide.createIcons === "function") {
      window.lucide.createIcons();
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initSidebar();
    initTabs();
    initSearchDismiss();
    initIcons();
  });

  document.addEventListener("htmx:afterSwap", function () {
    initIcons();
  });
})();
