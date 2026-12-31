/* AgentShield SOC Charts — Chart.js hydration using #C62828, #1565C0, #252525, #999999, #FFFFFF. */

(function () {
  "use strict";

  const CHART_INSTANCES = new WeakMap();

  function renderChart(canvas) {
    if (typeof window.Chart === "undefined") {
      return;
    }
    const raw = canvas.getAttribute("data-chart");
    if (!raw) {
      return;
    }
    let cfg;
    try {
      cfg = JSON.parse(raw);
    } catch (_err) {
      return;
    }

    const prev = CHART_INSTANCES.get(canvas);
    if (prev) {
      prev.destroy();
    }

    const type = cfg.type || "bar";
    const isDonut = type === "doughnut";
    const isHorizontalBar = type === "bar";
    const labels = Array.isArray(cfg.labels) ? cfg.labels : [];
    const values = Array.isArray(cfg.values) ? cfg.values : [];
    const colors = Array.isArray(cfg.colors) ? cfg.colors : ["#1565C0"];

    const dataset = isDonut
      ? {
          data: values,
          backgroundColor: colors,
          borderColor: "#FFFFFF",
          borderWidth: 2,
          hoverOffset: 4,
        }
      : type === "line"
        ? {
            label: cfg.label || "Events",
            data: values,
            borderColor: "#1565C0",
            backgroundColor: "rgba(21, 101, 192, 0.12)",
            borderWidth: 2.2,
            fill: true,
            tension: 0.25,
            pointRadius: 3,
            pointBackgroundColor: "#1565C0",
          }
        : {
            label: cfg.label || "Count",
            data: values,
            backgroundColor: colors[0] || "#C62828",
            borderRadius: 4,
          };

    const chart = new window.Chart(canvas, {
      type: type,
      data: {
        labels: labels,
        datasets: [dataset],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: isHorizontalBar ? "y" : "x",
        plugins: {
          legend: {
            display: isDonut,
            position: "bottom",
            labels: {
              color: "#252525",
              boxWidth: 11,
              font: { size: 11, family: "IBM Plex Mono, Consolas, monospace" },
            },
          },
          tooltip: {
            backgroundColor: "#252525",
            borderColor: "#252525",
            borderWidth: 1,
            titleColor: "#FFFFFF",
            bodyColor: "#E5E5E5",
          },
        },
        scales: isDonut
          ? {}
          : {
              x: {
                beginAtZero: true,
                ticks: { color: "#666666", precision: 0, font: { size: 10 } },
                grid: { color: "rgba(153, 153, 153, 0.25)" },
              },
              y: {
                beginAtZero: true,
                ticks: { color: "#252525", precision: 0, font: { size: 10 } },
                grid: { color: "rgba(153, 153, 153, 0.25)" },
              },
            },
      },
    });

    CHART_INSTANCES.set(canvas, chart);
  }

  function hydrateAll(root) {
    const scope = root && root.querySelectorAll ? root : document;
    scope.querySelectorAll("canvas[data-chart]").forEach(renderChart);
  }

  document.addEventListener("DOMContentLoaded", function () {
    hydrateAll(document);
  });

  document.addEventListener("htmx:afterSwap", function (event) {
    hydrateAll(event.target);
  });

  window.AgentShieldCharts = { hydrateAll: hydrateAll };
})();
