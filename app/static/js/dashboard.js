/*
 * ScamShield - Live Cybersecurity Dashboard.
 * Polls /api/dashboard/stats every 5 seconds and updates the stat cards,
 * Chart.js charts (if the CDN loaded) and the latest-checks table.
 * All dynamic values are inserted with textContent / Chart.js data arrays.
 */
(function () {
  "use strict";

  var root = document.querySelector("[data-dashboard]");
  if (!root) {
    return;
  }

  var endpoint = root.getAttribute("data-endpoint") || "/api/dashboard/stats";
  var initialStats = null;
  try {
    initialStats = JSON.parse(root.getAttribute("data-stats") || "null");
  } catch (error) {
    initialStats = null;
  }

  var POLL_INTERVAL_MS = 5000;

  var COLORS = {
    safe: "#2fbf71",
    suspicious: "#f5a623",
    dangerous: "#ff4d5e",
    accent: "#3fa9ff",
    teal: "#26e0b0",
    text: "#e8eefc",
    muted: "#9db0d4",
    grid: "rgba(157, 176, 212, 0.14)"
  };

  var statusText = root.querySelector("[data-dashboard-status]");
  var statusDot = root.querySelector("[data-dashboard-status-dot]");
  var updatedText = root.querySelector("[data-dashboard-updated]");
  var tableBody = root.querySelector("[data-latest-checks]");

  var charts = {
    risk: null,
    type: null,
    activity: null
  };

  function riskClass(level) {
    if (level === "SAFE") {
      return "risk-badge risk-badge-safe";
    }
    if (level === "DANGEROUS") {
      return "risk-badge risk-badge-dangerous";
    }
    return "risk-badge risk-badge-suspicious";
  }

  function setStatus(online) {
    if (statusDot) {
      statusDot.classList.toggle("is-offline", !online);
    }
    if (statusText) {
      statusText.textContent = online
        ? "Live - refreshes every 5 seconds"
        : "Connection lost - retrying...";
    }
  }

  function updateStatCards(stats) {
    ["total_checks", "safe", "suspicious", "dangerous"].forEach(function (key) {
      var element = root.querySelector('[data-stat="' + key + '"]');
      if (element) {
        element.textContent = String(stats[key] != null ? stats[key] : 0);
      }
    });
    if (updatedText && stats.generated_at) {
      updatedText.textContent = stats.generated_at;
    }
  }

  function updateTable(stats) {
    if (!tableBody) {
      return;
    }
    // Clear without innerHTML.
    while (tableBody.firstChild) {
      tableBody.removeChild(tableBody.firstChild);
    }

    var checks = stats.latest_checks || [];
    if (!checks.length) {
      var emptyRow = document.createElement("tr");
      var emptyCell = document.createElement("td");
      emptyCell.colSpan = 5;
      emptyCell.className = "muted";
      emptyCell.textContent = "No checks recorded yet. Run any check and it will appear here instantly.";
      emptyRow.appendChild(emptyCell);
      tableBody.appendChild(emptyRow);
      return;
    }

    checks.forEach(function (item) {
      var row = document.createElement("tr");

      var idCell = document.createElement("td");
      idCell.textContent = "#" + item.check_id;
      row.appendChild(idCell);

      var typeCell = document.createElement("td");
      typeCell.textContent = item.check_type_label || item.check_type;
      row.appendChild(typeCell);

      var riskCell = document.createElement("td");
      var badge = document.createElement("span");
      badge.className = riskClass(item.risk_level);
      badge.textContent = item.risk_level;
      riskCell.appendChild(badge);
      row.appendChild(riskCell);

      var scoreCell = document.createElement("td");
      scoreCell.textContent = item.risk_score + "/100";
      row.appendChild(scoreCell);

      var timeCell = document.createElement("td");
      timeCell.textContent = item.timestamp;
      row.appendChild(timeCell);

      tableBody.appendChild(row);
    });
  }

  function createCharts(stats) {
    if (typeof window.Chart !== "function") {
      root.querySelectorAll(".chart-box").forEach(function (box) {
        if (!box.querySelector(".chart-fallback")) {
          var canvas = box.querySelector("canvas");
          if (canvas) {
            canvas.hidden = true;
          }
          var message = document.createElement("p");
          message.className = "chart-fallback";
          message.textContent = "Charts could not load from the CDN. The numbers above and the table below are still live.";
          box.appendChild(message);
        }
      });
      return;
    }

    var Chart = window.Chart;
    Chart.defaults.color = COLORS.muted;
    Chart.defaults.font.family = '"Segoe UI", system-ui, -apple-system, Arial, sans-serif';

    var riskCanvas = document.getElementById("risk-chart");
    if (riskCanvas) {
      charts.risk = new Chart(riskCanvas, {
        type: "doughnut",
        data: {
          labels: ["Safe", "Suspicious", "Dangerous"],
          datasets: [{
            data: riskValues(stats),
            backgroundColor: [COLORS.safe, COLORS.suspicious, COLORS.dangerous],
            borderColor: "#0f1b33",
            borderWidth: 2,
            hoverOffset: 6
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "62%",
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: COLORS.text, boxWidth: 12, padding: 14 }
            }
          }
        }
      });
    }

    var typeCanvas = document.getElementById("type-chart");
    if (typeCanvas) {
      charts.type = new Chart(typeCanvas, {
        type: "bar",
        data: {
          labels: typeLabels(stats),
          datasets: [{
            label: "Checks",
            data: typeValues(stats),
            backgroundColor: [COLORS.accent, COLORS.teal, "#f472b6", "#8b7cf6", COLORS.suspicious, "#ff8a5c"],
            borderRadius: 6,
            maxBarThickness: 46
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: {
              grid: { display: false },
              ticks: { color: COLORS.muted }
            },
            y: {
              beginAtZero: true,
              grid: { color: COLORS.grid },
              ticks: { color: COLORS.muted, precision: 0 }
            }
          }
        }
      });
    }

    var activityCanvas = document.getElementById("activity-chart");
    if (activityCanvas) {
      charts.activity = new Chart(activityCanvas, {
        type: "bar",
        data: {
          labels: activityLabels(stats),
          datasets: [{
            label: "Checks per day",
            data: activityValues(stats),
            backgroundColor: "rgba(63, 169, 255, 0.65)",
            borderColor: COLORS.accent,
            borderWidth: 1,
            borderRadius: 6,
            maxBarThickness: 42
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: {
              grid: { display: false },
              ticks: { color: COLORS.muted }
            },
            y: {
              beginAtZero: true,
              grid: { color: COLORS.grid },
              ticks: { color: COLORS.muted, precision: 0 }
            }
          }
        }
      });
    }
  }

  function riskValues(stats) {
    var byRisk = stats.results_by_risk || {};
    return [
      Number(byRisk.SAFE || 0),
      Number(byRisk.SUSPICIOUS || 0),
      Number(byRisk.DANGEROUS || 0)
    ];
  }

  function typeKeys(stats) {
    return Object.keys(stats.by_type || {});
  }

  function typeLabels(stats) {
    var labels = stats.type_labels || {};
    return typeKeys(stats).map(function (key) {
      return labels[key] || key;
    });
  }

  function typeValues(stats) {
    var byType = stats.by_type || {};
    return typeKeys(stats).map(function (key) {
      return Number(byType[key] || 0);
    });
  }

  function activityLabels(stats) {
    return (stats.daily_activity || []).map(function (day) {
      return day.label;
    });
  }

  function activityValues(stats) {
    return (stats.daily_activity || []).map(function (day) {
      return Number(day.count || 0);
    });
  }

  function updateCharts(stats) {
    if (!charts.risk && !charts.type && !charts.activity) {
      return;
    }
    if (charts.risk) {
      var byRisk = stats.results_by_risk || {};
      charts.risk.data.datasets[0].data = [
        Number(byRisk.SAFE || 0),
        Number(byRisk.SUSPICIOUS || 0),
        Number(byRisk.DANGEROUS || 0)
      ];
      charts.risk.update();
    }
    if (charts.type) {
      charts.type.data.labels = typeLabels(stats);
      charts.type.data.datasets[0].data = typeValues(stats);
      charts.type.update();
    }
    if (charts.activity) {
      charts.activity.data.labels = activityLabels(stats);
      charts.activity.data.datasets[0].data = activityValues(stats);
      charts.activity.update();
    }
  }

  function applyStats(stats) {
    if (!stats || typeof stats !== "object") {
      return;
    }
    updateStatCards(stats);
    updateTable(stats);
    updateCharts(stats);
  }

  var isFetching = false;

  function refresh() {
    if (isFetching) {
      return;
    }
    isFetching = true;
    fetch(endpoint, {
      method: "GET",
      cache: "no-store",
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("Request failed with status " + response.status);
        }
        return response.json();
      })
      .then(function (stats) {
        applyStats(stats);
        setStatus(true);
      })
      .catch(function () {
        setStatus(false);
      })
      .finally(function () {
        isFetching = false;
      });
  }

  // Initial render from the server-embedded snapshot, then live polling.
  if (initialStats) {
    applyStats(initialStats);
  }
  createCharts(initialStats || {});
  setStatus(true);

  window.setInterval(refresh, POLL_INTERVAL_MS);
})();
