// Draws the four dashboard charts from /api/dashboard/stats.
const palette = {LOW: "#3d9a6b", MEDIUM: "#d6a23a", HIGH: "#e2793d", CRITICAL: "#d94b4b"};
const common = {responsive: true, maintainAspectRatio: false,
  plugins: {legend: {labels: {color: "#8fa3ba"}}},
  scales: {x: {ticks: {color: "#8fa3ba"}, grid: {color: "#2a3b52"}}, y: {beginAtZero: true, ticks: {color: "#8fa3ba", precision: 0}, grid: {color: "#2a3b52"}}}};
const noAxes = {responsive: true, maintainAspectRatio: false, plugins: {legend: {position: "bottom", labels: {color: "#8fa3ba"}}}};

fetch("/api/dashboard/stats", {credentials: "same-origin"}).then(r => r.json()).then(s => {
  new Chart("chartSeverity", {type: "doughnut", options: noAxes, data: {labels: Object.keys(s.by_severity),
    datasets: [{data: Object.values(s.by_severity), backgroundColor: Object.keys(s.by_severity).map(k => palette[k]), borderColor: "#16212f"}]}});
  new Chart("chartType", {type: "bar", options: {...common, indexAxis: "y", plugins: {legend: {display: false}}},
    data: {labels: Object.keys(s.by_type), datasets: [{data: Object.values(s.by_type), backgroundColor: "#5ec2d6"}]}});
  new Chart("chartStatus", {type: "bar", options: {...common, plugins: {legend: {display: false}}},
    data: {labels: Object.keys(s.by_status), datasets: [{data: Object.values(s.by_status), backgroundColor: "#7cb7ff"}]}});
  new Chart("chartTime", {type: "line", options: {...common, plugins: {legend: {display: false}}},
    data: {labels: s.over_time.labels, datasets: [{data: s.over_time.values, borderColor: "#5ec2d6", backgroundColor: "rgba(94,194,214,.15)", fill: true, tension: .3}]}});
});
