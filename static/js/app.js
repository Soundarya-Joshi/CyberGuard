// Shared helpers + incident page buttons. No inline scripts (strict Content-Security-Policy).
const csrfToken = () => document.querySelector('meta[name="csrf-token"]').content;

async function api(method, url, body) {
  const res = await fetch(url, {
    method, credentials: "same-origin",
    headers: {"Content-Type": "application/json", "X-CSRFToken": csrfToken()},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error ? (data.details ? data.error + " " + Object.values(data.details).join(" ") : data.error) : "Request failed");
  return data;
}

function showResult(message, kind) {
  const box = document.getElementById("action-result");
  if (!box) return;
  box.className = "alert alert-" + kind;
  box.textContent = message;
}

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-action],[data-status]");
  if (!button) return;
  const id = button.dataset.incident;
  button.disabled = true;
  try {
    let data;
    if (button.dataset.action) {
      data = await api("POST", `/api/incidents/${id}/response`, {action_type: button.dataset.action});
    } else {
      data = await api("PUT", `/api/incidents/${id}`, {status: button.dataset.status});
      data.message = "Status updated to " + data.status;
    }
    showResult(data.message, "success");
    setTimeout(() => location.reload(), 900);
  } catch (err) {
    showResult(err.message, "danger");
    button.disabled = false;
  }
});

document.addEventListener("submit", (event) => {
  const message = event.target.dataset.confirm;
  if (message && !confirm(message)) event.preventDefault();
});
