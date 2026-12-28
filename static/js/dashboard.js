/* Frontend helpers for Linux Server Doctor */

async function triggerDiagnosis(btn) {
  btn.disabled = true;
  const orig = btn.innerText;
  btn.innerText = "Running diagnosis...";
  try {
    const resp = await fetch("/api/diagnose", { method: "POST" });
    const data = await resp.json();
    if (!resp.ok) {
      alert(data.error || "Diagnosis failed");
      return;
    }
    window.location.reload();
  } catch (err) {
    alert("Request failed: " + err);
  } finally {
    btn.disabled = false;
    btn.innerText = orig;
  }
}

async function runApprovedRepair(actionId, target = null) {
  const targetLabel = target ? ` on '${target}'` : "";
  const confirmed = confirm(
    `Administrator Approval Required:\nExecute allowlisted repair '${actionId}'${targetLabel}?`
  );
  if (!confirmed) return;

  try {
    const resp = await fetch("/api/repair", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action_id: actionId, target: target, approved: true }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      alert("Repair blocked: " + (data.error || resp.statusText));
      return;
    }
    alert(
      `Repair ${data.success ? "SUCCEEDED" : "FAILED"}\n` +
      `Verification: ${data.verification_result}\n\n` +
      `Rollback note: ${data.rollback_instructions}`
    );
    window.location.reload();
  } catch (err) {
    alert("Repair request error: " + err);
  }
}

async function acknowledgeAlert(alertId) {
  const resp = await fetch(`/api/alerts/${alertId}/ack`, { method: "POST" });
  if (resp.ok) {
    window.location.reload();
  } else {
    const data = await resp.json().catch(() => ({}));
    alert(data.error || "Could not acknowledge alert.");
  }
}

async function createBackupNow(btn) {
  btn.disabled = true;
  try {
    const resp = await fetch("/api/backups/create", { method: "POST" });
    const data = await resp.json();
    if (!resp.ok) {
      alert(data.error || "Backup failed");
      return;
    }
    alert(`Backup created: ${data.backup_name}\nSHA-256: ${data.checksum}`);
    window.location.reload();
  } finally {
    btn.disabled = false;
  }
}
   
