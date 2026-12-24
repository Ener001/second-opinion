const $ = id => document.getElementById(id);
async function show() {
  const { count = 0, updated = 0, error = "", known = [] } = await chrome.storage.local.get(["count", "updated", "error", "known"]);
  const old = Date.now() - updated > 7 * 864e5;
  $("state").textContent = !count ? "Scam list not loaded yet" : old ? "Scam list is out of date" : "Web protector is on";
  $("info").textContent = count ? count.toLocaleString() + " scam sites blocked. Updated " + new Date(updated).toLocaleString() + "." : "Lookalike warnings already work.";
  $("error").textContent = error ? "Last update failed: " + error : "";
  $("forget").hidden = !known.length;
}
$("update").onclick = async () => { $("update").disabled = true; $("update").textContent = "Updating..."; await chrome.runtime.sendMessage({ do: "update" }); $("update").disabled = false; $("update").textContent = "Update now"; show(); };
$("forget").onclick = async () => { await chrome.runtime.sendMessage({ do: "forget" }); show(); };
show();
