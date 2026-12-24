const $ = id => document.getElementById(id), like = location.search === "?like";
let url = null;
try { url = new URL(location.hash.slice(1)); } catch {}
if (url && !/^https?:$/.test(url.protocol)) url = null;      // never open anything but a normal web address from here
const host = url ? url.hostname : "", found = like && host ? lookalike(host) : null;
document.body.className = like ? "like" : "list";
$("host").textContent = host ? readable(host) + (readable(host) !== host ? "  (" + host + ")" : "") : "Unknown";
if (like) {
  $("head").textContent = found ? "This may not be the real " + found.real : "Check this address";
  $("why").textContent = found ? found.why : "This address looks like a well-known name.";
  if (found) { $("real").hidden = false; $("realhost").textContent = found.real; }
  $("advice").textContent = "Don't sign in or pay here if you came from a message, email or ad. If you know this site, you can continue. This is a guess from the address, so it can be wrong.";
  $("go").textContent = "I know this site";
} else {
  $("head").textContent = "Known scam site";
  $("why").textContent = "This address is on a public list of sites that steal passwords or money.";
  $("advice").textContent = "Don't enter anything here. If you already did, change that password on the real site.";
  $("go").textContent = "Open it anyway";
}
$("go").hidden = !host;
$("back").onclick = () => history.length > 2 ? history.go(-2) : location.replace("about:blank");
$("go").onclick = async () => { await chrome.runtime.sendMessage({ do: "allow", host, forever: like }); location.replace(url.href); };
