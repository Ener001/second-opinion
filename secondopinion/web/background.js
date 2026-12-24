importScripts("lookalike.js");
const LIST = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt";      // Phishing.Database, MIT license
const PER_RULE = 2000, STOP = chrome.runtime.getURL("stop.html");
// a mistake in the public list must never block one of these
const NEVER = ["google.com", "youtube.com", "microsoft.com", "microsoftonline.com", "live.com", "office.com", "windows.com", "windowsupdate.com", "apple.com", "icloud.com", "amazon.com", "github.com", "paypal.com", "facebook.com", "instagram.com", "whatsapp.com", "telegram.org",
  "netflix.com", "discord.com", "steampowered.com", "steamcommunity.com", "riotgames.com", "wikipedia.org", "reddit.com", "linkedin.com", "cloudflare.com", "mozilla.org", "overheid.nl", "belastingdienst.nl", "digid.nl", "rabobank.nl", "ing.nl", "abnamro.nl", "tue.nl", "turkiye.gov.tr", "avg.com", "phish.co.za"];
const KINDS = ["sub_frame", "script", "xmlhttprequest", "object", "websocket", "other"];
let queue = Promise.resolve();      // one change at a time
const inLine = job => (queue = queue.then(job, job));

function parse(text) {
  const shared = new Set(SHARED), never = new Set([...NEVER, ...Object.values(BRANDS).flat()]), out = new Set();
  for (const line of text.split("\n")) {
    const d = line.trim().toLowerCase();
    if (d.length < 254 && /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(d) && !/^[\d.]+$/.test(d) && !shared.has(d) && !never.has(d)) out.add(d);
  }
  return [...out];
}

async function setRules(domains) {
  const rules = [];
  for (let i = 0; i < domains.length; i += PER_RULE) {
    const requestDomains = domains.slice(i, i + PER_RULE), id = rules.length + 1;
    rules.push({ id, priority: 1, condition: { requestDomains, regexFilter: "^https?://.*", resourceTypes: ["main_frame"] }, action: { type: "redirect", redirect: { regexSubstitution: STOP + "?list#\\0" } } });
    rules.push({ id: id + 1, priority: 1, condition: { requestDomains, resourceTypes: KINDS }, action: { type: "block" } });
  }
  const old = (await chrome.declarativeNetRequest.getDynamicRules()).map(r => r.id);
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old, addRules: rules });      // all or nothing, so protection never has a gap
}

const update = () => inLine(async () => {
  try {
    const { tag } = await chrome.storage.local.get("tag");
    const r = await fetch(LIST, { cache: "no-store", credentials: "omit", headers: tag ? { "If-None-Match": tag } : {} });
    if (r.status !== 304) {
      if (!r.ok) throw new Error("The list site answered " + r.status);
      const domains = parse(await r.text()), { count = 0 } = await chrome.storage.local.get("count");
      // a broken or emptied list must not switch the protection off
      if (domains.length < 1000 || domains.length < count / 4) throw new Error("The new list looked broken, so the old one is still used");
      await setRules(domains);
      await chrome.storage.local.set({ count: domains.length, tag: r.headers.get("etag") || "" });
    }
    await chrome.storage.local.set({ updated: Date.now(), error: "" });
  } catch (e) {
    await chrome.storage.local.set({ error: String(e.message || e) });
  }
  await badge();
});

async function badge() {
  const { count = 0, updated = 0 } = await chrome.storage.local.get(["count", "updated"]);
  const bad = !count || Date.now() - updated > 7 * 864e5;
  await chrome.action.setBadgeText({ text: bad ? "!" : "" });
  await chrome.action.setBadgeBackgroundColor({ color: "#d9480f" });
}

// one visit: until the browser closes. Lookalikes you know are remembered.
const allow = (host, forever) => inLine(async () => {
  const rules = await chrome.declarativeNetRequest.getSessionRules();
  if (!rules.some(r => r.condition.requestDomains.includes(host)))
    await chrome.declarativeNetRequest.updateSessionRules({ addRules: [{ id: Math.max(0, ...rules.map(r => r.id)) + 1, priority: 9, action: { type: "allow" }, condition: { requestDomains: [host], resourceTypes: ["main_frame", ...KINDS] } }] });
  if (forever) {
    const { known = [] } = await chrome.storage.local.get("known");
    await chrome.storage.local.set({ known: [...new Set([...known, host])].slice(-500) });
  }
});

async function look(d) {
  if (d.frameId !== 0 || !/^https?:/.test(d.url)) return;
  const host = new URL(d.url).hostname, found = lookalike(host);
  if (!found) return;
  const { known = [] } = await chrome.storage.local.get("known");
  if (known.includes(host)) return;
  // in the list already: that page explains it better
  const tab = await chrome.tabs.get(d.tabId).catch(() => null);
  if (tab && (tab.url || "").startsWith(STOP + "?list")) return;
  await chrome.tabs.update(d.tabId, { url: STOP + "?like#" + d.url });
}
chrome.webNavigation.onBeforeNavigate.addListener(look);
chrome.webNavigation.onCommitted.addListener(look);      // also after a redirect

chrome.runtime.onInstalled.addListener(() => { chrome.alarms.create("update", { periodInMinutes: 720 }); update(); });
chrome.runtime.onStartup.addListener(async () => {
  if (!await chrome.alarms.get("update")) chrome.alarms.create("update", { periodInMinutes: 720 });
  const { updated = 0 } = await chrome.storage.local.get("updated");
  if (Date.now() - updated > 12 * 36e5) update(); else badge();
});
chrome.alarms.onAlarm.addListener(a => { if (a.name === "update") update(); });
chrome.runtime.onMessage.addListener((m, sender, answer) => {
  if (sender.id !== chrome.runtime.id || !(sender.url || "").startsWith(chrome.runtime.getURL(""))) return;
  if (m.do === "allow") allow(m.host, m.forever).then(() => answer(true));
  else if (m.do === "update") update().then(() => answer(true));
  else if (m.do === "forget") chrome.storage.local.set({ known: [] }).then(() => answer(true));
  else return;
  return true;
});
