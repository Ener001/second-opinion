// Runs the web protector in a real browser with an empty temporary profile. Every address leads to this PC, so no real scam site is contacted.
// node tests/browser_test.js [browser.exe] [big-list.txt]
const { spawn } = require("child_process"), fs = require("fs"), os = require("os"), path = require("path"), http = require("http"), assert = require("assert");
const exe = process.argv[2] || "C:/Program Files/Google/Chrome/Application/chrome.exe", big = process.argv[3];
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "so-web-")), ext = path.join(tmp, "ext"), sleep = ms => new Promise(r => setTimeout(r, ms));
fs.cpSync(path.join(__dirname, "../secondopinion/web"), ext, { recursive: true });
let mode = "good", hits = [];
const list = ["scam.example", "sub.shared.weebly.com", "steamcommunity.com", "script.example", "bad line!"].concat(Array.from({ length: 1500 }, (_, i) => `filler${i}.example`), big ? fs.readFileSync(big, "utf8").trim().split("\n") : []).join("\n");
const server = http.createServer((q, r) => {
  hits.push(q.headers.host + q.url);
  if (q.url === "/list") return mode === "good" ? r.writeHead(200, { etag: '"1"', "access-control-allow-origin": "*" }).end(list) : r.writeHead(200).end("oops");
  if (q.url === "/hop") return r.writeHead(302, { location: "http://scam.example/after" }).end();
  if (q.url === "/hop2") return r.writeHead(302, { location: "http://paypal-login.com/x" }).end();
  r.writeHead(200, { "content-type": "text/html" }).end(`<title>page</title>${q.headers.host}<script src="http://script.example/x.js"></script>`);
});
server.listen(0, "127.0.0.1", async () => {
  const port = server.address().port, bg = path.join(ext, "background.js"), src = fs.readFileSync(bg, "utf8"), changed = src.replace(/const LIST = "[^"]+"/, `const LIST = "http://127.0.0.1:${port}/list"`);
  assert.notEqual(src, changed); fs.writeFileSync(bg, changed);
  const b = spawn(exe, ["--remote-debugging-pipe", "--enable-unsafe-extension-debugging", "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-features=HttpsUpgrades,HttpsFirstBalancedMode,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2", `--user-data-dir=${path.join(tmp, "profile")}`,
    `--host-resolver-rules=MAP * 127.0.0.1:${port}`, "about:blank"], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
  let n = 0, buf = "", wait = new Map();
  b.stdio[4].on("data", d => { buf += d; let i; while ((i = buf.indexOf("\0")) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); if (m.id) { const [ok, no] = wait.get(m.id); wait.delete(m.id); m.error ? no(new Error(m.error.message)) : ok(m.result); } } });
  const send = (method, params = {}, sessionId) => new Promise((ok, no) => { wait.set(++n, [ok, no]); b.stdio[3].write(JSON.stringify({ id: n, method, params, sessionId }) + "\0"); });
  let failed = null;
  const guard = setTimeout(() => { console.log("too slow"); b.kill(); process.exit(1); }, 75000);
  try {
    const { id } = await send("Extensions.loadUnpacked", { path: ext }), stop = `chrome-extension://${id}/stop.html`;
    const worker = async () => { for (let i = 0; i < 60; i++) { const t = (await send("Target.getTargets")).targetInfos.find(t => t.type === "service_worker" && t.url.includes(id)); if (t) return (await send("Target.attachToTarget", { targetId: t.targetId, flatten: true })).sessionId; await sleep(250); } throw new Error("no worker"); };
    const run = async (s, code) => { const r = await send("Runtime.evaluate", { expression: code, awaitPromise: true, returnByValue: true, userGesture: true }, s); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text); return r.result.value; };
    const w = await worker(), t0 = Date.now(); let state;
    for (let i = 0; i < 60 && !await run(w, "typeof chrome !== 'undefined' && !!chrome.storage"); i++) await sleep(200);
    for (let i = 0; i < 160; i++) { state = await run(w, 'chrome.storage.local.get()'); if (state.count || state.error) break; await sleep(250); }
    console.log("list loaded:", state.count, "sites, error:", JSON.stringify(state.error || ""), "in", ((Date.now() - t0) / 1000).toFixed(1) + "s");
    assert(state.count >= 1500 && !state.error);
    const { targetId } = await send("Target.createTarget", { url: "about:blank" }), p = (await send("Target.attachToTarget", { targetId, flatten: true })).sessionId;
    const open = async u => { hits = []; const t = Date.now(); await send("Page.navigate", { url: u }, p); for (let i = 0, last = ""; i < 40; i++) { await sleep(100); const now = await run(p, "location.href + ' ' + document.readyState"); if (now === last && now.endsWith("complete") && i > 4) break; last = now; } return run(p, "({url: location.href, text: document.body.innerText, title: document.title})"); };
    const is = async (name, u, want) => { const g = await open(u), got = g.url.startsWith(stop + "?list") ? "scam page" : g.url.startsWith(stop + "?like") ? "lookalike page" : g.url.startsWith("http://") && g.text.includes(new URL(g.url).host) ? "opens" : "error page " + g.url; console.log(got === want ? "ok  " : "FAIL", name, "->", got); if (got !== want) failed = name; return g; };
    await is("normal site", "http://normal.example/", "opens");
    assert(!hits.some(h => h.startsWith("script.example")), "a listed site could still load a script"); console.log("ok   script from a listed site is blocked");
    let g = await is("listed site", "http://scam.example/login?a=1", "scam page"); assert(!hits.some(h => h.startsWith("scam.example")), "listed site was contacted"); console.log("     page says:", g.text.split("\n")[0]);
    await is("part of a listed site", "http://www.scam.example/", "scam page");
    await is("redirect to a listed site", "http://normal.example/hop", "scam page");
    await is("listed page on shared hosting", "http://sub.shared.weebly.com/", "scam page");
    await is("other page on the same hosting", "http://honest.weebly.com/", "opens");
    await is("Steam, wrongly on the list", "http://steamcommunity.com/", "opens");
    g = await is("lookalike", "http://paypa1.com/pay", "lookalike page"); console.log("     page says:", g.text.split("\n")[0]);
    await is("redirect to a lookalike", "http://normal.example/hop2", "lookalike page");
    await run(p, "document.getElementById('go').click()"); await sleep(1500);
    console.log("     after 'I know this site':", await run(p, "location.href")); assert((await run(p, "location.href")).startsWith("http://paypal-login.com/"));
    await is("that lookalike again", "http://paypal-login.com/", "opens"); await is("another lookalike still warns", "http://paypal-support.net/", "lookalike page");
    await is("listed site", "http://scam.example/", "scam page"); await run(p, "document.getElementById('go').click()"); await sleep(1500);
    assert((await run(p, "location.href")).startsWith("http://scam.example/")); console.log("ok   'Open it anyway' works");
    // a scam page must not be able to use our stop page as a springboard
    await send("Page.navigate", { url: stop + "?list#javascript:document.title='hacked'" }, p); await sleep(500); assert(await run(p, "document.getElementById('go').hidden")); console.log("ok   refuses odd addresses");
    mode = "broken"; await run(w, "chrome.storage.local.remove('tag').then(update)"); state = await run(w, "chrome.storage.local.get()"); console.log("broken list ->", state.error, "| still", state.count);
    await is("still protected after a broken update", "http://filler7.example/", "scam page");
  } catch (e) { failed = e.stack; }
  clearTimeout(guard); b.kill(); server.close(); await sleep(800);
  try { fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); } catch { console.log("temporary profile left in", tmp); }
  console.log(failed ? "FAILED: " + failed : "OK"); process.exit(failed ? 1 : 0);
});
