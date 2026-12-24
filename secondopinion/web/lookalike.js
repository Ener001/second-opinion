// Finds addresses that imitate a well-known name. Nothing here uses the network.
const BRANDS = {
  paypal: ["paypal.com", "paypal.me", "paypalobjects.com", "paypal-community.com"], google: ["google.com", "goo.gle", "withgoogle.com"], youtube: ["youtube.com"], microsoft: ["microsoft.com", "office.com", "microsoftonline.com", "microsoftstore.com"],
  microsoftonline: ["microsoftonline.com"], ing: ["ing.nl", "ing.com"], outlook: ["outlook.com", "outlook.live.com"], amazon: ["amazon.com", "amazon.jobs", "amazon.science", "amazon.dev"], apple: ["apple.com", "apple.news"], icloud: ["icloud.com"], facebook: ["facebook.com", "facebook.net"], instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com", "whatsapp.net"], telegram: ["telegram.org", "telegram.me", "telegramdesktop.com"], netflix: ["netflix.com", "netflix.net"], spotify: ["spotify.com"], discord: ["discord.com", "discord.gg", "discord.gift", "discord.new", "discord.dev", "discordapp.com", "discordapp.net"], steamcommunity: ["steamcommunity.com"],
  steampowered: ["steampowered.com"], roblox: ["roblox.com"], riotgames: ["riotgames.com", "riotgames.cn"], leagueoflegends: ["leagueoflegends.com"], epicgames: ["epicgames.com", "epicgames.dev"], minecraft: ["minecraft.net", "minecraft.wiki"], twitch: ["twitch.tv", "twitch.com"],
  github: ["github.com", "github.io", "github.dev", "github.blog", "github.community"], dropbox: ["dropbox.com", "dropbox.tech"], linkedin: ["linkedin.com", "linkedin.cn"], coinbase: ["coinbase.com"], binance: ["binance.com", "binance.us"], metamask: ["metamask.io"], blockchain: ["blockchain.com", "blockchain.info"],
  trezor: ["trezor.io"], ledger: ["ledger.com", "ledger.fr"], revolut: ["revolut.com"], rabobank: ["rabobank.nl", "rabobank.com"], abnamro: ["abnamro.nl", "abnamro.com"], digid: ["digid.nl"], postnl: ["postnl.nl", "postnl.post", "postnl.be"], belastingdienst: ["belastingdienst.nl"],
  marktplaats: ["marktplaats.nl", "marktplaats.com"], mijnoverheid: ["mijn.overheid.nl", "mijnoverheid.nl"], garanti: ["garantibbva.com.tr", "garanti.com.tr"], akbank: ["akbank.com"], ziraatbank: ["ziraatbank.com.tr"], turkiye: ["turkiye.gov.tr"]
};
// these run real shops or services under many countries, such as google.nl and amazon.de
const WORLDWIDE = new Set(["google", "amazon", "ebay", "apple", "paypal", "spotify", "microsoft", "binance", "ing"]);
// paypalsecurelogin.com, paypalidentitycheck.net
const GLUED = /^(secure|security|login|signin|account|verif|update|confirm|identity|billing|payment|support|service|refund|recover|unlock|wallet)|(login|signin|verify|verification|center|centre|check|update|updates|billing|support|service|secure|account|confirm|refund)$/;
// money and account names: hardly any honest site puts these next to other words, so any extra word is enough
const STRICT = new Set(["paypal", "netflix", "rabobank", "abnamro", "digid", "postnl", "belastingdienst", "mijnoverheid", "garanti", "akbank", "ziraatbank", "metamask", "coinbase", "binance", "instagram", "whatsapp", "icloud", "facebook", "revolut", "steamcommunity", "microsoftonline"]);
const COUNTRY = new Set("nl de fr es it be uk co.uk com.tr ca com.au com.br co.jp jp in at ch pl se dk no fi ie pt cz gr hu ro sg ae sa eg com.mx com.be co.in co.za co.kr co.nz com.sg cn com.hk com.tw lu sk bg hr si lt lv ee is".split(" "));
const TWO_PART = new Set("co.uk org.uk ac.uk gov.uk com.tr gov.tr org.tr edu.tr com.au com.br co.jp co.in co.za co.kr co.nz com.sg com.mx com.hk com.tw com.et com.co com.ar com.pl com.ua com.cn com.my com.ph com.vn com.pk com.ng".split(" "));
// anyone can open a page here, so the part in front of these names says nothing about the owner
const SHARED = ["github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "blogspot.com", "weebly.com", "wixsite.com", "000webhostapp.com", "godaddysites.com", "gitbook.io", "webflow.io", "framer.app", "framer.website",
  "herokuapp.com", "onrender.com", "glitch.me", "replit.app", "surge.sh", "wordpress.com", "square.site", "weeblysite.com", "azurewebsites.net", "typedream.app", "carrd.co", "duckdns.org", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "dpdns.org"];
const BAIT = /^(log-?in|sign-?in|logon|verify|verification|secure|security|support|help|account|accounts|update|wallet|gift|gifts|free|nitro|bonus|pay|payment|payments|billing|unlock|confirm|recovery|recover|service|auth|id|web|app|online|bank|robux|skins?|trade|claim|airdrop|promo|refund|track|tracking|pakket|betaling|betaal|inloggen|giris|onay|guvenlik|odeme|hesap|destek|clone|my|mijn|nl|tr|team|teams|office\d*|drive|docs|share|find|gov|verified|badge|extension|suite|live|desktop|download|installer|vbucks|coins|gems|trade|trading|offer|offers|deal|giveaway|win|prize|reward|rewards|key|keys|activate|activation|betaalpas|pas|verificatie|teruggave|premium|safe|safety|alert|alerts|notice|help-?desk|center|centre|customer|care|invoice|factuur|fatura|order|orders|delivery|session|user|users|profile|password|reset|2fa|mfa|sso|portal|connect|sync|swap|seed|staking|presale|skin|skins)\d*$/;
// real names that are only one letter away from a brand
const FINE = new Set(["paypay", "switch", "stitch", "ledges", "ledge", "discard", "discords", "goggle", "goggles", "amazone", "amazons", "apples", "applet", "minecrafts", "pledger", "ledgers", "dropbx", "revolt", "garantie", "garantia", "garant", "guarani", "outlooks", "blockchains"]);
const SHAPES = { "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ո": "n", "ս": "u", "ɡ": "g", "ɑ": "a", "ı": "i", "ł": "l", "ø": "o", "α": "a", "ο": "o", "ρ": "p", "ν": "v", "κ": "k", "т": "t", "к": "k", "м": "m", "в": "b", "п": "n", "г": "r", "ь": "b", "ӏ": "l", "đ": "d", "ß": "b" };

function decodePunycode(s) {
  let n = 128, i = 0, bias = 72, cut = s.lastIndexOf("-"), out = cut > 0 ? [...s.slice(0, cut)] : [];
  for (let p = cut > 0 ? cut + 1 : 0; p < s.length;) {
    const old = i;
    for (let w = 1, k = 36; ; k += 36) {
      if (p >= s.length) return s;
      const c = s.charCodeAt(p++), d = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : 99;
      if (d === 99) return s;
      i += d * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (d < t) break;
      w *= 36 - t;
    }
    let delta = old === 0 ? Math.floor((i - old) / 700) : (i - old) >> 1, k = 0;
    delta += Math.floor(delta / (out.length + 1));
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
    bias = k + Math.floor(36 * delta / (delta + 38));
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    if (n > 0x10ffff) return s;
    out.splice(i++, 0, String.fromCodePoint(n));
  }
  return out.join("");
}
const readable = host => host.split(".").map(l => l.startsWith("xn--") ? decodePunycode(l.slice(4)) : l).join(".");
const latin = s => [...s.normalize("NFD").replace(/[\u0300-\u036f]/g, "")].map(c => SHAPES[c] || c).join("");
// what the eye reads: 0 as o, 1 as l, rn as m
const seen = s => latin(s).replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t").replace(/8/g, "b").replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl(?=[aeiou])/g, "d");

function oneSlip(a, b) {      // one letter added, missing, changed or swapped
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  if (a.length === b.length) return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
  return a.length > b.length ? a.slice(i + 1) === b.slice(i) : a.slice(i) === b.slice(i + 1);
}
const LOOKS = Object.fromEntries(Object.keys(BRANDS).map(b => [b, seen(b)])), OFFICIAL = Object.values(BRANDS).flat().filter(d => !SHARED.includes(d));
const isUnder = (host, d) => host === d || host.endsWith("." + d);

function lookalike(rawHost) {
  const host = rawHost.toLowerCase().replace(/\.$/, "");
  if (SHARED.includes(host)) return null;
  if (!host.includes(".") || /^[\d.]+$/.test(host) || host.includes(":")) return null;
  if (OFFICIAL.some(d => isUnder(host, d))) return null;
  const shown = readable(host), parts = shown.split("."), shared = SHARED.find(d => isUnder(shown, d) && shown !== d);
  const tail = shared ? shared.split(".").length : TWO_PART.has(parts.slice(-2).join(".")) ? 2 : 1;
  const suffix = parts.slice(-tail).join("."), front = parts.slice(0, -tail), main = front[front.length - 1] || "";
  const result = (brand, why) => ({ brand, real: BRANDS[brand][0], shown, why });
  const foreign = [...main].some(c => c.charCodeAt(0) > 127);
  const words = main.split("-"), looks = seen(main), wordLooks = words.map(seen), before = (shared ? front : front.slice(0, -1)).join(".");
  for (const brand of Object.keys(BRANDS)) {
    const same = main === brand;
    if (same && !shared) {
      if (WORLDWIDE.has(brand) && COUNTRY.has(suffix)) return null;
      return result(brand, "It uses the name with a different ending than the real site.");
    }
    if (foreign && (latin(main) === brand || latin(main).split("-").includes(brand))) return result(brand, "It uses letters from another alphabet that look the same.");
    if (!same && (looks === LOOKS[brand] || words.some((w, i) => w !== brand && wordLooks[i] === LOOKS[brand]))) return result(brand, "It swaps letters for lookalikes, such as 0 for o or 1 for l.");
    if (!same && main.replace(/-/g, "") === brand && brand.length >= 5) return result(brand, "It splits the name with a dash.");
    // paypal.com-signin.info, steamcommunity.com.ru
    if (BRANDS[brand].some(d => { const at = ("." + shown).search(new RegExp("[.-]" + d.replace(/\./g, "\\.") + "[.-]")); return at >= 0 && !SHARED.includes(d); })) return result(brand, "The real address is only the first part. The site itself is " + parts.slice(-tail - 1).join(".") + ".");
    const bait = words.some(w => BAIT.test(w) || /^\d+$/.test(w)), long = brand.length >= 5;
    if (STRICT.has(brand) && words.length > 1 && words.includes(brand)) return result(brand, "It puts the name next to other words.");
    if (long && words.some(w => w !== brand && (w.startsWith(brand) && BAIT.test(w.slice(brand.length)) || w.endsWith(brand) && BAIT.test(w.slice(0, -brand.length))))) return result(brand, "It puts the name next to words such as login or support.");
    if (STRICT.has(brand) && words.some(w => w !== brand && w.startsWith(brand) && GLUED.test(w.slice(brand.length)))) return result(brand, "It puts the name next to words such as login or support.");
    if (brand.length >= 6 && bait && words.some(w => !FINE.has(w) && oneSlip(w, brand))) return result(brand, "It is one letter away from the real name.");
    // steam-community-trade.com: a dash inside the name, plus a bait word
    if (long && bait && words.some((_, i) => words.some((_, j) => j > i && words.slice(i, j + 1).join("") === brand))) return result(brand, "It splits the name with a dash.");
    // netflix.billing-update.com
    if (long && bait && !shared && front.slice(0, -1).some(l => l.split("-").includes(brand))) return result(brand, "The name is only in front. The site itself is " + parts.slice(-tail - 1).join(".") + ".");
    // paypal-login.com, login.paypal-check.xyz, paypallogin.com
    if (words.includes(brand) && words.some(w => BAIT.test(w) || /^\d+$/.test(w))) return result(brand, "It puts the name next to words such as login or support.");
    // paypal.com.something.xyz
    if (before && BRANDS[brand].some(d => ("." + before + ".").includes("." + d + ".") || before.split(".").includes(d.replace(/\./g, "-")))) return result(brand, "The real address is only the first part. The site itself is " + parts.slice(-tail - 1).join(".") + ".");
    if (brand.length >= 6 && !FINE.has(main) && words.length === 1 && oneSlip(main, brand)) return result(brand, "It is one letter away from the real name.");
  }
  return null;
}
if (typeof module !== "undefined") module.exports = { lookalike, decodePunycode, readable, BRANDS, SHARED };
