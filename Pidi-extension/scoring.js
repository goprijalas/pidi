// scoring.js — Pidi's BRAIN.
// No browser code in here, so we can test it in plain Node AND reuse it in the extension.

const Pidi = (() => {
  // ───────────── 1. WHAT WE KNOW (v0 = tiny lists; Phase 2 loads these from threat feeds) ─────────────
  // Real, official domains of brands scammers love to copy. Extend this list carefully (verify each one!).
  const OFFICIAL = {
    sbi: ["sbi.co.in", "onlinesbi.sbi"],
    hdfc: ["hdfcbank.com"],
    icici: ["icicibank.com"],
    paytm: ["paytm.com"],
    phonepe: ["phonepe.com"],
    amazon: ["amazon.in", "amazon.com"],
    flipkart: ["flipkart.com"],
    google: ["google.com", "google.co.in"],
    irctc: ["irctc.co.in"],
    npci: ["npci.org.in"],
    microsoft: ["microsoft.com", "live.com", "office.com"],
    facebook: ["facebook.com"],
    instagram: ["instagram.com"],
    whatsapp: ["whatsapp.com"],
    netflix: ["netflix.com"],
    paypal: ["paypal.com"],
  };
  // Big legit domains that merely CONTAIN brand names (amazonaws.com contains "amazon" but isn't a scam).
  const ALSO_TRUSTED = new Set([
    "amazonaws.com", "googleusercontent.com", "googleapis.com", "gstatic.com",
    "wikipedia.org", "github.com", "youtube.com",
  ]);
  // Fake domains on the reserved ".test" TLD so you can try the "known bad" path safely.
  const KNOWN_BAD = new Set(["free-iphone-winner.test", "sbi-kyc-update.test"]);

  const BAD_TLDS = new Set(["top", "xyz", "click", "icu", "buzz", "sbs", "cfd", "gq", "tk", "ml", "cf", "ga", "rest", "monster"]);
  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at"]);
  const URL_WORDS = ["verify", "kyc", "update", "secure", "login", "signin", "reward", "claim", "refund", "prize", "bonus", "gift", "suspend", "unlock"];
  // Poor-man's Public Suffix List. (Real tools use the full list: publicsuffix.org)
  const TWO_LEVEL = new Set(["co.in", "org.in", "net.in", "gov.in", "nic.in", "ac.in", "edu.in", "res.in", "co.uk", "com.au", "co.jp", "com.br"]);

  // ───────────── 2. SMALL TOOLS ─────────────
  function registeredDomain(host) {
    // "login.sbi-secure.xyz" -> "sbi-secure.xyz" ; "www.sbi.co.in" -> "sbi.co.in"
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) return host; // IP address: keep whole
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    const last2 = parts.slice(-2).join(".");
    return TWO_LEVEL.has(last2) ? parts.slice(-3).join(".") : last2;
  }

  // Scammers swap letters for lookalikes: g00gle, amaz0n, paytrn (r+n looks like m!)
  function deLeet(s) {
    return s.replace(/rn/g, "m").replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s");
  }

  // Levenshtein distance = how many single-letter edits turn word A into word B.
  function lev(a, b) {
    const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 1; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++)
      for (let j = 1; j <= b.length; j++)
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return dp[a.length][b.length];
  }

  // Your own laptop / home network is not a scam site (also *.localhost, used for safe demos).
  const isLocal = (host) =>
    host === "localhost" || host.endsWith(".localhost") || /^(127\.|10\.|192\.168\.)/.test(host);

  const isTrusted = (reg) => ALSO_TRUSTED.has(reg) || Object.values(OFFICIAL).some((d) => d.includes(reg));

  // Does this host pretend to be a brand it doesn't own?
  function brandHit(host) {
    const reg = registeredDomain(host);
    if (isTrusted(reg)) return null;
    const tokens = deLeet(host).split(/[.\-_]/);
    for (const brand of Object.keys(OFFICIAL)) {
      const maxDist = brand.length >= 7 ? 2 : brand.length >= 5 ? 1 : 0;
      for (const t of tokens) {
        if (t === brand || (brand.length >= 5 && t.includes(brand))) return { brand, kind: "uses the name of" };
        if (maxDist && Math.abs(t.length - brand.length) <= maxDist && lev(t, brand) <= maxDist)
          return { brand, kind: "looks like a typo of" };
      }
    }
    return null;
  }

  // Page title says "SBI Login" but the domain isn't SBI's? Suspicious.
  function brandInTitle(title, reg) {
    if (isTrusted(reg)) return null;
    const words = deLeet(title.toLowerCase()).split(/[^a-z]+/);
    return Object.keys(OFFICIAL).find((b) => words.includes(b)) || null;
  }

  // ───────────── 3. URL SCORING (0–100) ─────────────
  function scoreUrl(raw) {
    const reasons = [];
    let score = 0;
    const add = (pts, why) => { score += pts; reasons.push(why); };

    let u;
    try { u = new URL(raw); } catch { return { score: 0, reasons }; }
    if (!/^https?:$/.test(u.protocol)) return { score: 0, reasons };

    const host = u.hostname.toLowerCase();
    if (isLocal(host)) return { score: 0, reasons };
    const reg = registeredDomain(host);
    const tld = host.split(".").pop();

    if (KNOWN_BAD.has(host) || KNOWN_BAD.has(reg)) add(100, "On Pidi's known-scam list");
    if (isTrusted(reg)) return { score: Math.min(100, score), reasons }; // trusted ≠ 100% safe, but we skip URL tricks

    const hit = brandHit(host);
    if (hit) add(hit.kind.startsWith("looks") ? 35 : 30, `Domain ${hit.kind} "${hit.brand}" but is not the real ${hit.brand} site`);
    if (u.protocol === "http:") add(10, "Not using HTTPS");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) add(25, "Website is a raw IP address, not a name");
    if (host.includes("xn--")) add(20, "Uses punycode (look-alike foreign letters)");
    if (u.username) add(20, 'Has "@" trick: real destination is hidden');
    if (BAD_TLDS.has(tld)) add(15, `Cheap/abused ending ".${tld}"`);
    if (SHORTENERS.has(reg)) add(10, "Short link hides the real destination");
    if (host.split(".").length - reg.split(".").length >= 3) add(12, "Too many sub-domains (hiding the real domain)");
    if ((reg.split(".")[0].match(/-/g) || []).length >= 3) add(8, "Many hyphens in domain name");
    if (raw.length > 100) add(5, "Very long URL");

    const words = URL_WORDS.filter((w) => (host + u.pathname).toLowerCase().includes(w));
    if (words.length) add(Math.min(12, words.length * 4), `Bait words in URL: ${words.join(", ")}`);

    return { score: Math.min(100, score), reasons };
  }

  // ───────────── 4. SCAM DNA: detect the RECIPE, not the link ─────────────
  // Most scams (esp. "digital arrest") are built from the same ingredients.
  const DNA = {
    urgency: /\b(immediately|within \d+ (hours?|minutes?)|last chance|expires? (today|soon)|final notice|act now|urgent|today only)\b/i,
    authority: /\b(cbi|police|enforcement directorate|customs|income tax|trai|rbi|supreme court|arrest warrant|narcotics|cyber ?crime)\b/i,
    secrecy: /(do not|don't|dont) (tell|inform|disconnect|share this)|keep (this )?(confidential|secret)|stay on (the )?(call|video)/i,
    money: /\b(gift ?cards?|processing fee|registration fee|security deposit|transfer|crypto|bitcoin|usdt|upi|pay now|wire)\b/i,
    reward: /(you(?:'ve| have)? won|lottery|lucky draw|free iphone|claim your (prize|reward)|work from home|earn ₹?\s?\d+)/i,
    secretAsk: /\b(otp|cvv|pin|password|aadhaar|pan card|card number)\b/i,
  };
  const LABEL = {
    urgency: "creates panic / urgency",
    authority: "claims to be police / bank / government",
    secrecy: "tells you to keep it secret",
    money: "pushes a payment route",
    reward: "promises a prize / job / reward",
    secretAsk: "asks for OTP / PIN / password-type secrets",
  };

  function scanText(text) {
    const hit = Object.keys(DNA).filter((k) => DNA[k].test(text));
    const has = (...k) => k.every((x) => hit.includes(x));
    let score = hit.length * 8;
    const reasons = hit.map((k) => `Scam DNA: ${LABEL[k]}`);
    // Combos are where scams really show themselves:
    if (has("urgency", "money")) score += 12;
    if (has("authority", "secrecy")) score += 20;      // the "digital arrest" signature
    if (has("authority", "money")) score += 15;
    if (has("reward", "money")) score += 12;
    if (has("secretAsk") && (hit.includes("urgency") || hit.includes("authority"))) score += 15;
    if (hit.length >= 3) reasons.push(`${hit.length} scam ingredients together`);
    return { score, reasons, hit };
  }

  const levelFor = (s) => (s >= 75 ? "danger" : s >= 50 ? "suspicious" : s >= 25 ? "caution" : "safe");

  return { scoreUrl, scanText, registeredDomain, brandInTitle, isTrusted, isLocal, levelFor, lev, deLeet };
})();

if (typeof module !== "undefined") module.exports = Pidi; // lets Node tests import it
