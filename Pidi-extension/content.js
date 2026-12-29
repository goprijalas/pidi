// content.js — runs INSIDE every web page you open. This is the "proactive" part:
// you never paste anything. Pidi just watches, like a bodyguard at the door.
// (scoring.js loads first, so `Pidi` is already available here.)

(function () {
  if (window.top !== window) return; // only the main page, not ads/iframes

  const { scoreUrl, scanText, registeredDomain, brandInTitle, isTrusted, isLocal, levelFor } = Pidi;
  let bannerShown = false;
  const badLinkHosts = new Set(); // links on this page that point to listed phishing sites

  // Ask background.js: "which of these hosts are on the live threat list?" (and optionally: what does the AI think?)
  // Answer looks like  { bad: [...], ml: { "site.com": 0.97 } }
  function askList(hosts, wantMl) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: "pidi-check", hosts, wantMl: !!wantMl }, (reply) => {
          if (chrome.runtime.lastError || !reply) return resolve({ bad: [], ml: {} });
          resolve({ bad: reply.bad || [], ml: reply.ml || {} });
        });
      } catch (_) {
        resolve({ bad: [], ml: {} }); // happens if the extension was reloaded while this page was open
      }
    });
  }

  // Check every link on the page against the list BEFORE the user clicks any of them.
  async function scanLinks() {
    const hosts = new Set();
    document.querySelectorAll("a[href]").forEach((a) => {
      try {
        const h = new URL(a.href, location.href).hostname.toLowerCase();
        if (h && h !== location.hostname.toLowerCase()) hosts.add(h);
      } catch (_) {}
    });
    (await askList([...hosts].slice(0, 500))).bad.forEach((h) => badLinkHosts.add(h));
  }

  // ── Check the page we are standing on ──────────────────────────────────────
  async function checkPage() {
    let score = 0;
    const reasons = [];
    const add = (pts, why) => { score += pts; reasons.push(why); };

    const host = location.hostname.toLowerCase();
    const reg = registeredDomain(host);

    // signal 0: is this exact site on the live threat list (835 real phishing domains and counting)?
    const answer = await askList([host], true);
    if (answer.bad.length > 0) add(100, "On the live threat list: reported as a phishing site");

    const u = scoreUrl(location.href);          // signal 1: the address itself
    score += u.score;
    reasons.push(...u.reasons);

    if (!isTrusted(reg)) {                      // official sites get a pass on the checks below
      // signal 1b: the AI model you trained. Only a SMALL clue on its own (it still makes false alarms).
      const p = answer.ml[host];
      if (typeof p === "number" && !isLocal(host)) {
        const pts = p >= 0.98 ? 20 : p >= 0.9 ? 12 : p >= 0.75 ? 6 : 0;
        if (pts) add(pts, `Pidi's AI: this name looks like known scam names (${Math.round(p * 100)}% sure)`);
      }
      const hasPwd = !!document.querySelector('input[type="password"]');
      const hasOtp = !!document.querySelector(
        'input[autocomplete="one-time-code"], input[name*="otp" i], input[id*="otp" i]'
      );

      if (hasPwd && location.protocol === "http:" && !isLocal(host)) add(20, "Asks for a password over insecure HTTP");

      // signal 2: pretends to be a brand + asks for secrets
      const brand = brandInTitle(document.title || "", reg);
      if (brand && (hasPwd || hasOtp))
        add(35, `Page looks like "${brand}" and asks for secrets, but the domain is ${reg}`);

      // signal 3: link text says one site, link goes to another
      let liars = 0;
      document.querySelectorAll("a[href]").forEach((a) => {
        const m = (a.textContent || "").trim().match(/^(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/i);
        if (!m) return;
        try {
          const real = registeredDomain(new URL(a.href, location.href).hostname.toLowerCase());
          if (real !== registeredDomain(m[1].toLowerCase())) liars++;
        } catch (_) {}
      });
      if (liars) add(Math.min(30, 15 + liars * 5), `${liars} link(s) show one address but secretly go elsewhere`);

      // signal 4: Scam DNA in the visible text
      const text = document.body ? document.body.innerText.slice(0, 20000) : "";
      const t = scanText(text);
      score += t.score;
      reasons.push(...t.reasons);
    }

    score = Math.min(100, score);
    const level = levelFor(score);
    chrome.runtime.sendMessage({ type: "pidi-score", score, level }); // updates the toolbar badge
    if (level !== "safe" && !bannerShown) showBanner(level, score, reasons);
    scanLinks(); // pre-check the page's links so the click guard below has answers ready
  }

  // ── Warning UI (shadow DOM = the page's own JS/CSS can't tamper with it) ───
  function showBanner(level, score, reasons) {
    bannerShown = true;
    const color = { caution: "#d97706", suspicious: "#ea580c", danger: "#dc2626" }[level];
    const full = level === "danger";

    const host = document.createElement("div");
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      .box{position:fixed;z-index:2147483647;background:${color};color:#fff;font:15px/1.4 system-ui,sans-serif;
           ${full ? "inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;text-align:center;"
                  : "top:0;left:0;right:0;padding:10px 16px;"}}
      h1{margin:0 0 6px;font-size:${full ? "32px" : "17px"}}
      ul{margin:8px 0;padding-left:20px;text-align:left}
      button{margin:6px 8px 0 0;padding:8px 14px;border:0;border-radius:8px;font-weight:600;cursor:pointer}
      .go{background:#fff;color:#111}.stay{background:rgba(0,0,0,.25);color:#fff}`;

    const box = document.createElement("div");
    box.className = "box";
    const h1 = document.createElement("h1");
    h1.textContent = `🛑 Pidi: ${level.toUpperCase()} (${score}/100)`;
    const ul = document.createElement("ul");
    // textContent, NOT innerHTML: never put page-derived text into HTML (that's an XSS hole).
    reasons.slice(0, 6).forEach((r) => { const li = document.createElement("li"); li.textContent = r; ul.appendChild(li); });

    const back = document.createElement("button");
    back.className = "go";
    back.textContent = "Take me to safety";
    back.onclick = () => (history.length > 1 ? history.back() : (location.href = "about:blank"));
    const stay = document.createElement("button");
    stay.className = "stay";
    stay.textContent = "I understand the risk";
    stay.onclick = () => host.remove();

    box.append(h1, ul, back, stay);
    root.append(style, box);
    document.documentElement.appendChild(host);
  }

  // ── Check the links BEFORE you click them ──────────────────────────────────
  // capture=true means we see the click first, before the page's own code can act on it.
  document.addEventListener(
    "click",
    (e) => {
      const a = e.target.closest && e.target.closest("a[href]");
      if (!a) return;
      const r = scoreUrl(a.href);
      let linkHost = "";
      try { linkHost = new URL(a.href, location.href).hostname.toLowerCase(); } catch (_) {}
      const listed = badLinkHosts.has(linkHost);
      if (listed || r.score >= 50) {
        const why = listed ? ["On the live threat list: reported as a phishing site", ...r.reasons] : r.reasons;
        const ok = confirm(`🛑 Pidi warning (${listed ? 100 : r.score}/100)\n\n${why.join("\n")}\n\nOpen this link anyway?`);
        if (!ok) { e.preventDefault(); e.stopPropagation(); }
      }
    },
    true
  );

  checkPage().catch(() => {});
  setTimeout(() => checkPage().catch(() => {}), 2500); // second look: many scam pages build their forms late
})();
