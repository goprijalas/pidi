// background.js — Pidi's "wanted posters" keeper (v0.3: auto-updating from GitHub).
// Where the list comes from:  1) fresh copy from your GitHub repo (the robot updates it twice a day)
//                             2) fallback: the blocklist.json packed inside the extension

importScripts("model.js"); // the AI model code (PidiModel)

const REMOTE_URL = "https://raw.githubusercontent.com/goprijalas/pidi/main/blocklist.json";
const MAX_AGE_MS = 6 * 60 * 60 * 1000;    // refresh if our copy is older than 6 hours
const RETRY_GAP_MS = 10 * 60 * 1000;      // if a download failed, wait 10 min before trying again
const DEMO_BAD = ["pidi-demo.localhost"]; // fake entry so you can test safely. (delete this line later)

let listPromise = null;
let realCount = 0;

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error("HTTP " + res.status);
  return res.json();
}

// Turn the JSON file into a clean array of domains. (Never trust downloaded data: validate it.)
function domainsFrom(data) {
  return Object.keys((data && data.domains) || {})
    .map((d) => String(d).toLowerCase())
    .filter((d) => /^[a-z0-9.-]{3,253}$/.test(d))
    .slice(0, 500000);
}

async function refreshList() {
  await chrome.storage.local.set({ pidiTriedAt: Date.now() });
  const domains = domainsFrom(await fetchJson(REMOTE_URL));
  if (domains.length < 50) throw new Error("downloaded list looks too small, ignoring it");
  await chrome.storage.local.set({ pidiList: domains, pidiFetchedAt: Date.now(), pidiSource: "GitHub" });
  listPromise = null; // next check will rebuild using the new list
}

function loadList() {
  if (!listPromise) {
    listPromise = (async () => {
      const set = new Set();
      let { pidiList, pidiFetchedAt, pidiTriedAt } = await chrome.storage.local.get(["pidiList", "pidiFetchedAt", "pidiTriedAt"]);
      if (!Array.isArray(pidiList)) {
        // first run: use the list packed inside the extension
        try { pidiList = domainsFrom(await fetchJson(chrome.runtime.getURL("blocklist.json"))); } catch (e) { pidiList = []; }
        await chrome.storage.local.set({ pidiSource: "built-in copy" });
      }
      pidiList.forEach((d) => set.add(d));
      realCount = set.size;
      DEMO_BAD.forEach((d) => set.add(d));

      const stale = !pidiFetchedAt || Date.now() - pidiFetchedAt > MAX_AGE_MS;
      const canRetry = !pidiTriedAt || Date.now() - pidiTriedAt > RETRY_GAP_MS;
      if (stale && canRetry) refreshList().catch(() => {}); // runs in the background, doesn't slow the page
      return set;
    })();
  }
  return listPromise;
}

// The AI model you trained in Colab (pidi_model.json). If the file is missing, Pidi just works without it.
let modelPromise = null;
function loadModel() {
  if (!modelPromise) {
    modelPromise = fetch(chrome.runtime.getURL("pidi_model.json"))
      .then((r) => { if (!r.ok) throw new Error("no model file"); return r.json(); })
      .then((m) => (Array.isArray(m.features) && Array.isArray(m.weights) ? m : null))
      .catch(() => null);
  }
  return modelPromise;
}

// "https://Mail.Example.com/path" -> "mail.example.com"  (or "" if it doesn't look like a website name)
function cleanHost(text) {
  const h = String(text || "").trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split(/[\/?#:]/)[0];
  return /^[a-z0-9.-]{3,253}$/.test(h) && h.includes(".") ? h : "";
}

async function getStatus() {
  await loadList();
  const model = await loadModel();
  const s = await chrome.storage.local.get(["pidiFetchedAt", "pidiSource"]);
  return {
    count: realCount,
    fetchedAt: s.pidiFetchedAt || null,
    source: s.pidiSource || "built-in copy",
    model: model ? { score: model.exam_score, trained: model.trained_on } : null,
  };
}

const withoutWww = (h) => h.replace(/^www\./, "");

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg) return;

  // content.js asks: "which of these websites are on the list?"
  if (msg.type === "pidi-check") {
    const hosts = Array.isArray(msg.hosts)
      ? msg.hosts.filter((h) => typeof h === "string").map((h) => h.toLowerCase()).slice(0, 500)
      : [];
    Promise.all([loadList(), msg.wantMl ? loadModel() : null]).then(([set, model]) => {
      const reply = { bad: hosts.filter((h) => set.has(h) || set.has(withoutWww(h))) };
      if (model) {                                   // the AI's scammy-percentage for each name
        reply.ml = {};
        hosts.slice(0, 20).forEach((h) => { reply.ml[h] = Math.round(PidiModel.predict(h, model) * 1000) / 1000; });
      }
      sendResponse(reply);
    });
    return true;
  }

  // popup's "ask Pidi's AI" box
  if (msg.type === "pidi-try") {
    const host = cleanHost(msg.name);
    loadModel().then((model) => {
      if (!model) return sendResponse({ error: "AI model file (pidi_model.json) not found in the extension folder" });
      if (!host) return sendResponse({ error: "Type a website name, like example.com" });
      sendResponse({ host, p: PidiModel.predict(host, model) });
    });
    return true;
  }

  // popup asks: "how big is the list and how fresh?"
  if (msg.type === "pidi-status") {
    getStatus().then(sendResponse);
    return true;
  }

  // popup's "Update now" button
  if (msg.type === "pidi-refresh") {
    refreshList().then(getStatus).then(sendResponse).catch((e) => sendResponse({ error: String(e.message || e) }));
    return true;
  }

  // content.js reports the final score -> colour the toolbar badge
  if (msg.type === "pidi-score" && sender.tab) {
    const colors = { safe: "#16a34a", caution: "#d97706", suspicious: "#ea580c", danger: "#dc2626" };
    chrome.action.setBadgeText({ tabId: sender.tab.id, text: msg.level === "safe" ? "OK" : String(msg.score) });
    chrome.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color: colors[msg.level] });
  }
});
