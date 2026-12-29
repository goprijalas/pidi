// popup.js — the little window that opens when you click Pidi's icon.
const $ = (id) => document.getElementById(id);

function ago(ms) {
  if (!ms) return "not yet";
  const m = Math.round((Date.now() - ms) / 60000);
  if (m < 1) return "just now";
  if (m < 60) return m + " min ago";
  const h = Math.round(m / 60);
  return h < 48 ? h + " hours ago" : Math.round(h / 24) + " days ago";
}

function show(s) {
  $("count").textContent = s.count.toLocaleString();
  $("when").textContent = ago(s.fetchedAt);
  $("source").textContent = s.source;
  $("model").textContent = s.model ? Math.round(s.model.score * 100) + "% exam score" : "not found";
}

function ask(type) {
  return new Promise((resolve) => chrome.runtime.sendMessage({ type }, (r) => resolve(r || { error: "no answer" })));
}

ask("pidi-status").then((s) => { if (!s.error) show(s); });

$("refresh").addEventListener("click", async () => {
  $("refresh").disabled = true;
  $("msg").textContent = "Downloading the latest list…";
  const s = await ask("pidi-refresh");
  $("refresh").disabled = false;
  if (s.error) { $("msg").textContent = "Couldn't update: " + s.error; return; }
  show(s);
  $("msg").textContent = "Done! You have the newest list ✅";
});

$("try").addEventListener("click", async () => {
  $("answer").textContent = "Thinking…";
  const r = await new Promise((resolve) =>
    chrome.runtime.sendMessage({ type: "pidi-try", name: $("name").value }, (x) => resolve(x || { error: "no answer" }))
  );
  if (r.error) { $("answer").textContent = r.error; return; }
  const pct = Math.round(r.p * 100);
  $("answer").textContent = pct + "% scammy — " + (pct >= 75 ? "🔴 looks like a scam name" : pct >= 40 ? "🟠 a bit suspicious" : "🟢 looks normal");
});
