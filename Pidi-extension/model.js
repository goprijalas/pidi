// model.js — runs the little AI model you trained (pidi_model.json).
// It must make the SAME 12 numbers as make_features.py did in Python, then do the maths.
// Works inside the extension AND in Node (so we can test it).

const PidiModel = (() => {
  const BAD_TLDS = new Set(["top", "xyz", "click", "icu", "buzz", "sbs", "cfd", "gq", "tk", "ml", "cf", "ga", "rest", "monster"]);
  const BAIT_WORDS = ["login", "verify", "secure", "account", "update", "kyc", "claim", "bonus", "free", "wallet", "support", "confirm"];

  const round3 = (x) => Math.round(x * 1000) / 1000;

  // How "random" a string looks (Shannon entropy). 'google' = low, '07srw0mwfm' = high.
  function randomness(text) {
    if (!text) return 0;
    const counts = {};
    for (const ch of text) counts[ch] = (counts[ch] || 0) + 1;
    let h = 0;
    for (const c of Object.values(counts)) {
      const p = c / text.length;
      h -= p * Math.log2(p);
    }
    return h;
  }

  function longestDigitRun(text) {
    let best = 0, run = 0;
    for (const ch of text) {
      run = ch >= "0" && ch <= "9" ? run + 1 : 0;
      best = Math.max(best, run);
    }
    return best;
  }

  // The report card of numbers for one website name (same recipe as make_features.py)
  function makeFeatures(host) {
    const parts = host.split(".");
    const ending = parts[parts.length - 1];
    const name = parts.slice(0, -1).join(".") || host;
    const letters = [...name].filter((c) => c >= "a" && c <= "z");
    const digits = [...name].filter((c) => c >= "0" && c <= "9").length;
    const vowels = letters.filter((c) => "aeiou".includes(c)).length;
    return {
      length: host.length,
      dots: (host.match(/\./g) || []).length,
      hyphens: (host.match(/-/g) || []).length,
      digits,
      digit_share: round3(digits / Math.max(1, name.length)),
      longest_digit_run: longestDigitRun(name),
      vowel_share: round3(vowels / Math.max(1, letters.length)),
      randomness: round3(randomness(name)),
      longest_part: Math.max(...parts.map((p) => p.length)),
      cheap_ending: BAD_TLDS.has(ending) ? 1 : 0,
      punycode: host.includes("xn--") ? 1 : 0,
      bait_words: BAIT_WORDS.filter((w) => host.includes(w)).length,
    };
  }

  // Probability (0 to 1) that this name looks like a scam name.
  function predict(host, model) {
    const f = makeFeatures(String(host).toLowerCase());
    let logit = model.bias;
    model.features.forEach((name, i) => {
      const z = (f[name] - model.means[i]) / (model.scales[i] || 1);
      logit += model.weights[i] * z;
    });
    return 1 / (1 + Math.exp(-logit));
  }

  return { makeFeatures, predict };
})();

if (typeof module !== "undefined") module.exports = PidiModel;
