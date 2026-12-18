/* Live CVSS 3.1 preview only. This mirrors app/cvss.py so the tester sees a
 * score while filling the form, but it is NOT the score that gets saved:
 * the server always recomputes it from the submitted metrics. See app/cvss.py
 * for the authoritative implementation and its comments on the formula. */
(function () {
  const AV = {N: 0.85, A: 0.62, L: 0.55, P: 0.2};
  const AC = {L: 0.77, H: 0.44};
  const PR_U = {N: 0.85, L: 0.62, H: 0.27};
  const PR_C = {N: 0.85, L: 0.68, H: 0.5};
  const UI = {N: 0.85, R: 0.62};
  const CIA = {H: 0.56, L: 0.22, N: 0.0};

  function roundUp(value) {
    const i = Math.round(value * 100000);
    return (i % 10000 === 0) ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
  }

  function severityFor(score) {
    if (score === 0) return "None";
    if (score <= 3.9) return "Low";
    if (score <= 6.9) return "Medium";
    if (score <= 8.9) return "High";
    return "Critical";
  }

  function score(m) {
    const changed = m.S === "C";
    const pr = (changed ? PR_C : PR_U)[m.PR];
    const iss = 1 - (1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A]);
    const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
                           : 6.42 * iss;
    const exploitability = 8.22 * AV[m.AV] * AC[m.AC] * pr * UI[m.UI];
    if (impact <= 0) return 0.0;
    const total = changed ? 1.08 * (impact + exploitability) : (impact + exploitability);
    return roundUp(Math.min(total, 10));
  }

  function initCvssForm(form) {
    const out = form.querySelector("[data-cvss-out]");
    const vectorOut = form.querySelector("[data-cvss-vector]");
    function update() {
      const m = {};
      ["AV", "AC", "PR", "UI", "S", "C", "I", "A"].forEach((k) => {
        m[k] = form.querySelector(`[name="cvss_${k.toLowerCase()}"]`).value;
      });
      const s = score(m);
      out.textContent = `${s.toFixed(1)} ${severityFor(s)}`;
      out.className = "cvss-preview sev-" + severityFor(s).toLowerCase();
      if (vectorOut) {
        vectorOut.textContent = "CVSS:3.1/" + ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
          .map((k) => `${k}:${m[k]}`).join("/");
      }
    }
    form.querySelectorAll("select[name^='cvss_']").forEach((el) =>
      el.addEventListener("change", update));
    update();
  }

  document.querySelectorAll("form[data-cvss-form]").forEach(initCvssForm);
})();
