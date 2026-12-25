(function () {
  "use strict";
  var form = document.getElementById("filters");
  if (!form) return;
  var get = function (id) { return document.getElementById(id); };
  var rows = Array.from(document.querySelectorAll(".finding"));
  var texts = rows.map(function (row) { return row.textContent.toLowerCase(); });

  function apply() {
    var words = get("q").value.toLowerCase().split(/\s+/).filter(Boolean);
    var severity = get("severity").value, kind = get("kind").value;
    var shown = 0;
    rows.forEach(function (row, i) {
      var d = row.dataset;
      var ok = (!severity || d.severity === severity) && (!kind || d.kind === kind) &&
        (!get("fixable").checked || "fixable" in d) && (!get("kev").checked || "kev" in d) &&
        (get("ignored").checked || !("ignored" in d)) &&
        words.every(function (w) { return texts[i].includes(w); });
      row.hidden = !ok;
      if (ok) shown++;
    });
    get("shown").textContent = shown + " of " + rows.length + " shown";
    get("empty").hidden = shown > 0;
    get("findings").hidden = shown === 0;
  }

  form.addEventListener("input", apply);
  form.addEventListener("submit", function (e) { e.preventDefault(); });
  form.hidden = false;
  apply();

  // Closed details do not print, so open them for the duration.
  var opened = [];
  addEventListener("beforeprint", function () {
    opened = rows.filter(function (row) { return !row.open && !row.hidden; });
    opened.forEach(function (row) { row.open = true; });
  });
  addEventListener("afterprint", function () {
    opened.forEach(function (row) { row.open = false; });
  });
})();
