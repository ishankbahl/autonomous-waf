const base = JSON.parse(document.getElementById("base").textContent);
const key = "awaf-" + document.body.dataset.key;
let saved = {};
try { saved = JSON.parse(localStorage.getItem(key)) || {}; } catch { }

function scores() {
  const out = structuredClone(base);
  for (const a of out.alerts) a.mark = saved["mark-" + a.number] || null;
  out.would_use = saved.use || null;
  return out;
}

function show() {
  const left = base.alerts.filter(a => !saved["mark-" + a.number]).length;
  document.getElementById("left").textContent = left ? `${left} of ${base.alerts.length} not marked yet. You can still save.` : "";
  document.getElementById("preview").textContent = JSON.stringify(scores(), null, 2);
}

for (const input of document.querySelectorAll("input[type=radio]")) {
  input.checked = saved[input.name] === input.value;
  input.addEventListener("change", () => {
    saved[input.name] = input.value;
    try { localStorage.setItem(key, JSON.stringify(saved)); } catch { }
    show();
  });
}

document.getElementById("save").addEventListener("click", () => {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify(scores(), null, 2)], { type: "application/json" }));
  link.download = "scores.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});

for (const button of document.querySelectorAll("button.copy")) {
  button.addEventListener("click", async () => {
    const pre = button.nextElementSibling;
    try {
      await navigator.clipboard.writeText(pre.textContent);
      button.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(pre);
      button.textContent = "Selected. Press Ctrl+C or Cmd+C";
    }
    setTimeout(() => { button.textContent = "Copy"; }, 2500);
  });
}
show();
