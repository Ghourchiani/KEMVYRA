// KEMVYRA site: theme persistence + documentation search. No dependencies.
(() => {
  const root = document.documentElement;
  const stored = localStorage.getItem("kemvyra-theme");
  if (stored) root.dataset.theme = stored;

  for (const button of document.querySelectorAll("[data-theme-toggle]")) {
    button.addEventListener("click", () => {
      const next = root.dataset.theme === "light" ? "dark" : "light";
      root.dataset.theme = next;
      localStorage.setItem("kemvyra-theme", next);
      button.textContent = next === "light" ? "Dark" : "Light";
    });
    button.textContent = root.dataset.theme === "light" ? "Dark" : "Light";
  }

  const input = document.querySelector("[data-search]");
  const items = [...document.querySelectorAll("[data-search-item]")];
  if (input && items.length) {
    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      let shown = 0;
      for (const item of items) {
        const hit = !q || item.dataset.searchItem.toLowerCase().includes(q);
        item.hidden = !hit;
        if (hit) shown += 1;
      }
      const empty = document.querySelector("[data-search-empty]");
      if (empty) empty.hidden = shown !== 0;
    });
  }
})();
