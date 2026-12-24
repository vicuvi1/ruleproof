// One shared tooltip for table cells and result marks. The same facts are on each rule's page.
const tip = document.createElement("div");
tip.className = "tip";
tip.setAttribute("role", "status");
document.body.append(tip);
const hide = () => tip.classList.remove("on");
function show(target) {
  tip.textContent = target.dataset.tip;
  tip.classList.add("on");
  const box = target.getBoundingClientRect(), own = tip.getBoundingClientRect();
  const left = Math.min(Math.max(8, box.left + box.width / 2 - own.width / 2), innerWidth - own.width - 8);
  const above = box.top - own.height - 8;
  tip.style.left = `${left}px`;
  tip.style.top = `${above > 8 ? above : box.bottom + 8}px`;
}
for (const type of ["pointerover", "click"]) {
  document.addEventListener(type, (event) => {
    const target = event.target.closest("[data-tip]");
    target ? show(target) : hide();
  });
}
addEventListener("scroll", hide, { passive: true, capture: true });
addEventListener("keydown", (event) => event.key === "Escape" && hide());
