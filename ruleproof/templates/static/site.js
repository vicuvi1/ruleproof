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

// "Attack or normal?" on the home page.
const play = document.querySelector(".play");
if (play) {
  const rounds = [...play.querySelectorAll(".round")], score = play.querySelector(".score");
  let right = 0;
  const open = (step) => {
    rounds.forEach((round, i) => round.classList.toggle("now", i === step));
    score.classList.toggle("now", step === rounds.length);
    play.querySelector(".count").hidden = step === rounds.length;
    if (step < rounds.length) play.querySelector(".count b").textContent = step + 1;
  };
  const start = () => {
    right = 0;
    rounds.forEach((round) => round.classList.remove("done"));
    open(0);
  };
  play.classList.add("on");
  start();
  play.addEventListener("click", (event) => {
    const button = event.target.closest("button"), round = event.target.closest(".round");
    if (!button) return;
    if (button.classList.contains("again")) {
      start();
      rounds[0].querySelector("button").focus();
    } else if (button.classList.contains("next")) {
      const step = rounds.indexOf(round) + 1;
      open(step);
      if (play.getBoundingClientRect().top < 0) play.scrollIntoView();
      if (step < rounds.length) return rounds[step].querySelector("button").focus({ preventScroll: true });
      const title = score.querySelector("h3");
      title.textContent = `You got ${right} of ${rounds.length}. My rules get ${play.dataset.now}, and their first versions got ${play.dataset.early}.`;
      title.focus({ preventScroll: true });
    } else {
      const good = button.value === round.dataset.answer, title = round.querySelector("h3");
      right += good;
      title.textContent = `${good ? "Right" : "Not quite"}. This is ${round.dataset.answer === "attack" ? "an attack" : "normal"}.`;
      round.classList.add("done");
      title.focus({ preventScroll: true });
      round.querySelector(".answer").scrollIntoView({ block: "nearest" }); // so that the next button can be seen
    }
  });
}
