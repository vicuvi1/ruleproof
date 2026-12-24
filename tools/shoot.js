// Takes every picture used in the README and docs from the real project. Nothing is drawn by hand or edited.
//   node tools/shoot.js            everything except Kibana
//   node tools/shoot.js --kibana   only Kibana. Needs `docker compose up -d` and `ruleproof elastic` first
// Needs Playwright, ffmpeg, an activated Python environment, `ruleproof fetch`, and all changes committed.
const { chromium, selectors } = require("playwright");
const { execFileSync, spawnSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const root = path.resolve(__dirname, "..");
const out = path.join(root, "docs/images");
const work = fs.mkdtempSync(path.join(os.tmpdir(), "ruleproof-"));
const site = path.join(work, "site");
selectors.setTestIdAttribute("data-test-subj"); // the attribute Kibana uses

const statics = path.join(root, "ruleproof/templates/static");
const faces = `@font-face{font-family:Archivo;src:url(file://${statics}/archivo.woff2);font-weight:100 900;font-stretch:62% 125%}
@font-face{font-family:Mono;src:url(file://${statics}/redhatmono.woff2);font-weight:300 700}*{box-sizing:border-box}`;
const result = (name) => JSON.parse(fs.readFileSync(`${root}/results/${name}.json`, "utf8"));
const n = (value) => value.toLocaleString("en-US");

// ---------- the architecture diagram: boxes in HTML, numbers from results/ ----------
function architecture() {
  const clean = Object.values(result("clean").machines).reduce((sum, m) => sum + m.events, 0);
  const rules = Object.keys(result("elastic").rules).length;
  return `<style>${faces}
body{margin:0;font-family:Archivo;background:#2438c9;color:#fff}
main{padding:34px;display:grid;grid-template-columns:270px 40px 1fr 40px 240px;align-items:center;width:1000px}
section{background:#fff;color:#10173f;border-radius:4px;padding:15px 18px}
h2{margin:0 0 5px;font-size:20px;line-height:1.15;font-weight:740;font-stretch:92%}p{margin:0;font-size:16.5px;line-height:1.36}
.col{display:grid;gap:14px}.lock{background:#ffc72e}.dark{background:#10173f;color:#fff}
.to{justify-self:center;width:15px;height:15px;border:solid #fff;border-width:3.5px 3.5px 0 0;transform:rotate(45deg)}.down{transform:rotate(135deg)}
.two{display:grid;grid-template-columns:1fr auto 1fr;gap:10px;align-items:center}.two section{height:100%}.eq{font-size:30px;font-weight:700}
.note{font-size:16px;text-align:center;line-height:1.3}
@media(max-width:600px){main{width:420px;grid-template-columns:1fr;gap:14px;padding:22px}.to{transform:rotate(135deg)}}</style>
<main><div class="col">
<section><h2>First attack lab</h2><p>${result("development").recordings} recordings, used to write the rules</p></section>
<section><h2>Second attack lab</h2><p>${result("holdout").recordings} recordings, used only after the first 12 rules were locked</p></section>
<section><h2>Seven normal machines</h2><p>${n(clean)} events, to count false alarms</p></section></div><i class="to"></i>
<div class="col"><section class="lock"><h2>${rules} Sigma rules</h2><p>Each has a file with the exact records it must find and the attacks it is known to miss.</p></section><i class="to down"></i>
<div class="two"><section><h2>Test engine</h2><p>Python and SQLite</p></section><span class="eq">=</span><section><h2>Real SIEM</h2><p>Elasticsearch ${result("elastic").elasticsearch}</p></section></div>
<div class="note">Both must return exactly the same events</div></div><i class="to"></i>
<div class="col"><section class="dark"><h2>The build fails if</h2><p>a rule loses an attack, matches something new, or gets noisier</p></section>
<section><h2>Results</h2><p>Saved as files. The rule pages and tables are made from them.</p></section></div></main>`;
}

// ---------- the terminal recording: real commands, run in a fresh copy of the project ----------
const escape = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const paint = (line) =>
  escape(line)
    .replace(/^(  PASS)(.*)$/, '<b class="ok">$1</b>$2')
    .replace(/^  FAIL(.*)$/, '  <b class="bad">FAIL</b><b>$1</b>')
    .replace(/^(\+.*)$/, '<span class="add">$1</span>')
    .replace(/^(-.*)$/, '<span class="del">$1</span>');

function demo() {
  const copy = path.join(work, "ruleproof");
  execFileSync("git", ["clone", "-q", root, copy]);
  const bin = path.join(work, "bin");
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, "ruleproof"), '#!/bin/sh\nexec python -m ruleproof.cli "$@"\n', { mode: 0o755 });
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, RULEPROOF_CACHE: process.env.RULEPROOF_CACHE || `${root}/.cache` };
  const steps = [
    ["# Check every rule against the recorded attacks", "ruleproof test"],
    ["# Now make one rule a little too strict", "sed -i 's/127.0.0.1/127.0.0.1\\\\\\\\ADMIN$/' rules/impacket-remote-exec.yml", "git diff -U0 rules | tail -n 2"],
    ["# Test again", "ruleproof test"],
  ];
  return steps.map(([comment, ...commands]) => ({
    comment,
    runs: commands.map((command) => {
      const done = spawnSync("sh", ["-c", command], { cwd: copy, env, encoding: "utf8" });
      if (done.stderr) throw new Error(done.stderr);
      return { command, lines: done.stdout.replace(/\n$/, "").split("\n").filter((l, i, all) => l || all.length > 1) };
    }),
  }));
}

async function gif(open) {
  const page = await open(860, 690);
  const file = path.join(work, "terminal.html");
  fs.writeFileSync(file, `<!doctype html><meta charset="utf-8"><style>${faces}
body{margin:0;background:#10173f}main{height:690px;padding:24px 28px;color:#dfe5ff;font:450 16px/1.45 Mono;white-space:pre-wrap;overflow:hidden;display:flex;flex-direction:column;justify-content:flex-end}
main div{flex:none}main.top{justify-content:flex-start}.p{color:#ffc72e}.c{color:#9eacef}b{color:#fff}.ok{color:#8fe3b0}.bad{background:#ffc72e;color:#10173f}.add{color:#8fe3b0}.del{color:#ff9d9d}</style><main><div></div></main>`);
  await page.goto(`file://${file}`);
  await page.evaluate(() => document.fonts.ready);
  const frames = [];
  let screen = "";
  const frame = async (seconds, tail = "") => {
    await page.evaluate((html) => {
      const main = document.querySelector("main"), div = main.firstElementChild;
      div.innerHTML = html;
      main.className = div.offsetHeight < 644 ? "top" : "";
    }, screen + tail);
    const name = path.join(work, `f${String(frames.length).padStart(4, "0")}.png`);
    await page.screenshot({ path: name });
    frames.push([name, seconds]);
  };
  for (const { comment, runs } of demo()) {
    if (comment.startsWith("# Now")) screen = ""; // a new page, so that the end fits on one screen
    screen += `${screen ? "\n" : ""}<span class="c">${comment}</span>\n`;
    for (const { command, lines } of runs) {
      const prompt = '<span class="p">$</span> ';
      for (let i = 0; i <= command.length; i += 6) await frame(0.06, `${prompt}<b>${escape(command.slice(0, i))}</b>`);
      screen += `${prompt}<b>${escape(command)}</b>\n`;
      await frame(0.6);
      if (lines.length) screen += `${lines.map(paint).join("\n")}\n`;
      await frame(command === "ruleproof test" ? 3 : 1.4);
    }
  }
  await frame(3);
  frames.unshift([frames.at(-1)[0], 2.5]); // start with the result, for readers who have animations turned off
  const list = path.join(work, "frames.txt");
  fs.writeFileSync(list, frames.map(([f, s]) => `file '${f}'\nduration ${s}`).join("\n") + `\nfile '${frames.at(-1)[0]}'\n`);
  execFileSync("ffmpeg", ["-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", list, "-vf",
    "split[a][b];[a]palettegen=max_colors=64:stats_mode=full[p];[b][p]paletteuse=dither=none", "-fps_mode", "vfr", path.join(out, "break-a-rule.gif")]);
}

// ---------- Kibana ----------
async function kibana(open) {
  const base = process.env.KIBANA || "http://127.0.0.1:5601";
  const headers = { "kbn-xsrf": "true", "Content-Type": "application/json" };
  const view = { id: "rp", name: "RuleProof recordings", title: "ruleproof", timeFieldName: "@timestamp" };
  await fetch(`${base}/api/data_views/data_view`, { method: "POST", headers, body: JSON.stringify({ data_view: view, override: true }) });
  const query = fs.readFileSync(`${root}/queries/elasticsearch/impacket-remote-exec.lucene`, "utf8").trim();
  const rison = `'${query.replace(/!/g, "!!").replace(/'/g, "!'")}'`;
  for (const [width, name, columns] of [[980, "kibana", "process.parent.executable,process.command_line"], [560, "kibana-phone", "process.command_line"]]) {
    const page = await open(width, 1000);
    await page.addInitScript(() => localStorage.setItem("insecureClusterWarningVisibility", '{"show":false}'));
    await page.goto(
      `${base}/app/discover#/?_g=(time:(from:'2019-01-01T00:00:00.000Z',to:'2021-01-01T00:00:00.000Z'))` +
        `&_a=(columns:!(${columns}),dataSource:(dataViewId:rp,type:dataView),interval:auto,hideChart:!t,` +
        `grid:(columns:('@timestamp':(width:205),process.parent.executable:(width:290))),` +
        `query:(language:lucene,query:${encodeURIComponent(rison)}),sort:!(!('@timestamp',desc)))`
    );
    await page.getByText("Documents (9)").waitFor({ timeout: 60000 });
    await page.locator('[data-test-subj^="unifiedFieldListSidebar__toggle"]').first().click({ timeout: 3000 }).catch(() => {});
    const dismiss = page.getByRole("button", { name: "Dismiss" });
    if (await dismiss.count()) await dismiss.first().click();
    await page.waitForTimeout(2500);
    const last = await page.locator('[data-test-subj="dataGridRowCell"]').last().boundingBox();
    await page.screenshot({ path: `${out}/${name}.png`, clip: { x: 0, y: 0, width, height: Math.min(1000, Math.ceil(last.y + last.height + 2)) } });
  }
}

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch({ args: ["--no-proxy-server"] });
  const open = (width, height, colorScheme = "light", deviceScaleFactor = 2) =>
    browser.newPage({ viewport: { width, height }, deviceScaleFactor, colorScheme });
  if (process.argv.includes("--kibana")) {
    await kibana(open);
    return browser.close();
  }
  execFileSync("ruleproof", ["site", "--out", site]);
  const load = async (file, width, height, scheme, scale, css) => {
    const page = await open(width, height, scheme, scale);
    await page.goto(`file://${file}`);
    // Fonts do not load from a file address when the style sheet asks for them with CORS, so they are added here.
    await page.addStyleTag({ content: `${faces.replace("font-family:Mono", 'font-family:"Red Hat Mono"')}${css || ""}` });
    await page.evaluate(() => Promise.all([...document.fonts].map((f) => f.load().catch(() => {}))));
    return page;
  };
  const home = path.join(site, "index.html");
  const shot = async (page, selector, name, nth = 0) => {
    const element = page.locator(selector).nth(nth);
    await element.evaluate((e) => (e.style.height = `${Math.ceil(e.getBoundingClientRect().height)}px`)); // half pixels cut off the border
    await element.screenshot({ path: `${out}/${name}.png` });
    await page.close();
  };

  const tight = ".hero{padding:2.2rem 0 1.8rem!important}.hero h1{max-width:none!important;font-size:42px!important}.lede{margin:1rem 0 1.6rem!important}";
  const plain = ".matrix a{text-decoration:none!important}"; // a picture cannot be clicked, so nothing in it should look like a link
  await shot(await load(home, 1040, 1000, "light", 2, tight + plain), ".hero", "results");
  await shot(await load(home, 420, 900, "light", 2, plain), ".hero", "results-phone");

  const panel = ".finding figure, #round-two .matrix{padding:26px 28px;background:var(--tint)} #round-two .matrix tbody td:not(.hit,.noise){background-color:var(--ground)!important} .finding{padding:0!important}" + plain;
  for (const scheme of ["light", "dark"]) {
    await shot(await load(home, 760, 900, scheme, 2, panel), ".finding figure", `finding-lsass-${scheme}`, 0);
    await shot(await load(home, 760, 900, scheme, 2, panel), ".finding figure", `finding-missed-${scheme}`, 4);
    await shot(await load(home, 1040, 900, scheme, 2, panel), "#round-two .matrix", `round-two-${scheme}`);
    await shot(await load(home, 420, 900, scheme, 2, panel), "#round-two .matrix", `round-two-phone-${scheme}`);
    for (const [width, name] of [[1040, "coverage"], [420, "coverage-phone"]])
      await shot(await load(home, width, 900, scheme, 2, "#coverage .wrap{padding:24px;width:100%!important}#coverage{padding:0!important}#coverage h2,#coverage .split,#coverage .wrap>p{display:none}.cover{margin:0!important}.cover>div:first-child{border:0}"), "#coverage", `${name}-${scheme}`);
    for (const [width, last, suffix] of [[1000, "#triage", ""], [420, ".event", "-phone"]]) {
      const rule = await load(path.join(site, "rules/impacket-remote-exec.html"), width, 800, scheme, 2, ".bar{display:none}.hero.small{padding:2.2rem 0 1.8rem!important}.tech a{text-decoration:none!important}");
      const end = await rule.locator(last).first().boundingBox();
      await rule.setViewportSize({ width, height: Math.ceil(end.y + end.height + (suffix ? 24 : -40)) });
      await rule.screenshot({ path: `${out}/rule-page${suffix}-${scheme}.png` });
      await rule.close();
    }
  }

  fs.mkdirSync(`${out}/rules`, { recursive: true });
  for (const file of fs.readdirSync(path.join(site, "rules")))
    for (const scheme of ["light", "dark"])
      await shot(await load(path.join(site, "rules", file), 648, 900, scheme, 2, ".event{position:absolute;inset:0 auto auto 0;width:600px;border-radius:0!important}.event dd{font-size:14.2px!important}"), ".event", `rules/${file.replace(".html", "")}-${scheme}`);

  const diagram = path.join(work, "architecture.html");
  fs.writeFileSync(diagram, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">${architecture()}`);
  await shot(await load(diagram, 1000, 500), "main", "architecture");
  await shot(await load(diagram, 420, 500), "main", "architecture-phone");

  // 1280x640 is the size GitHub asks for in Settings, Social preview.
  const social = await load(home, 1280, 640, "light", 1,
    `${plain}.bar nav a:not(.brand),.key,.lede p+p,.matrix tbody tr:nth-child(n+8){display:none!important}.wrap{width:1180px!important}.bar nav{padding-top:1.5rem!important}
    .hero{padding:4px 0 80px!important}.hero h1{max-width:none!important;font-size:52px!important}.lede{display:block!important;margin:12px 0 22px!important;font-size:20px!important;max-width:none!important}`);
  await social.screenshot({ path: `${out}/social-preview.png` });

  await gif(open);
  await browser.close();
  console.log(`Pictures are in ${out}`);
})().finally(() => fs.rmSync(work, { recursive: true, force: true }));
