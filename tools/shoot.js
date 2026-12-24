// Takes every picture in the README from the real project.
//   node tools/shoot.js <built site> <terminal output .txt> [Kibana address]
// Start Elasticsearch and Kibana and run `ruleproof elastic` first if you want the Kibana picture too.
const { chromium, selectors } = require("playwright");
const fs = require("fs");
const path = require("path");

const [site, terminal, kibana] = process.argv.slice(2);
const root = path.resolve(__dirname, "..");
const out = path.join(root, "docs/images");
selectors.setTestIdAttribute("data-test-subj"); // the attribute Kibana uses
const base = `file://${path.resolve(site)}`;
const font = (f) => `file://${root}/ruleproof/templates/static/${f}`;
const faces = `@font-face{font-family:Archivo;src:url(${font("archivo.woff2")});font-weight:100 900;font-stretch:62% 125%}
@font-face{font-family:Mono;src:url(${font("redhatmono.woff2")});font-weight:300 700}*{box-sizing:border-box}`;

const escape = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const colours = { 1: "b", 31: "r", 2: "d" };
const ansi = (s) =>
  escape(s).replace(/\x1b\[(\d+)m/g, (_, n) => (n === "0" ? "</span></span>" : `<span class="${colours[n]}">`));

const shell = (text, command) => `<style>${faces}
body{margin:0;background:#10173f}main{padding:30px 36px;color:#dfe5ff;font:450 16px/1.55 Mono;white-space:pre-wrap;overflow-wrap:anywhere;width:960px}
.b{font-weight:700;color:#fff}.r{color:#ffc72e}.r .b{color:#ffc72e}.d{color:#9eacef}.p{color:#ffc72e}</style><main><span class="p">$</span> <span class="b">${escape(command)}</span>\n${text}</main>`;

const result = (name) => JSON.parse(fs.readFileSync(`${root}/results/${name}.json`, "utf8"));
const n = (value) => value.toLocaleString("en-US");
const clean = result("clean");
const count = (key, split, slug) =>
  Object.entries(clean.rules)
    .filter(([name]) => !slug || name === slug)
    .flatMap(([, per]) => Object.entries(per))
    .filter(([machine]) => clean.machines[machine].split === split)
    .reduce((sum, [, row]) => sum + row[key], 0);
const { exam, recordings } = result("holdout");
const caught = exam.filter((item) => item.caught_by.length).length;

const flow = `<style>${faces}
body{margin:0;font-family:Archivo;background:#2438c9;color:#fff}
main{width:1200px;padding:44px 48px 40px;display:grid;grid-template-columns:1fr 34px 1fr 34px 1fr;gap:16px 0;align-items:stretch}
section{background:#fff;color:#10173f;border-radius:4px;padding:20px 22px}h2{margin:0 0 8px;font-size:23px;font-weight:740;font-stretch:92%}p{margin:0;font-size:17.5px;line-height:1.42}
.lock{background:#ffc72e}.to{align-self:center;justify-self:center;width:22px;height:22px;border:solid #fff;border-width:4px 4px 0 0;transform:rotate(45deg) translate(-4px,4px)}
.wide{grid-column:1/-1;background:#3c4ed3;color:#fff;display:grid;grid-template-columns:auto 1fr;gap:26px;align-items:center}.wide h2{margin:0}</style>
<main><section><h2>1. Tune the rules</h2><p>${result("development").recordings} attack recordings and 3 normal machines. The drafts raised ${n(count("draft_alerts", "tuning"))} alerts. The final rules raised ${count("alerts", "tuning")}.</p></section><i class="to"></i>
<section class="lock"><h2>2. Lock them</h2><p>The rules go into Git. A test fails if their logic ever changes after this.</p></section><i class="to"></i>
<section><h2>3. Try unseen data</h2><p>${recordings} recordings from another lab and 4 other machines. ${caught} of ${exam.length} attacks caught. One rule raised ${n(count("alerts", "unseen", "lsass-memory-access"))} alerts.</p></section>
<section class="wide"><h2>Checked in a real SIEM</h2><p>In Elasticsearch, every rule finds exactly the same events out of ${n(result("elastic").events)}.</p></section></main>`;

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch({ args: ["--no-proxy-server", "--allow-file-access-from-files"] });
  const open = async (width, height, scheme = "light") =>
    browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2, colorScheme: scheme });
  const ready = (page) => page.evaluate(() => document.fonts.ready);
  const own = async (name, html, width) => {
    const file = path.join(out, `.${name}.html`); // on disk, so that the fonts load
    fs.writeFileSync(file, `<!doctype html><meta charset="utf-8">${html}`);
    const page = await open(width, 400);
    await page.goto(`file://${file}`);
    await ready(page);
    await page.locator("main").screenshot({ path: `${out}/${name}.png` });
    fs.unlinkSync(file);
  };

  const page = await open(1180, 1000);
  await page.goto(`${base}/index.html`);
  await ready(page);
  await page.locator(".hero").screenshot({ path: `${out}/results.png` });
  // Only the chart from each finding, because the README already has the text.
  const chart = await open(760, 900);
  await chart.goto(`${base}/index.html`);
  await chart.addStyleTag({ content: ".finding figure{padding:28px 32px;background:var(--tint)}.finding{padding:0!important}" });
  await ready(chart);
  await chart.locator(".finding figure").nth(0).screenshot({ path: `${out}/finding-lsass.png` });
  await chart.locator(".finding figure").nth(4).screenshot({ path: `${out}/finding-missed.png` });

  const round = await open(1180, 900);
  await round.goto(`${base}/index.html`);
  await round.addStyleTag({ content: "#round-two .matrix{padding:26px 28px;background:light-dark(#fff,#fff)}" });
  await ready(round);
  await round.locator("#round-two .matrix").screenshot({ path: `${out}/round-two.png` });

  const rule = await open(1180, 950);
  await rule.goto(`${base}/rules/dcsync.html`);
  await ready(rule);
  await rule.screenshot({ path: `${out}/rule-page.png` });

  // 1280x640 is the size GitHub asks for in Settings, Social preview.
  const social = await browser.newPage({ viewport: { width: 1280, height: 640 }, deviceScaleFactor: 1 });
  await social.goto(`${base}/index.html`);
  await social.addStyleTag({
    content: `.bar nav a:not(.brand),.key,.lede p+p,.matrix tbody tr:nth-child(n+8){display:none!important}.wrap{width:1180px!important}
    .hero{padding:4px 0 80px!important}.hero h1{max-width:none!important;font-size:52px!important}.lede{display:block!important;margin:12px 0 14px!important;font-size:20px!important;max-width:none!important}`,
  });
  await ready(social);
  await social.screenshot({ path: `${out}/social-preview.png` });

  await own("how-it-works", flow, 1200);
  const [command, ...lines] = fs.readFileSync(terminal, "utf8").split("\n");
  await own("terminal", shell(ansi(lines.join("\n").trimEnd()), command), 960);

  if (kibana) {
    const query = fs.readFileSync(`${root}/queries/elasticsearch/impacket-remote-exec.lucene`, "utf8").trim();
    const rison = `'${query.replace(/!/g, "!!").replace(/'/g, "!'")}'`;
    const view = await open(1280, 860);
    await view.addInitScript(() => localStorage.setItem("insecureClusterWarningVisibility", '{"show":false}'));
    await view.goto(
      `${kibana}/app/discover#/?_g=(time:(from:'2019-01-01T00:00:00.000Z',to:'2021-01-01T00:00:00.000Z'))` +
        `&_a=(columns:!(process.parent.executable,process.command_line),dataSource:(dataViewId:rp,type:dataView),interval:auto,hideChart:!t,` +
        `query:(language:lucene,query:${encodeURIComponent(rison)}),sort:!(!('@timestamp',desc)))`
    );
    await view.getByText("Documents (9)").waitFor({ timeout: 40000 });
    await view.getByTestId("dscHideSidebarButton").click({ timeout: 5000 }).catch(() => {});
    const dismiss = view.getByRole("button", { name: "Dismiss" });
    if (await dismiss.count()) await dismiss.first().click();
    await view.waitForTimeout(1500);
    await view.getByTestId("queryInput").click({ timeout: 5000 }); // shows the whole query
    await view.waitForTimeout(1200);
    await view.screenshot({ path: `${out}/kibana.png` });
  }
  await browser.close();
})();
