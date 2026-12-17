"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const os = require("os");
const { spawnSync } = require("child_process");
const pa = require("./mc0de-project-audit.cjs");

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function write(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
  return abs;
}

function runCli(args, cwd) {
  return spawnSync(process.execPath, [path.join(__dirname, "mc0de-project-audit.cjs"), ...args], {
    cwd: cwd || __dirname,
    encoding: "utf8",
    timeout: 60000,
  });
}

// Restricted Windows accounts may not create links. Model lstat and
// readlink only for the affected fixtures and explicitly report this fallback.
const realFollow=fs.statSync, realStat=fs.lstatSync, realLink=fs.readlinkSync;
const modeled=new Map();
function fixtureLink(target, file, type) {
  try { return fs.symlinkSync(target,file,type); }
  catch(e) {
    if(process.platform!=="win32" || e.code!=="EPERM") throw e;
    console.log("EPERM: simulated link metadata for",path.basename(file));
    fs.writeFileSync(file,"",{flag:"wx"});
    modeled.set(path.resolve(file),target);
    fs.lstatSync=(f,...rest)=>{
      const st=realStat(f,...rest);
      if(st && modeled.has(path.resolve(f))) st.isSymbolicLink=()=>true;
      return st;
    };
    fs.statSync=(f,...rest)=>realFollow(modeled.get(path.resolve(f)) || f,...rest);
    fs.readlinkSync=(f,...rest)=>modeled.get(path.resolve(f)) || realLink(f,...rest);
  }
}
let passed = 0;
async function test(name, fn) {
  try {
    try {await fn();} finally {fs.statSync=realFollow;fs.lstatSync=realStat;fs.readlinkSync=realLink;modeled.clear();}
    passed += 1;
    console.log(`ok - ${name}`);
  } catch (err) {
    console.error(`not ok - ${name}`);
    console.error(err && err.stack ? err.stack : err);
    process.exitCode = 1;
    throw err;
  }
}

async function main() {
  await test("version + banner", async () => {
    assert.strictEqual(pa.VERSION, "1.0.4");
    assert.ok(pa.ASCII_BANNER.includes("|/ _`"));
    assert.ok(pa.ASCII_BANNER.includes("\\___"));
  });

  await test("jsonc strip preserves urls and strings", async () => {
    const src = `{\n  // comment\n  "url": "https://ex.com/path//keep",\n  "x": "/* not comment */",\n  "n": 1,\n}`;
    const v = pa.parseJsonc(src);
    assert.strictEqual(v.url, "https://ex.com/path//keep");
    assert.strictEqual(v.x, "/* not comment */");
    assert.strictEqual(v.n, 1);
  });

  await test("redaction does not recurse infinitely", async () => {
    const root = "/home/someone/project";
    let t = `${root}/secret and ${os.homedir()}/x`;
    for (let i = 0; i < 30; i++) t = pa.redactAbsolutePaths(t, root);
    assert.ok(!t.includes(os.homedir()));
    assert.ok(!t.includes("/home/someone/project"));
  });

  await test("csv formula + html/script escaping", async () => {
    assert.ok(pa.csvProtect("=1+2").startsWith("'"));
    assert.ok(pa.csvProtect("+cmd").startsWith("'"));
    assert.ok(pa.csvProtect("-cmd").startsWith("'"));
    assert.ok(pa.csvProtect("@cmd").startsWith("'"));
    assert.strictEqual(pa.escapeHtml(`<img "x">`), `&lt;img &quot;x&quot;&gt;`);
    const embedded = pa.escapeJsonForScript({ a: "</script><script>alert(1)" });
    assert.ok(!embedded.includes("</script>"));
    assert.ok(embedded.includes("\\u003c/script\\u003e"));
  });

  await test("ignore nested negation and anchoring", async () => {
    const rules = pa.parseIgnoreContent("*.log\n!keep.log\n/secrets.txt\ndir/\n", "");
    assert.strictEqual(pa.matchIgnoreRules("foo.log", false, rules), true);
    assert.strictEqual(pa.matchIgnoreRules("keep.log", false, rules), false);
    assert.strictEqual(pa.matchIgnoreRules("secrets.txt", false, rules), true);
    assert.strictEqual(pa.matchIgnoreRules("sub/secrets.txt", false, rules), false);
  });

  await test("CLI rejects unknown and bad ints", async () => {
    assert.strictEqual(require("./package.json").author,"mC0de");
  for (const args of [["--QA-MARKER-7f3k9x2p"],["--max-files","QA-MARKER-7f3k9x2p"]]) {
    const run=runCli(args);
    assert.strictEqual(run.status,1);
    assert(!String(run.stderr).includes("QA-MARKER"));
  }
  assert.throws(() => pa.parseArgs(["--nope"]), /Unknown option/);
    assert.throws(() => pa.parseArgs(["--max-files", "x"]), /Invalid integer/);
    assert.throws(() => pa.parseArgs(["--format", "xml"]), /Unsupported format/);
    assert.throws(() => pa.parseArgs(["--fail-on", "ultra"]), /Unsupported --fail-on/);
    assert.throws(() => pa.parseArgs(["full", ".", "extra"]), /Unexpected extra/);
    assert.throws(() => pa.parseArgs(["--mode", "full", "quick", "."]), /Contradictory mode/);
  });

  // --- fixtures ---
  await test("detect node CLI + missing main", async () => {
    const root = tmpDir("pa-node-");
    write(root, "package.json", JSON.stringify({
      name: "demo-cli",
      version: "1.0.1",
      bin: { "demo-cli": "./bin/cli.cjs" },
      main: "./missing.js",
      license: "MIT",
    }, null, 2));
    write(root, "bin/cli.cjs", "#!/usr/bin/env node\nconsole.log('x')\n");
    fs.chmodSync(path.join(root, "bin/cli.cjs"), 0o755);
    write(root, "README.md", "# Demo CLI\n\n## Install\nnpm i\n\n## Usage\nrun it\n");
    write(root, "LICENSE.txt", "MIT\n");
    write(root, ".gitignore", "node_modules/\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(report.technologies.includes("Node.js"));
    assert.ok(report.technologies.includes("npm CLI package"));
    assert.ok(report.findings.some((f) => f.id === "PA-NODE-005"));
    assert.ok(!String(JSON.stringify(report)).includes(root) || report.project.rootAbsolute === undefined);
    // absolute path scrubbed from sanitized report
    assert.strictEqual(report.project.rootAbsolute, undefined);
  });

  await test("react/vite detection", async () => {
    const root = tmpDir("pa-vite-");
    write(root, "package.json", JSON.stringify({
      name: "app",
      version: "0.0.1",
      dependencies: { react: "18.0.0", "react-dom": "18.0.0" },
      devDependencies: { vite: "5.0.0" },
    }));
    write(root, "vite.config.js", "export default {}\n");
    write(root, "index.html", "<div id=root></div>");
    write(root, "README.md", "# app\n");
    const report = await pa.runAudit(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(report.technologies.includes("React"));
    assert.ok(report.technologies.includes("Vite"));
  });

  await test("typescript jsonc tsconfig", async () => {
    const root = tmpDir("pa-ts-");
    write(root, "package.json", JSON.stringify({ name: "t", version: "1.0.1", types: "dist/index.d.ts" }));
    write(root, "tsconfig.json", "{\n  // hi\n  \"compilerOptions\": { \"strict\": true },\n  \"extends\": \"./missing-base.json\",\n}\n");
    write(root, "src/index.ts", "export const x = 1;\n");
    write(root, "README.md", "# t\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(report.technologies.includes("TypeScript"));
    assert.ok(report.findings.some((f) => f.id === "PA-TS-002"));
  });

  await test("wordpress plugin version mismatch + missing include", async () => {
    const root = tmpDir("pa-wp-");
    write(root, "demo-plugin.php", `<?php\n/**\n * Plugin Name: Demo Plugin\n * Version: 1.0.0\n * Description: Demo\n * Author: A\n * Text Domain: demo\n */\nrequire_once __DIR__ . '/includes/missing.php';\n`);
    write(root, "readme.txt", "=== Demo Plugin ===\nStable tag: 9.9.9\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(report.technologies.includes("WordPress plugin"));
    assert.ok(report.findings.some((f) => f.id === "PA-WP-005"));
    assert.ok(report.findings.some((f) => f.id === "PA-WP-004"));
  });

  await test("classic and block wordpress themes", async () => {
    const classic = tmpDir("pa-theme-c-");
    write(classic, "style.css", "/*\nTheme Name: Classic Demo\nVersion: 1.0\n*/\nbody{}\n");
    write(classic, "index.php", "<?php // theme\n");
    const r1 = await pa.runAudit(classic, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(r1.technologies.includes("WordPress theme"));

    const block = tmpDir("pa-theme-b-");
    write(block, "style.css", "/*\nTheme Name: Block Demo\nVersion: 1.0\n*/\n");
    write(block, "theme.json", "{ \"version\": 2 }");
    write(block, "templates/index.html", "<!-- wp:paragraph --><p>Hi</p><!-- /wp:paragraph -->");
    const r2 = await pa.runAudit(block, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(r2.technologies.includes("WordPress block theme"));
  });

  await test("python + static + unknown", async () => {
    const py = tmpDir("pa-py-");
    write(py, "pyproject.toml", "[project]\nname='x'\nversion='0.1.0'\nrequires-python='>=3.10'\n");
    write(py, "requirements.txt", "flask==3.0.0\n");
    write(py, "tests/test_x.py", "def test_x():\n  assert True\n");
    write(py, "README.md", "# x\n");
    const rp = await pa.runAudit(py, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(rp.technologies.includes("Python"));
    assert.ok(rp.technologies.includes("Flask"));

    const site = tmpDir("pa-site-");
    write(site, "index.html", "<html></html>");
    write(site, "README.md", "# site\n");
    const rs = await pa.runAudit(site, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(rs.technologies.includes("Static HTML/CSS website"));

    const unk = tmpDir("pa-unk-");
    write(unk, "notes.dat", "zzz");
    const ru = await pa.runAudit(unk, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(ru.technologies.includes("Unknown") || ru.technologies.length >= 1);
  });

  await test("malformed json + conflicting lockfiles + local dep", async () => {
    const root = tmpDir("pa-dep-");
    write(root, "package.json", "{");
    write(root, "README.md", "# x\n");
    const bad = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(bad.findings.some((f) => f.id === "PA-NODE-001"));

    const root2 = tmpDir("pa-lock-");
    write(root2, "package.json", JSON.stringify({
      name: "x",
      version: "1.0.1",
      dependencies: { leftpad: "file:./vendor/leftpad", both: "1.0.1" },
      devDependencies: { both: "1.0.1", wild: "*" },
    }));
    write(root2, "package-lock.json", "{}");
    write(root2, "yarn.lock", "# yarn\n");
    write(root2, "README.md", "# x\ninstall\nusage\n");
    const r2 = await pa.runAudit(root2, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(r2.findings.some((f) => f.id === "PA-DEP-005"));
    assert.ok(r2.findings.some((f) => f.id === "PA-DEP-002"));
    assert.ok(r2.findings.some((f) => f.id === "PA-DEP-003"));
    assert.ok(r2.findings.some((f) => f.id === "PA-DEP-004"));
  });

  await test("symlinks not followed + broken link + cycle-safe", async () => {
    const root = tmpDir("pa-link-");
    write(root, "ok.txt", "hi");
    write(root, "README.md", "# x\n");
    fixtureLink(path.join(root,"ok.txt"),path.join(root,"link-ok.txt"));
    fixtureLink(path.join(root,"missing-target"),path.join(root,"link-broken.txt"));
    const dirA = path.join(root, "a");
    fs.mkdirSync(dirA);
    fixtureLink(root, path.join(dirA, "cycle"), "junction");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(report.findings.some((f) => f.id === "PA-STRUCT-004"));
    // Ensure we did not traverse into symlink as directory explosion: completed or bounded
    assert.ok(report.statistics.filesInspected < 50);
  });

  await test("unicode + spaces paths", async () => {
    const root = tmpDir("pa-uni-");
    write(root, "docs/привет world.md", "# hi\n");
    write(root, "package.json", JSON.stringify({ name: "uni", version: "1.0.1" }));
    write(root, "README.md", "# uni\n");
    const report = await pa.runAudit(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(report.completed);
    assert.ok(report.statistics.filesInspected >= 3);
  });

  await test("default excludes node_modules but keep bin for CLI", async () => {
    const root = tmpDir("pa-ex-");
    write(root, "package.json", JSON.stringify({ name: "c", version: "1.0.1", bin: { c: "./bin/c.cjs" } }));
    write(root, "bin/c.cjs", "#!/usr/bin/env node\n");
    write(root, "node_modules/leftpad/index.js", "module.exports=1");
    write(root, "README.md", "# c\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(!report.findings.some((f) => (f.path || "").includes("node_modules")));
    assert.ok(report.exclusionSummary.excluded >= 1);
  });

  await test("gitignore patterns applied", async () => {
    const root = tmpDir("pa-gi-");
    write(root, ".gitignore", "*.tmp\nsecret/\n");
    write(root, "keep.js", "1");
    write(root, "x.tmp", "tmp");
    write(root, "secret/a.txt", "nope");
    write(root, "README.md", "# x\n");
    write(root, "package.json", JSON.stringify({ name: "g", version: "1.0.1" }));
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const paths = new Set((report.findings || []).map((f) => f.path));
    // excluded files should not appear as empty-file findings
    assert.ok(![...paths].some((p) => p && p.endsWith(".tmp")));
  });

  await test("env values never appear; private key not read as evidence", async () => {
    const root = tmpDir("pa-env-");
    write(root, "package.json", JSON.stringify({ name: "e", version: "1.0.1" }));
    write(root, "README.md", "# e\ninstall\nusage\n");
    write(root, ".env", "API_TOKEN=super-secret-value-do-not-leak\n");
    write(root, ".env.example", "API_TOKEN=\nOTHER=\n");
    write(root, "id_rsa", "-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEYMATERIAL\n-----END PRIVATE KEY-----\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const blob = JSON.stringify(report);
    assert.ok(!blob.includes("super-secret-value-do-not-leak"));
    assert.ok(!blob.includes("SUPERSECRETKEYMATERIAL"));
    assert.ok(report.findings.some((f) => f.id === "PA-ENV-002"));
    assert.ok(report.findings.some((f) => f.id === "PA-ENV-006"));
  });

  await test("HTML/CSV injection payloads sanitized in exports", async () => {
    const root = tmpDir("pa-inj-");
    write(
      root,
      "package.json",
      JSON.stringify({
        name: "inj",
        version: "1.0.1",
        main: "./missing.js",
        description: "</script><script>alert(1)</script>",
      })
    );
    write(root, "README.md", "# inj\ninstall\nusage\n");
    write(root, "=evil.js", ""); // empty -> finding path
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    // Force a finding title through sanitize path already; also inject via format helpers directly
    report.findings.push({
      id: "PA-TEST-INJ",
      category: "File Health",
      severity: "LOW",
      title: "</script><script>alert(1)</script>",
      explanation: "payload <b>x</b>",
      path: "=evil.js",
      recommendation: "n/a",
      confidence: "high",
      evidence: "</script>",
    });
    report.project.displayName = "inj</script>";
    const html = pa.formatHtmlReport(report);
    assert.ok(!html.includes("</script><script>alert(1)"));
    assert.ok(html.includes("&lt;") || html.includes("\\u003c"));
    const csv = pa.formatCsvReport(report);
    assert.ok(csv.includes("'=evil.js") || csv.includes("\"'=evil.js"));
  });

  await test("limits mark incomplete and exit 2", async () => {
    const root = tmpDir("pa-lim-");
    for (let i = 0; i < 5; i++) write(root, `f${i}.txt`, "x");
    write(root, "README.md", "# x\n");
    const report = await pa.runAudit(root, { mode: "quick", maxFiles: 2, failOn: "none", quiet: true, json: true });
    assert.strictEqual(report.completed, false);
    assert.ok(report.incompleteReasons.includes("max-files"));
    assert.strictEqual(report.status, "Incomplete Audit");
    assert.strictEqual(pa.exitCodeForReport(report, "none"), 2);
  });

  await test("depth limit incomplete", async () => {
    const root = tmpDir("pa-depth-");
    write(root, "a/b/c/d/e.txt", "x");
    write(root, "README.md", "# x\n");
    const report = await pa.runAudit(root, { mode: "quick", maxDepth: 2, failOn: "none", quiet: true, json: true });
    assert.strictEqual(report.completed, false);
    assert.ok(report.incompleteReasons.includes("max-depth"));
  });

  await test("export refuses existing; partial requires flag; non-report path refused", async () => {
    const root = tmpDir("pa-exp-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.1", main: "missing.js" }));
    write(root, "README.md", "# x\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const outDir = tmpDir("pa-out-");
    const outFile = path.join(outDir, "mc0de-project-audit-report.json");
    fs.writeFileSync(outFile, "{}\n");
    assert.throws(
      () => pa.exportReport(report, { format: "json", output: outFile, allowPartialExport: true, projectRoot: root }),
      /File exists: choose another filename or delete it yourself/
    );
    assert.strictEqual(fs.readFileSync(outFile, "utf8"), "{}\n");
    fs.unlinkSync(outFile);
    const saved = pa.exportReport(report, { format: "json", output: outFile, allowPartialExport: true, projectRoot: root });
    assert.ok(fs.existsSync(saved.path));
    assert.ok(pa.verifyOurReportContents(saved.path));
    // Prior genuine report also refused
    assert.throws(
      () => pa.exportReport(report, { format: "json", output: outFile, allowPartialExport: true, projectRoot: root }),
      /File exists: choose another filename or delete it yourself/
    );

    const incomplete = await pa.runAudit(root, { mode: "full", maxFiles: 1, failOn: "none", quiet: true, json: true });
    assert.strictEqual(incomplete.completed, false);
    assert.throws(() => pa.exportReport(incomplete, { format: "txt", output: path.join(outDir, "partial.txt"), allowPartialExport: false, projectRoot: root }), /partial/i);

    const linkOut = path.join(outDir, "link-out.json");
    fixtureLink(outFile,linkOut);
    assert.throws(() => pa.exportReport(report, { format: "json", output: linkOut, allowPartialExport: true, projectRoot: root }), /File exists|symbolic link/i);

    assert.throws(() => pa.exportReport(report, { format: "json", output: path.join(root, "package.json"), allowPartialExport: true, projectRoot: root }), /File exists|non-report|source/i);
  });

  await test("malicious package scripts never execute", async () => {
    const root = tmpDir("pa-mal-");
    const marker = path.join(root, "HACKED");
    write(root, "package.json", JSON.stringify({
      name: "evil",
      version: "1.0.1",
      scripts: {
        preinstall: `node -e "require('fs').writeFileSync('${marker.replace(/\\/g, "/")}', 'no')"` ,
        test: `node -e "require('fs').writeFileSync('${marker.replace(/\\/g, "/")}', 'no')"`,
      },
    }));
    write(root, "evil.config.js", "throw new Error('loaded')");
    write(root, "README.md", "# evil\n");
    const report = await pa.runAudit(root, { mode: "release", failOn: "none", quiet: true, json: true });
    assert.ok(report);
    assert.ok(!fs.existsSync(marker));
  });

  await test("merge conflict markers + large file finding", async () => {
    const root = tmpDir("pa-conf-");
    write(root, "package.json", JSON.stringify({ name: "c", version: "1.0.1" }));
    write(root, "README.md", "# c\n");
    write(root, "src/a.js", "<<<<<<< HEAD\na\n=======\nb\n>>>>>>> main\n");
    write(root, "big.bin", Buffer.alloc(1000, 1));
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true, largeFileThreshold: 500 });
    assert.ok(report.findings.some((f) => f.id === "PA-HYGIENE-003"));
    assert.ok(report.findings.some((f) => f.id === "PA-FILE-005"));
  });

  await test("exit codes via CLI", async () => {
    const root = tmpDir("pa-exit-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.1", main: "missing.js" }));
    write(root, "README.md", "# x\ninstall\nusage\n");
    const r0 = runCli(["full", root, "--fail-on", "critical", "--quiet"]);
    // HIGH missing main — with fail-on critical should be 0 if only HIGH
    assert.strictEqual(r0.status, 0, r0.stderr);
    const r2 = runCli(["full", root, "--quiet"]);
    assert.strictEqual(r2.status, 2, r2.stderr + r2.stdout);
    const r1 = runCli(["--format", "nope"]);
    assert.strictEqual(r1.status, 1);
    const ver = runCli(["--version"]);
    assert.strictEqual(ver.status, 0);
    assert.strictEqual(ver.stdout.trim(), "1.0.4");
    const help = runCli(["--help"]);
    assert.strictEqual(help.status, 0);
    assert.ok(help.stdout.includes("--fail-on"));
    assert.ok(!help.stdout.includes("--overwrite"));
  });

  await test("JSON stdout is pure JSON", async () => {
    const root = tmpDir("pa-json-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.1" }));
    write(root, "README.md", "# x\n");
    const r = runCli(["full", root, "--json", "--fail-on", "none"]);
    assert.strictEqual(r.status, 0, r.stderr);
    const parsed = JSON.parse(r.stdout);
    assert.strictEqual(parsed.version, "1.0.4");
    assert.ok(!r.stdout.includes("mC0de Project Audit v"));
  });

  await test("package metadata consistency", async () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "package.json"), "utf8"));
    assert.strictEqual(pkg.name, "mc0de-project-audit");
    assert.strictEqual(pkg.version, pa.VERSION);
    assert.strictEqual(pkg.engines.node, ">=18");
    assert.deepStrictEqual(pkg.files, ["mc0de-project-audit.cjs", "README.md", "LICENSE.txt"]);
    assert.strictEqual(Object.keys(pkg.dependencies || {}).length, 0);
  });

  await test("mixed-language monorepo signal", async () => {
    const root = tmpDir("pa-mix-");
    write(root, "package.json", JSON.stringify({ name: "mix", version: "1.0.1", workspaces: ["packages/*"] }));
    write(root, "go.mod", "module example.com/mix\n\ngo 1.21\n");
    write(root, "main.go", "package main\n");
    write(root, "README.md", "# mix\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(report.technologies.includes("Go"));
    assert.ok(report.technologies.includes("Monorepo") || report.technologies.includes("Node.js"));
  });

  await test("case collision detection", async () => {
    const root = tmpDir("pa-case-");
    // On case-sensitive FS we can create both
    write(root, "README.md", "# x\n");
    write(root, "File.JS", "a");
    write(root,"file.js","b");
    const open=fs.opendirSync;
    if(fs.readdirSync(root).filter(n=>n.toLowerCase()==="file.js").length===1) {
      console.log("Simulating a case-sensitive directory listing");
      fs.opendirSync=(dir,...args)=>{
        const handle=open(dir,...args);
        const read=handle.readSync.bind(handle);
        let extra=true;
        handle.readSync=()=>{
          const entry=read();
          if(!entry && extra){extra=false;return {name:"file.js"};}
          return entry;
        };
        return handle;
      };
    }
    let report;
    try {report=await pa.runAudit(root,{mode:"full",failOn:"none",quiet:true,json:true});}
    finally {fs.opendirSync=open;}
    assert.ok(report.findings.some((f) => f.id === "PA-STRUCT-005"));
  });

  await test("release mode private package blocker", async () => {
    const root = tmpDir("pa-rel-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.1", private: true, bin: { x: "./x.cjs" } }));
    write(root, "x.cjs", "#!/usr/bin/env node\n");
    write(root, "README.md", "# x\ninstall\nusage\n");
    write(root, "LICENSE.txt", "MIT\n");
    const report = await pa.runAudit(root, { mode: "release", failOn: "none", quiet: true, json: true });
    assert.ok(report.findings.some((f) => f.id === "PA-REL-004"));
  });


  // ---- v1.0.1 defect regressions ----
  await test("v1.0.1 refuse write to LICENSE/env/manifest/arbitrary source", async () => {
    const root = tmpDir("pa-ow-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    write(root, "README.md", "# x\\n");
    write(root, "LICENSE.txt", "ORIGINAL\\n");
    write(root, ".env", "SECRET=abc\\n");
    write(root, "notes.dat", "data\\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    for (const file of ["LICENSE.txt", ".env", "package.json", "notes.dat", "README.md"]) {
      const before = fs.readFileSync(path.join(root, file));
      assert.throws(
        () =>
          pa.exportReport(report, {
            format: "txt",
            output: path.join(root, file),
            allowPartialExport: true,
            projectRoot: root,
          }),
        /File exists|non-report|source/i
      );
      assert.ok(Buffer.compare(before, fs.readFileSync(path.join(root, file))) === 0);
    }
    assert.ok(fs.readFileSync(path.join(root, "LICENSE.txt"), "utf8").startsWith("ORIGINAL"));
  });

  await test("v1.0.1 intermediate symlink directory containment", async () => {
    const root = tmpDir("pa-sym-");
    const outside = tmpDir("pa-out-");
    write(outside, "secret.txt", "OUTSIDE_SECRET\\n");
    write(root, "README.md", "# x\\n");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    fs.mkdirSync(path.join(root, "legit"));
    fixtureLink(outside, path.join(root, "legit", "hop"), "junction");
    // Direct read through intermediate symlink must fail
    assert.throws(
      () => pa.assertContainedComponents(root, path.join(root, "legit", "hop", "secret.txt")),
      /symbolic link|intermediate/i
    );
    const budget = pa.createBudget({
      maxFiles: 100,
      maxDirs: 100,
      maxDepth: 10,
      maxEntries: 1000,
      maxFileRead: 1024,
      maxTotalRead: 1024,
      largeFileThreshold: 1024,
      deadlineMs: 5000,
    });
    assert.throws(
      () => pa.readFileSafe(path.join(root, "legit", "hop", "secret.txt"), root, budget),
      /symbolic link|intermediate|escape/i
    );
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const blob = JSON.stringify(report);
    assert.ok(!blob.includes("OUTSIDE_SECRET"));
    // hop should be recorded as symlink, not descended as directory of files
    assert.ok((report.statistics.filesInspected || 0) < 20);
  });

  await test("v1.0.1 ignore discovery shares directory budget", async () => {
    const root = tmpDir("pa-ignlim-");
    write(root, "README.md", "# x\\n");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    write(root, ".gitignore", "*.tmp\\n");
    // Many nested dirs with ignore files
    for (let i = 0; i < 8; i++) {
      write(root, `d${i}/.gitignore`, "x\\n");
      write(root, `d${i}/f.txt`, "1\\n");
    }
    const report = await pa.runAudit(root, {
      mode: "quick",
      failOn: "none",
      quiet: true,
      json: true,
      maxDirs: 3,
    });
    assert.strictEqual(report.completed, false);
    assert.ok(report.incompleteReasons.includes("max-dirs"));
  });

  await test("v1.0.1 cumulative read limit marks incomplete (not silent)", async () => {
    const root = tmpDir("pa-readlim-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0", main: "./a.js" }));
    write(root, "README.md", "# x\ninstall\nusage\n");
    // Each file under per-file cap; cumulative reads exceed maxTotalRead
    write(root, "a.js", "x".repeat(1200));
    write(root, "b.js", "y".repeat(1200));
    write(root, "c.js", "z".repeat(1200));
    write(root, "d.js", "w".repeat(1200));
    const report = await pa.runAudit(root, {
      mode: "full",
      failOn: "none",
      quiet: true,
      json: true,
      maxFileRead: 2000,
      maxTotalRead: 2500,
    });
    assert.strictEqual(report.completed, false);
    assert.ok(report.incompleteReasons.includes("max-total-read"));
  });

  await test("v1.0.1 cancellation stops audit", async () => {
    const root = tmpDir("pa-cancel-");
    for (let i = 0; i < 60; i++) write(root, `f${i}.txt`, "z".repeat(200));
    write(root, "README.md", "# x\n");
    const budget = pa.createBudget({
      maxFiles: 50000,
      maxDirs: 20000,
      maxDepth: 30,
      maxEntries: 100000,
      maxFileRead: 2 * 1024 * 1024,
      maxTotalRead: 100 * 1024 * 1024,
      largeFileThreshold: 10 * 1024 * 1024,
      deadlineMs: 60000,
    });
    budget.cancelled = true;
    await pa.traverseProject(
      root,
      { include: [], exclude: [], includeHidden: false, includeGenerated: false, respectGitignore: true, ignoreFile: null },
      budget,
      new Set()
    );
    assert.ok(budget.incompleteReasons.includes("cancelled"));
    assert.ok(budget.incomplete);
  });

  await test("v1.0.1 deadline expiration marks incomplete", async () => {
    const root = tmpDir("pa-dead-");
    for (let i = 0; i < 30; i++) {
      write(root, `n${i}/a.txt`, "q".repeat(2000));
    }
    write(root, "README.md", "# x\n");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    const b2 = pa.createBudget({
      maxFiles: 50000,
      maxDirs: 20000,
      maxDepth: 30,
      maxEntries: 100000,
      maxFileRead: 2e6,
      maxTotalRead: 1e8,
      largeFileThreshold: 1e7,
      deadlineMs: 0,
    });
    await pa.traverseProject(
      root,
      { include: [], exclude: [], includeHidden: false, includeGenerated: false, respectGitignore: false, ignoreFile: null },
      b2,
      new Set()
    );
    assert.ok(b2.incompleteReasons.includes("deadline"));
    assert.ok(b2.incomplete);
    assert.strictEqual(pa.checkDeadline(b2), false);
  });

  await test("v1.0.1 category status Not Examined vs examined", async () => {
    const root = tmpDir("pa-cat-");
    write(root, "index.html", "<html></html>");
    write(root, "README.md", "# site\\n");
    const quick = await pa.runAudit(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    const releaseCat = quick.categories.find((c) => c.category === "Release Readiness");
    assert.ok(releaseCat);
    assert.strictEqual(releaseCat.status, "Not Examined");
    assert.strictEqual(releaseCat.examined, false);
    const full = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const docs = full.categories.find((c) => c.category === "Documentation");
    assert.ok(docs.examined);
    assert.strictEqual(releaseCat.applicableChecks, 0);
    // Never Healthy with zero passed
    for (const c of full.categories) {
      if (c.status === "Healthy") assert.ok(c.passedChecks > 0, c.category);
    }
  });

  await test("v1.0.2 refuse existing destination named like a report", async () => {
    const root = tmpDir("pa-owname-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    write(root, "README.md", "# x\n");
    const fake = path.join(root, "mc0de-project-audit-report.txt");
    fs.writeFileSync(fake, "SOURCE CODE - DO NOT DESTROY\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.throws(
      () =>
        pa.exportReport(report, {
          format: "txt",
          output: fake,
          allowPartialExport: true,
          projectRoot: root,
        }),
      /File exists: choose another filename or delete it yourself/
    );
    assert.strictEqual(fs.readFileSync(fake, "utf8"), "SOURCE CODE - DO NOT DESTROY\n");
    // CSV with exact report header must also be untouched
    const csvHeader = "rule,severity,category,title,path,line,recommendation\n";
    const fakeCsv = path.join(root, "mc0de-project-audit-report.csv");
    fs.writeFileSync(fakeCsv, csvHeader);
    assert.throws(
      () =>
        pa.exportReport(report, {
          format: "csv",
          output: fakeCsv,
          allowPartialExport: true,
          projectRoot: root,
        }),
      /File exists: choose another filename or delete it yourself/
    );
    assert.strictEqual(fs.readFileSync(fakeCsv, "utf8"), csvHeader);
  });

  await test("v1.0.2 exclusive create refuses second write", async () => {
    const root = tmpDir("pa-excl-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    write(root, "README.md", "# x\n");
    const report = await pa.runAudit(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    const outDir = tmpDir("pa-excl-out-");
    const dest = path.join(outDir, "mc0de-project-audit-report.txt");
    const a = pa.exportReport(report, { format: "txt", output: dest, allowPartialExport: true, projectRoot: root });
    assert.ok(fs.existsSync(a.path));
    assert.throws(
      () => pa.exportReport(report, { format: "txt", output: dest, allowPartialExport: true, projectRoot: root }),
      /File exists: choose another filename or delete it yourself/
    );
  });

  await test("v1.0.2 ignore discovery uses bounded opendir (entry limit)", async () => {
    const root = tmpDir("pa-opendir-");
    write(root, "README.md", "# x\n");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    for (let i = 0; i < 50; i++) write(root, `bulk/f${i}.txt`, "1\n");
    write(root, "bulk/.gitignore", "*.nope\n");
    const report = await pa.runAudit(root, {
      mode: "quick",
      failOn: "none",
      quiet: true,
      json: true,
      maxEntries: 10,
    });
    assert.strictEqual(report.completed, false);
    assert.ok(report.incompleteReasons.includes("max-entries"));
  });

  await test("v1.0.2 category passedChecks not inflated by scan completion or INFO", async () => {
    const root = tmpDir("pa-acc-");
    write(root, "index.html", "<html></html>");
    write(root, "README.md", "# site\n");
    const full = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const docs = full.categories.find((c) => c.category === "Documentation");
    assert.ok(docs.examined);
    const infoOnly = (full.findings || []).filter((f) => f.severity === "INFO" && f.category === "Documentation");
    if (infoOnly.length && docs.failedChecks === 0) {
      assert.strictEqual(docs.passedChecks, 0);
      assert.notStrictEqual(docs.status, "Healthy");
    }
    const structure = full.categories.find((c) => c.category === "Project Structure");
    assert.ok(structure.examined);
    const tracker = pa.createCheckTracker();
    tracker.examine("File Health");
    tracker.noteFinding({ category: "File Health", severity: "INFO", id: "PA-X" });
    tracker.noteFinding({ category: "File Health", severity: "LOW", id: "PA-Y" });
    const snap = tracker.snapshot()["File Health"];
    assert.strictEqual(snap.passed.length, 0);
    assert.deepStrictEqual(snap.failed, ["PA-Y"]);
  });

  // ---- v1.0.4 defect regressions ----
  await test("v1.0.4 (a) existing destination any content untouched byte-for-byte exit 1", async () => {
    const root = tmpDir("pa-103a-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    write(root, "README.md", "# x\n");
    const report = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const outDir = tmpDir("pa-103a-out-");
    const cases = [
      { name: "mc0de-project-audit-report.csv", body: "rule,severity,category,title,path,line,recommendation\nrow\n", format: "csv" },
      { name: "mc0de-project-audit-report.txt", body: "not a real report\n", format: "txt" },
      { name: "mc0de-project-audit-report.json", body: '{"schema":"mc0de-project-audit-report/v1","product":"mC0de Project Audit","version":"1.0.2"}\n', format: "json" },
      { name: "ordinary-notes.txt", body: "keep me\n", format: "txt" },
    ];
    for (const c of cases) {
      const dest = path.join(outDir, c.name);
      fs.writeFileSync(dest, c.body);
      const before = fs.readFileSync(dest);
      let err;
      try {
        pa.exportReport(report, { format: c.format, output: dest, allowPartialExport: true, projectRoot: root });
      } catch (e) {
        err = e;
      }
      assert.ok(err, c.name);
      assert.match(String(err.message), /File exists: choose another filename or delete it yourself/);
      assert.ok(Buffer.compare(before, fs.readFileSync(dest)) === 0, c.name);
    }
    // CLI exit 1
    const csvDest = path.join(outDir, "cli-existing.csv");
    fs.writeFileSync(csvDest, "rule,severity,category,title,path,line,recommendation\n");
    const beforeCli = fs.readFileSync(csvDest);
    const r = runCli(["full", root, "--fail-on", "none", "--quiet", "--format", "csv", "--output", csvDest, "--allow-partial-export"]);
    assert.strictEqual(r.status, 1, r.stderr + r.stdout);
    assert.match(r.stderr, /File exists: choose another filename or delete it yourself/);
    assert.ok(Buffer.compare(beforeCli, fs.readFileSync(csvDest)) === 0);
  });

  await test("v1.0.4 (b) default output path existing file untouched", async () => {
    const root = tmpDir("pa-103b-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    write(root, "README.md", "# x\n");
    const cwd = tmpDir("pa-103b-cwd-");
    const def = path.join(cwd, "mc0de-project-audit-report.json");
    const body = '{"keep":true}\n';
    fs.writeFileSync(def, body);
    const before = fs.readFileSync(def);
    const r = runCli(["full", root, "--fail-on", "none", "--quiet", "--format", "json", "--allow-partial-export"], cwd);
    assert.strictEqual(r.status, 1, r.stderr + r.stdout);
    assert.match(r.stderr, /File exists: choose another filename or delete it yourself/);
    assert.strictEqual(fs.readFileSync(def, "utf8"), body);
    assert.ok(Buffer.compare(before, fs.readFileSync(def)) === 0);
  });

  await test("v1.0.4 (c) --overwrite rejected as unknown option exit 1", async () => {
    const root = tmpDir("pa-103c-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    write(root, "README.md", "# x\n");
    const r = runCli(["full", root, "--overwrite", "--quiet"]);
    assert.strictEqual(r.status, 1);
    assert.match(r.stderr, /Unknown option:\s*--overwrite/i);
    assert.throws(() => pa.parseArgs(["--overwrite"]), /Unknown option:\s*--overwrite/i);
  });

  await test("v1.0.4 (d) no temp files after refused write", async () => {
    const root = tmpDir("pa-103d-");
    write(root, "package.json", JSON.stringify({ name: "x", version: "1.0.0" }));
    write(root, "README.md", "# x\n");
    const report = await pa.runAudit(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    const outDir = tmpDir("pa-103d-out-");
    const dest = path.join(outDir, "mc0de-project-audit-report.txt");
    fs.writeFileSync(dest, "EXISTING\n");
    const beforeListing = fs.readdirSync(outDir).sort();
    assert.throws(
      () => pa.exportReport(report, { format: "txt", output: dest, allowPartialExport: true, projectRoot: root }),
      /File exists/
    );
    const afterListing = fs.readdirSync(outDir).sort();
    assert.deepStrictEqual(afterListing, beforeListing);
    assert.ok(!afterListing.some((n) => n.startsWith(".mc0de-audit-tmp-")));
    assert.strictEqual(fs.readFileSync(dest, "utf8"), "EXISTING\n");
  });

  await test("Leave a colliding temporary file untouched",async()=>{
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),"pa-collision-"));
    const dest=path.join(dir,"mc0de-project-audit-report.json");
    const open=fs.openSync;
    let collision;
    try {
      fs.openSync=(file,...args)=>{
        if (!collision && path.basename(file).startsWith(".mc0de-audit-tmp-")) {
          collision=file;
          fs.writeFileSync(file,"keep",{flag:"wx"});
        }
        return open(file,...args);
      };
      assert.throws(()=>pa.writeFileAtomicExclusive(dest,"{}"),e=>e.code==="EEXIST");
      assert.strictEqual(fs.readFileSync(collision,"utf8"),"keep");
      assert(!fs.existsSync(dest));
    } finally { fs.openSync=open; fs.rmSync(dir,{recursive:true,force:true}); }
  });

  await test("v1.0.4 (e)(f) category status Healthy requires passes; zero applicable is Examined — No Issues Detected", async () => {
    const root = tmpDir("pa-103ef-");
    write(root, "index.html", "<html></html>");
    write(root, "README.md", "# site\n");
    const full = await pa.runAudit(root, { mode: "full", failOn: "none", quiet: true, json: true });
    for (const c of full.categories) {
      if (c.status === "Healthy") {
        assert.ok(c.passedChecks > 0, `${c.category} Healthy with passedChecks=${c.passedChecks}`);
        assert.strictEqual(c.failedChecks, 0);
      }
      if (c.examined && c.passedChecks === 0) {
        assert.notStrictEqual(c.status, "Healthy", c.category);
      }
    }
    // Direct buildCategoryResults: examined + 0 applicable → Examined — No Issues Detected
    const tracker = pa.createCheckTracker();
    tracker.examine("Documentation");
    tracker.examine("Project Structure");
    tracker.fail("File Health", "PA-Z");
    tracker.pass("Configuration", "PA-OK");
    tracker.unverified("Testing Infrastructure", "PA-T");
    const cats = pa.buildCategoryResults([], "full", tracker);
    const docs = cats.find((c) => c.category === "Documentation");
    assert.strictEqual(docs.status, "Examined — No Issues Detected");
    assert.strictEqual(docs.passedChecks, 0);
    assert.strictEqual(docs.applicableChecks, 0);
    const structure = cats.find((c) => c.category === "Project Structure");
    assert.strictEqual(structure.status, "Examined — No Issues Detected");
    const fh = cats.find((c) => c.category === "File Health");
    assert.strictEqual(fh.status, "Improvements Recommended");
    const cfg = cats.find((c) => c.category === "Configuration");
    assert.strictEqual(cfg.status, "Healthy");
    assert.ok(cfg.passedChecks > 0);
    const testInf = cats.find((c) => c.category === "Testing Infrastructure");
    assert.strictEqual(testInf.status, "Unverified");
    const release = cats.find((c) => c.category === "Release Readiness");
    assert.strictEqual(release.status, "Not Examined");
  });

  console.log(`\n${passed} tests passed`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
