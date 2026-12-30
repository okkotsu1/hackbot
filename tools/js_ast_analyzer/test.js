#!/usr/bin/env node
'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const analyzer = path.join(__dirname, 'analyzer.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hackbot-js-ast-'));

function write(name, content) {
  const p = path.join(tmp, name);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, content, 'utf8');
  return p;
}

function run(...inputs) {
  const out = execFileSync(process.execPath, [analyzer, ...inputs], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(out);
}

let passed = 0;
function check(name, fn) {
  try {
    fn();
    passed++;
    console.log('ok -', name);
  } catch (e) {
    console.error('FAIL -', name, '\n', e && e.stack ? e.stack : e);
    process.exitCode = 1;
  }
}

write('broken.js', 'function nope( { return ;;; ');
write('bundle.html', "const api = '/api/users/42';\nfetch(api);\n");
write('data.json', '{"hello": "world"}');
write('page.html', `<!doctype html><html><head><script src="/missing.js"></script></head><body>
<script>
window.addEventListener('message', function (e) {
  // comment mention: document.write('not real')
  document.getElementById('out').innerHTML = e.data;
});
fetch('/api/inline?x=1');
</script></body></html>`);
write('unknown.js', "function go(){ return doSomething(1); }\n// fetch('/api/in-comment-should-not-count');\n");
write('scopes.js', `
function one(){ const endpoint = '/api/one'; fetch(endpoint); }
function two(){ const endpoint = '/api/two'; fetch(endpoint); }
`);
write('origins.js', `
window.addEventListener('message', function (e) {
  if (e.origin === 'https://trusted.example') {
    document.body.innerHTML = e.data;
  }
});
window.addEventListener('message', function (ev) {
  if (ev.origin.startsWith('https://good.example')) {
    eval(ev.data);
  }
});
window.addEventListener('message', function (ev) {
  const x = ev.data;
  location.href = x;
});
`);
write('secrets.js', `
const cfg = { apiKey: "AIzaSyA1234567890abcdefghijklmnopqrstuv" };
const gh = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
localStorage.getItem('x');
`);

const report = run(tmp);
const byFile = Object.fromEntries(report.files.map((f) => [path.basename(f.path), f]));
const obsByFile = (name) => report.observations.filter((o) => path.basename(o.file) === name);
const types = (name) => obsByFile(name).map((o) => o.type);

check('overall report is partial because of failures/skips/partials', () => assert.strictEqual(report.status, 'partial'));
check('broken.js is failed with parser error', () => {
  assert.strictEqual(byFile['broken.js'].status, 'failed');
  assert.ok(byFile['broken.js'].parse_errors.length > 0);
});
check('JS saved as .html is parsed as JS', () => {
  assert.strictEqual(byFile['bundle.html'].status, 'checked');
  assert.match(byFile['bundle.html'].reason, /despite \.html extension/);
  assert.ok(obsByFile('bundle.html').some((o) => o.type === 'network_url' && o.detail.url === '/api/users/42'));
});
check('data.json is skipped as JSON', () => {
  assert.strictEqual(byFile['data.json'].status, 'skipped');
  assert.match(byFile['data.json'].reason, /JSON/);
});
check('real HTML with inline + missing external is partial', () => {
  assert.strictEqual(byFile['page.html'].status, 'partial');
  assert.ok(byFile['page.html'].external_scripts.includes('/missing.js'));
  assert.match(byFile['page.html'].reason, /external script/);
});
check('message listener without origin check + taint to innerHTML detected', () => {
  const listener = obsByFile('page.html').find((o) => o.type === 'postmessage_listener');
  assert.ok(listener, 'listener observation missing');
  assert.strictEqual(listener.detail.origin_checked, false);
  assert.strictEqual(listener.detail.source_checked, false);
  const tainted = obsByFile('page.html').find((o) => o.type === 'tainted_html_sink');
  assert.ok(tainted, 'tainted sink missing');
  assert.strictEqual(tainted.detail.sink, 'innerHTML');
  assert.match(tainted.detail.taint_source, /data/);
});
check('comments are not treated as real calls or sinks', () => {
  const obs = obsByFile('unknown.js');
  assert.ok(!obs.some((o) => o.type === 'network_url'), 'comment produced network observation');
  assert.ok(!obs.some((o) => o.type === 'html_sink'), 'comment produced sink');
});
check('unknown.js records unresolved call and is overall partial', () => {
  assert.strictEqual(byFile['unknown.js'].status, 'checked');
  assert.ok(byFile['unknown.js'].unresolved_calls.some((u) => u.name === 'doSomething'));
  assert.ok(report.unresolved.some((u) => u.name === 'doSomething'));
});
check('same identifier name in different scopes resolves separately', () => {
  const urls = obsByFile('scopes.js').filter((o) => o.type === 'network_url').map((o) => o.detail.url).sort();
  assert.deepStrictEqual(urls, ['/api/one', '/api/two']);
});
check('exact origin check recorded as non-weak; startsWith flagged weak', () => {
  const listeners = obsByFile('origins.js').filter((o) => o.type === 'postmessage_listener');
  assert.strictEqual(listeners.length, 3);
  const exact = listeners.find((l) => l.detail.origin_checks.some((c) => c.value === 'https://trusted.example'));
  assert.ok(exact, 'exact origin listener missing');
  assert.strictEqual(exact.detail.origin_checked, true);
  assert.ok(exact.detail.origin_checks.some((c) => c.pattern === 'exact-compare'));
  assert.ok(!exact.detail.weak_checks.some((w) => w.includes('startsWith')));
  const weak = listeners.find((l) => l.detail.origin_checks.some((c) => c.pattern === 'startsWith'));
  assert.ok(weak, 'startsWith listener missing');
  assert.ok(weak.detail.weak_checks.some((w) => w.includes('startsWith')));
  const taintedNav = obsByFile('origins.js').find((o) => o.type === 'tainted_navigation_sink');
  assert.ok(taintedNav, 'tainted navigation sink missing');
  assert.strictEqual(taintedNav.detail.sink, 'location.href');
});
check('secrets detected and masked, not stored raw in detail', () => {
  const secrets = obsByFile('secrets.js').filter((o) => o.type === 'secret');
  assert.ok(secrets.some((s) => s.detail.kind === 'firebase_api_key' || s.detail.kind === 'google_api_key'));
  assert.ok(secrets.some((s) => s.detail.kind === 'github_token'));
  for (const s of secrets) {
    assert.ok(!JSON.stringify(s.detail).includes('AIzaSyA1234567890abcdefghijklmnopqrstuv'));
    assert.match(s.detail.masked, /\.\.\./);
  }
});
check('observation ids are unique and sequential', () => {
  const ids = report.observations.map((o) => o.id);
  assert.strictEqual(new Set(ids).size, ids.length);
  assert.strictEqual(ids[0], 'obs_001');
});

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\n${passed} checks passed`);
