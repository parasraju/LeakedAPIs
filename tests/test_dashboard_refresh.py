import importlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from api.db import Database

DASHBOARD_HTML = Path(__file__).resolve().parents[1] / "api" / "dashboard" / "templates" / "dashboard.html"


def _extract_inline_script(html: str) -> str:
    scripts = re.findall(r"<script(?:\s[^>]*)?>([\s\S]*?)</script>", html)
    assert scripts, "Expected inline dashboard script"
    return scripts[-1]


def test_dashboard_includes_accessible_refresh_status_banner(tmp_path):
    app_module = importlib.import_module("api.dashboard.app")
    app_module._db = Database(str(tmp_path / "dash_refresh.db"))
    app_module._db.initialize()
    try:
        client = app_module.app.test_client()
        resp = client.get("/")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert 'id="refresh-status-banner"' in html
        assert 'role="status"' in html
        assert 'aria-live="polite"' in html
        assert 'aria-atomic="true"' in html
        assert 'id="refresh-status-text"' in html
    finally:
        app_module._db.close()


def test_dashboard_refresh_error_handling_offline(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is required to execute inline dashboard JS tests")

    script_src = _extract_inline_script(DASHBOARD_HTML.read_text(encoding="utf-8"))
    harness = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...cls) => cls.forEach(c => set.add(c)),
    remove: (...cls) => cls.forEach(c => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, force) => {
      if (force === undefined) {
        if (set.has(c)) { set.delete(c); return false; }
        set.add(c); return true;
      }
      if (force) set.add(c); else set.delete(c);
      return force;
    },
  };
}

function makeEl(id, initialText = '', initialClasses = []) {
  const el = {
    id,
    _text: initialText,
    textWrites: 0,
    innerHTML: '',
    value: id === 'service-filter' || id === 'keys-page-service' || id === 'valid-filter' || id === 'keys-page-status' ? 'all' : id === 'scan-pages' ? '10' : '',
    disabled: false,
    className: '',
    style: {},
    dataset: {},
    classList: makeClassList(initialClasses),
    addEventListener: () => {},
    setAttribute: () => {},
    querySelector: () => null,
    closest: () => el,
  };
  Object.defineProperty(el, 'textContent', {
    get() { return this._text; },
    set(v) { this.textWrites += 1; this._text = String(v); },
  });
  return el;
}

const elements = {
  'refresh-status-banner': makeEl('refresh-status-banner', '', ['hidden']),
  'refresh-status-text': makeEl('refresh-status-text', ''),
  'stat-total': makeEl('stat-total', '0'),
  'stat-valid': makeEl('stat-valid', '0'),
  'stat-invalid': makeEl('stat-invalid', '0'),
  'stat-services': makeEl('stat-services', '0'),
  'stat-services-inline': makeEl('stat-services-inline', '0'),
  'stat-valid-pct': makeEl('stat-valid-pct', '0% of total'),
  'valid-trend': makeEl('valid-trend', '0%'),
  'invalid-trend': makeEl('invalid-trend', '0%'),
  'stat-invalid-pct': makeEl('stat-invalid-pct', '0% of total'),
  'stat-services-list': makeEl('stat-services-list', '—'),
  'keys-count': makeEl('keys-count', '0 keys'),
  'keys-found': makeEl('keys-found', '0'),
  'pages-total': makeEl('pages-total', '10'),
  'key-search': makeEl('key-search', ''),
  'service-filter': makeEl('service-filter', ''),
  'valid-filter': makeEl('valid-filter', ''),
  'keys-body': makeEl('keys-body', ''),
  'keys-page-search': makeEl('keys-page-search', ''),
  'keys-page-service': makeEl('keys-page-service', ''),
  'keys-page-status': makeEl('keys-page-status', ''),
  'keys-page-body': makeEl('keys-page-body', ''),
  'activity-count': makeEl('activity-count', '0'),
  'activity-list': makeEl('activity-list', ''),
  'services-list': makeEl('services-list', ''),
  'rate-limit-text': makeEl('rate-limit-text', '5,000 / 5,000'),
  'rate-bar': makeEl('rate-bar', ''),
  'rate-core': makeEl('rate-core', '—'),
  'rate-search': makeEl('rate-search', '—'),
  'scan-status-title': makeEl('scan-status-title', 'Ready to scan'),
  'scan-status-desc': makeEl('scan-status-desc', 'Configure and click Start Scan to begin.'),
  'pages-scanned': makeEl('pages-scanned', '0'),
  'pages-bar': makeEl('pages-bar', ''),
  'progress-circle': makeEl('progress-circle', ''),
  'status-icon': makeEl('status-icon', ''),
  'scan-btn': makeEl('scan-btn', ''),
  'stop-btn': makeEl('stop-btn', ''),
  'scan-status': makeEl('scan-status', 'Idle'),
  'scan-status-dot': makeEl('scan-status-dot', ''),
  'scan-progress-text': makeEl('scan-progress-text', ''),
  'current-page': makeEl('current-page', '—'),
  'tokens-remaining': makeEl('tokens-remaining', ''),
  'scan-pages': makeEl('scan-pages', '10'),
};

function okResp(payload) {
  return { ok: true, status: 200, json: async () => payload };
}
function errJsonResp(status, payload) {
  return { ok: false, status, json: async () => payload };
}
function badJsonResp() {
  return { ok: true, status: 200, json: async () => { throw new SyntaxError('Unexpected token'); } };
}

let routes = {};
const sandbox = {
  console,
  document: {
    getElementById: (id) => elements[id] || null,
    querySelectorAll: () => [],
    querySelector: () => null,
    addEventListener: () => {},
    documentElement: { classList: makeClassList() },
  },
  window: {
    innerWidth: 1280,
    getSelection: () => ({ isCollapsed: true, toString: () => '' }),
  },
  localStorage: { getItem: () => null, setItem: () => {} },
  lucide: { createIcons: () => {} },
  setInterval: () => 1,
  setTimeout: () => 1,
  fetch: async (url) => {
    const handler = routes[url];
    if (!handler) throw new Error('Unexpected fetch: ' + url);
    return handler();
  },
  alert: () => {},
  confirm: () => false,
  prompt: () => null,
  Date,
  Math,
  JSON,
  Set,
  Array,
  Object,
  Number,
  String,
  Boolean,
  Promise,
  RegExp,
};

async function run() {
  // 1. Initial failure (500 JSON, malformed JSON, network error)
  routes = {
    '/api/stats': async () => errJsonResp(500, { error: 'Database unavailable' }),
    '/api/keys': async () => badJsonResp(),
    '/api/activity': async () => { throw new Error('network down'); },
    '/api/scan/status': async () => okResp({ error: 'missing running field' }),
    '/api/github/rate_limit': async () => okResp([]),
  };
  vm.createContext(sandbox);
  vm.runInContext(__SCRIPT__, sandbox);
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));

  assert.equal(elements['stat-total'].textContent, '0');
  assert.equal(elements['stat-valid'].textContent, '0');
  assert.equal(elements['keys-count'].textContent, '0 keys');
  assert.equal(elements['refresh-status-banner'].classList.contains('hidden'), false);
  assert.match(elements['refresh-status-text'].textContent, /stats/);
  assert.match(elements['refresh-status-text'].textContent, /keys/);
  assert.match(elements['refresh-status-text'].textContent, /activity/);
  assert.match(elements['refresh-status-text'].textContent, /services/);
  assert.match(elements['refresh-status-text'].textContent, /scan status/);
  assert.match(elements['refresh-status-text'].textContent, /rate limit/);

  // 2. Full recovery with fictional valid data
  routes = {
    '/api/stats': async () => okResp({
      total: 4,
      valid: 1,
      invalid: 3,
      services: [{ service: 'ServiceAlpha', cnt: 3 }, { service: 'ServiceBeta', cnt: 1 }],
    }),
    '/api/keys': async () => okResp([
      { key: '[REDACTED]', service: 'ServiceAlpha', valid: true, repo: 'acme/alpha', owner: 'acme', last_seen: '2026-12-31T00:00:00Z' },
    ]),
    '/api/activity': async () => okResp([
      { message: 'Scan completed (fictional)', level: 'info', created_at: '2026-12-31T00:00:00Z' },
    ]),
    '/api/scan/status': async () => okResp({ running: false, progress: 'Complete', page: 2 }),
    '/api/github/rate_limit': async () => okResp({ core: { remaining: 4000, limit: 5000 }, search: { remaining: 25, limit: 30 } }),
  };
  await sandbox.refresh();
  assert.equal(elements['stat-total'].textContent, '4');
  assert.equal(elements['stat-valid'].textContent, '1');
  assert.equal(elements['stat-invalid'].textContent, '3');
  assert.equal(elements['keys-count'].textContent, '4 keys');
  assert.equal(elements['activity-count'].textContent, '1');
  assert.equal(elements['rate-core'].textContent, '4000/5000');
  assert.equal(elements['scan-status-title'].textContent, 'Scan Complete');
  assert.equal(elements['refresh-status-banner'].classList.contains('hidden'), true);
  assert.equal(elements['refresh-status-text'].textContent, '');

  // 3. Partial failure after successful load: 500 JSON on /api/stats while keys/status succeed
  routes['/api/stats'] = async () => errJsonResp(500, { error: 'Temporary failure' });
  routes['/api/keys'] = async () => okResp([
    { key: '[REDACTED]', service: 'ServiceAlpha', valid: true, repo: 'acme/alpha', owner: 'acme', last_seen: '2026-12-31T00:01:00Z' },
    { key: '[REDACTED]', service: 'ServiceBeta', valid: false, repo: 'acme/beta', owner: 'acme', last_seen: '2026-12-31T00:01:00Z' },
  ]);
  routes['/api/scan/status'] = async () => okResp({ running: true, progress: 'Scanning page 3', page: 3 });

  await sandbox.refresh();
  // Stats preserved (not overwritten with undefined/NaN)
  assert.equal(elements['stat-total'].textContent, '4');
  assert.equal(elements['stat-valid'].textContent, '1');
  assert.equal(elements['stat-invalid'].textContent, '3');
  assert.equal(elements['keys-count'].textContent, '4 keys');
  // Independent panels still updated
  assert.equal(elements['scan-status-title'].textContent, 'Scanning...');
  assert.equal(elements['pages-scanned'].textContent, '3');
  assert.equal(sandbox.allKeys?.length ?? undefined, undefined); // top-level let
  assert.match(elements['keys-body'].innerHTML, /ServiceBeta/);
  // Banner shows only affected panels
  assert.equal(elements['refresh-status-banner'].classList.contains('hidden'), false);
  assert.equal(elements['refresh-status-text'].textContent, 'Unable to refresh stats, services. Showing last loaded data.');

  // 4. Repeat poll with same failure does NOT rewrite textContent (avoids repeat SR announcements)
  const writesBefore = elements['refresh-status-text'].textWrites;
  await sandbox.refresh();
  assert.equal(elements['refresh-status-text'].textWrites, writesBefore);

  // 5. Malformed 200 JSON on /api/keys fails only keys without clobbering displayed rows
  const prevKeysHtml = elements['keys-body'].innerHTML;
  routes['/api/keys'] = async () => okResp({ error: 'unexpected object' });
  await sandbox.refresh();
  assert.equal(elements['keys-body'].innerHTML, prevKeysHtml);
  assert.equal(elements['refresh-status-text'].textContent, 'Unable to refresh stats, keys, services. Showing last loaded data.');

  // 6. Full recovery updates values and clears notice
  routes['/api/stats'] = async () => okResp({
    total: 6,
    valid: 2,
    invalid: 4,
    services: [{ service: 'ServiceAlpha', cnt: 4 }, { service: 'ServiceBeta', cnt: 2 }],
  });
  routes['/api/keys'] = async () => okResp([
    { key: '[REDACTED]', service: 'ServiceGamma', valid: true, repo: 'acme/gamma', owner: 'acme', last_seen: '2026-12-31T00:02:00Z' },
  ]);
  await sandbox.refresh();
  assert.equal(elements['stat-total'].textContent, '6');
  assert.equal(elements['keys-count'].textContent, '6 keys');
  assert.match(elements['keys-body'].innerHTML, /ServiceGamma/);
  assert.equal(elements['refresh-status-banner'].classList.contains('hidden'), true);
  assert.equal(elements['refresh-status-text'].textContent, '');

  // 7. Recover from an activity failure with a successful empty response.
  const previousActivity = elements['activity-list'].innerHTML;
  assert.match(previousActivity, /Scan completed \(fictional\)/);
  routes['/api/activity'] = async () => errJsonResp(500, { error: 'Activity unavailable' });
  await sandbox.refresh();
  assert.equal(elements['activity-count'].textContent, '1');
  assert.equal(elements['activity-list'].innerHTML, previousActivity);
  assert.equal(elements['refresh-status-banner'].classList.contains('hidden'), false);
  assert.match(elements['refresh-status-text'].textContent, /activity/);

  routes['/api/activity'] = async () => okResp([]);
  await sandbox.refresh();
  assert.equal(elements['activity-count'].textContent, '0');
  assert.match(elements['activity-list'].innerHTML, /No activity yet/);
  assert.doesNotMatch(elements['activity-list'].innerHTML, /Scan completed \(fictional\)/);
  assert.equal(elements['refresh-status-banner'].classList.contains('hidden'), true);
  assert.equal(elements['refresh-status-text'].textContent, '');

  console.log('OK');
}

run().catch((err) => { console.error(err); process.exit(1); });
""".replace("__SCRIPT__", json.dumps(script_src))

    harness_file = tmp_path / "refresh_harness.cjs"
    harness_file.write_text(harness, encoding="utf-8")
    proc = subprocess.run(
        [node, str(harness_file)],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, f"JS harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert proc.stdout.strip() == "OK"
