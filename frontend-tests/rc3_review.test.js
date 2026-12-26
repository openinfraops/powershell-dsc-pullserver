'use strict';
// Regression tests for the rc3 review (C9, C14, C16, C17, C18).
const { test, mock } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createWindow, installJQuery, readWeb, evalScript } = require('./harness');

const TEMPLATES = path.join(__dirname, '..', 'internal', 'assets', 'templates');
const MIN = 60 * 1000;

// ---- C14: the real DataTables with the real header ----
test('C14: the nodes table initialises with its template header and renders a row', async () => {
    const tmpl = fs.readFileSync(path.join(TEMPLATES, 'nodes.tmpl'), 'utf8');
    const table = tmpl.match(/<table[^>]*id="agents-table"[\s\S]*?<\/table>/)[0];
    const dom = createWindow({ url: 'http://localhost/web/nodes', body: table });
    const win = dom.window;
    const $ = installJQuery(dom);
    evalScript(dom, readWeb(path.join('vendor', 'datatables', 'jquery.dataTables.min.js')));
    const errors = [];
    $.readyException = (e) => errors.push(e.message);
    $.getJSON = () => ({});
    $.ajax = (o) => {
        if (o.data && o.data.draw) {
            o.success({ draw: o.data.draw, recordsTotal: 1, recordsFiltered: 1, data: [{
                agent_id: 'a1', node_name: 'NODE1', last_communication: '2026-12-23T10:00:00Z',
                state: 'Success', config_apply_state: 'pending', group_name: 'prod', has_error_last_report: false,
                deployment: { status: 'pending', reason: 'Gate closed: <b>rec</b>', last_report_status: 'Failure' } }] });
        }
    };
    evalScript(dom, readWeb('deployment.js'));
    evalScript(dom, readWeb('nodes.js'));
    await new Promise((r) => setTimeout(r, 100));
    assert.deepEqual(errors, []);
    const th = win.document.querySelectorAll('#agents-table thead th').length;
    const td = win.document.querySelectorAll('#agents-table tbody tr:first-child td').length;
    assert.equal(th, 9);
    assert.equal(td, th, 'one cell per header');
    const text = win.document.querySelector('#agents-table tbody').textContent;
    assert.match(text, /NODE1/);
    assert.match(text, /Update pending/);
    assert.match(text, /Gate closed: <b>rec<\/b>/, 'the reason is escaped');
    assert.match(text, /Failure/, 'last report shown next to the deployment status');
});

// ---- C9 ----
test('C9: "Undo approval" does not depend on an old force', () => {
    const src = readWeb('rollout.js').match(/function approvalButtonVisibility[\s\S]*?\n    }/)[0];
    const f = new Function('return (' + src + ')')();
    assert.deepEqual(f({ state: 'open', approved_version: 'V', forced_by: 'old' }), { approve: false, unapprove: true });
    assert.deepEqual(f({ state: 'open', approved_version: 'V', approved_by: 'system' }), { approve: false, unapprove: false });
    assert.deepEqual(f({ state: 'open' }), { approve: false, unapprove: false });
    assert.deepEqual(f({ state: 'manual_wait' }), { approve: true, unapprove: false });
});

// ---- C16 / C17 ----
function session(t, status) {
    mock.timers.enable({ apis: ['Date', 'setInterval', 'setTimeout'], now: 1000000 * MIN });
    t.after(() => mock.timers.reset());
    const dom = createWindow({ body: '<input id="i">' });
    const win = dom.window;
    win.Date = Date; win.setInterval = setInterval; win.setTimeout = setTimeout;
    const calls = [];
    win.fetch = (url) => {
        calls.push(url);
        const now = Date.now() / 1000;
        return Promise.resolve({ status, ok: status < 400, json: () => Promise.resolve({
            session_expires_at: now + 3600, session_max_expires_at: now + 36000, session_idle_minutes: 60 }) });
    };
    evalScript(dom, readWeb('jwt_session.js'));
    return {
        win, calls,
        set: (min, max) => win.setSessionTimes(Date.now() / 1000 + min * 60, Date.now() / 1000 + max * 60, 60),
        key: () => ['keydown', 'keypress'].forEach((e) => win.document.getElementById('i').dispatchEvent(new win.Event(e, { bubbles: true }))),
        banner: () => win.document.getElementById('session-expiry-banner'),
        modal: () => win.document.getElementById('session-expired-overlay'),
        flush: async () => { for (let i = 0; i < 10; i++) { await Promise.resolve(); } },
    };
}

test('C16: a burst of keystrokes sends one renewal', async (t) => {
    const s = session(t, 200); s.set(20, 600);
    for (let i = 0; i < 5; i++) { s.key(); }
    await s.flush();
    assert.equal(s.calls.length, 1);
});

test('C16: a failing server is retried at most every 30 seconds', async (t) => {
    const s = session(t, 500); s.set(20, 600);
    for (let i = 0; i < 10; i++) { s.key(); await s.flush(); }
    assert.equal(s.calls.length, 1);
    mock.timers.tick(31000);
    s.key(); await s.flush();
    assert.equal(s.calls.length, 2);
});

test('C17: an operator who stopped typing is warned, then sees the modal, without renewal', async (t) => {
    const s = session(t, 200); s.set(60, 600);
    s.key();
    assert.equal(s.banner(), null);
    mock.timers.tick(56 * MIN);
    assert.ok(s.banner(), 'banner 5 minutes before expiry');
    assert.ok(s.banner().querySelector('button'));
    mock.timers.tick(5 * MIN);
    assert.ok(s.modal(), 'modal once expired');
    assert.equal(s.calls.length, 0, 'the timer never renews');
});

test('C17: near the absolute maximum the banner offers no renewal', async (t) => {
    const s = session(t, 200); s.set(4, 4);
    s.key(); await s.flush();
    assert.equal(s.calls.length, 0);
    assert.match(s.banner().textContent, /sign in again/);
    assert.equal(s.banner().querySelector('button'), null);
});

// ---- C18 ----
test('C18: safeNext keeps encoded filter values', () => {
    const dom = createWindow(); installJQuery(dom);
    evalScript(dom, readWeb('login.js'));
    const f = dom.window.__test.safeNext;
    assert.equal(f('/web/nodes?tag=a%26b'), '/web/nodes?tag=a%26b');
    assert.equal(f('%2Fweb'), null);
    assert.equal(f('/web%5C%5Cevil'), null);
});

// ---- C6 ----
test('C6: the dashboard pie shows every status and adds up', async () => {
    const dom = createWindow({ body: '<canvas id="agents-pie"></canvas><div id="agents-pie-legend"></div>' });
    const win = dom.window; const $ = installJQuery(dom);
    win.HTMLCanvasElement.prototype.getContext = () => ({});
    let chart; win.Chart = function (ctx, cfg) { chart = this; this.data = cfg.data; this.update = () => {}; };
    $.getJSON = (url, cb) => { if (/stats/.test(url)) { cb({ deployment_up_to_date: 3, deployment_pending: 2, deployment_unknown: 1, deployment_failed: 0 }); } return {}; };
    evalScript(dom, readWeb('deployment.js')); evalScript(dom, readWeb('reports.js'));
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(chart.data.datasets[0].data.reduce((a, b) => a + b, 0), 6);
    const items = win.document.querySelectorAll('#agents-pie-legend .legend-selectable');
    assert.equal(items.length, 3);
    items[0].click();
    assert.deepEqual(Array.from(chart.data.datasets[0].data), [0, 2, 1]);
});
