'use strict';
// The rings pages show the decision that the nodes get, not the last stored state (#42).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createWindow, loadScript, readWeb, evalScript } = require('./harness');

const ring = (over) => Object.assign({
    id: 1, name: 'prod', policy: { gate_enabled: true }, dependencies: [],
    gate: { state: 'closed', blocking_reason: 'old reason', approval_pending: false, percent: 67 },
    progress: { validated: 3, total: 3 }
}, over);

// page opens a rings page with the answer of the API, as an administrator.
async function page(template, url, answer) {
    const body = fs.readFileSync(path.join(__dirname, '..', 'internal', 'assets', 'templates', template), 'utf8')
        .replace(/<script.*?<\/script>/gs, '').replace(/{{.*?}}/g, '');
    const dom = createWindow({ body, url });
    const win = dom.window;
    win.currentUser = { role: 'admin' };
    win.apiFetch = (u) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(u === '/api/v1/rollout' ? answer : []) });
    evalScript(dom, readWeb('rollout.js'));
    win.document.dispatchEvent(new win.Event('DOMContentLoaded'));
    win.dispatchEvent(new win.Event('userReady'));
    await new Promise((r) => setTimeout(r, 20));
    return win.document;
}

const list = (answer) => page('rollout.tmpl', 'https://x/web/rings/rollout', answer);
const detail = (answer) => page('rollout_ring.tmpl', 'https://x/web/rings/rollout/1', answer);
const cells = (doc) => [...doc.querySelectorAll('#rollout-table tbody tr td')].map((td) => td.textContent);
const visible = (doc, id) => doc.getElementById(id).style.display !== 'none';

test('switch off: no state and no reason, in the list and in the detail', async () => {
    const answer = { enabled: false, paused: false, groups: [ring({ decision: null, gate: { state: 'manual_wait', blocking_reason: 'old reason', approval_pending: true, percent: 67 } })] };
    const row = cells(await list(answer));
    assert.equal(row[1], 'Not used');
    assert.equal(row[4], '');
    const doc = await detail(answer);
    assert.equal(doc.getElementById('rd-state').textContent, 'Not used');
    assert.equal(doc.getElementById('rd-gate-percent').textContent, '-');
    assert.equal(doc.getElementById('rd-approved').textContent, 'no');
    assert.equal(visible(doc, 'rd-blocking'), false);
    assert.equal(visible(doc, 'rollout-approve-btn'), false);
    assert.equal(visible(doc, 'rollout-force-btn'), false);
    assert.equal(visible(doc, 'rollout-freeze-btn'), true);
});

test('the decision wins over the stored state', async () => {
    const answer = { enabled: true, paused: false, groups: [
        ring({ decision: { blocked: false, state: 'open', reason: '' }, policy: { gate_enabled: false } }),
        ring({ id: 2, gate: { state: 'open' }, decision: { blocked: true, state: 'error', reason: 'the monitor is stopped' } })
    ] };
    const row = cells(await list(answer));
    assert.deepEqual([row[1], row[4]], ['Open', '']);
    assert.deepEqual([row[7], row[10]], ['Error', 'the monitor is stopped']);
    const doc = await detail({ ...answer, groups: [ring({ gate: { state: 'open' }, decision: { blocked: true, state: 'error', reason: 'the monitor is stopped' } })] });
    assert.match(doc.getElementById('rd-blocking').textContent, /the monitor is stopped/);
});

test('a ring that waits for an approval can be approved', async () => {
    const waiting = ring({ gate: { state: 'manual_wait', approval_pending: true }, decision: { blocked: true, state: 'manual_wait', reason: 'waits' } });
    const answer = { enabled: true, paused: false, groups: [waiting] };
    assert.match(cells(await list(answer))[1], /Waiting for approval/);
    assert.match((await list(answer)).getElementById('rollout-status-banner').textContent, /1 ring\(s\) waiting/);
    assert.equal(visible(await detail(answer), 'rollout-approve-btn'), true);
});

test('a decision that waits for an evaluation is not shown as an error', () => {
    const hook = loadScript(createWindow(), 'rollout.js');
    assert.equal(hook.decisionBadge({ decision: { blocked: true, state: 'error', outdated: true } }).textContent, 'To be evaluated');
    assert.equal(hook.decisionBadge({ decision: { blocked: true, state: 'error', outdated: false } }).textContent, 'Error');
    assert.equal(hook.decisionBadge({ decision: { blocked: true, state: 'closed', outdated: true } }).textContent, 'Closed');
});

test('a force is offered only where it has an effect', () => {
    const hook = loadScript(createWindow(), 'rollout.js');
    const blocked = { blocked: true, state: 'paused' };
    assert.equal(hook.canForce(ring({ decision: blocked })), true);
    assert.equal(hook.canForce(ring({ decision: { blocked: false, state: 'open' } })), false);
    assert.equal(hook.canForce(ring({ decision: blocked, policy: { gate_enabled: false } })), false);
    assert.equal(hook.canForce(ring({ decision: blocked, orphaned: true })), false);
    assert.equal(hook.canForce(ring({ decision: null })), false);
});
