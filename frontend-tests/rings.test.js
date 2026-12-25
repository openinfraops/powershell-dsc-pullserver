'use strict';
// Tests for submitCreate in internal/assets/web/deployment_rings.js (the "New
// group" modal of the Deployment rings screen). It builds the POST /api/v1/groups
// request body and validates the name, so the suite drives it through the exposed
// hook with a stubbed fetch and asserts the body / validation messages.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createWindow, loadScript } = require('./harness');

const BODY =
    '<div id="ring-group-msg"></div>' +
    '<input id="ring-group-name">' +
    '<input id="ring-group-position">' +
    '<input id="ring-group-description">' +
    '<button id="ring-group-save"></button>';

function setup(inputs) {
    const dom = createWindow({ body: BODY });
    const hook = loadScript(dom, 'deployment_rings.js');
    const win = dom.window;

    const alerts = [];
    const calls = [];
    win.alert = (m) => alerts.push(m);
    // deployment_rings.js submits via the shared window.apiFetch wrapper (item 7),
    // which this test stubs to capture the outgoing request.
    win.apiFetch = (url, opts) => {
        calls.push({ url, opts });
        return Promise.resolve({ ok: true, json: () => Promise.resolve({}) });
    };
    win.fetch = win.apiFetch;

    if (inputs) {
        win.document.getElementById('ring-group-name').value = inputs.name || '';
        win.document.getElementById('ring-group-position').value = inputs.position != null ? String(inputs.position) : '0';
        win.document.getElementById('ring-group-description').value = inputs.description || '';
    }
    const msgText = () => win.document.getElementById('ring-group-msg').textContent || '';
    return { win, hook, alerts, calls, msgText, setAdmin: hook.setAdmin };
}

test('builds the POST body with name, position and description', () => {
    const { hook, calls } = setup({ name: 'Canary', position: 2, description: 'first wave' });
    hook.setAdmin(true);
    hook.submitCreate();
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/api/v1/groups');
    assert.equal(calls[0].opts.method, 'POST');
    assert.equal(calls[0].opts.headers['Content-Type'], 'application/json');
    const body = JSON.parse(calls[0].opts.body);
    assert.equal(body.name, 'Canary');
    assert.equal(body.position, 2);
    assert.equal(body.description, 'first wave');
});

test('rejects an empty node name with a message and no request', () => {
    const { hook, calls, msgText } = setup({ name: '   ', position: 1, description: '' });
    hook.setAdmin(true);
    hook.submitCreate();
    assert.equal(calls.length, 0, 'an empty name must not fire a request');
    assert.equal(msgText(), 'Name is required.');
});

test('trims the name and description and coerces position to a number', () => {
    const { hook, calls } = setup({ name: '  Prod  ', position: '7', description: '  keep  ' });
    hook.setAdmin(true);
    hook.submitCreate();
    const body = JSON.parse(calls[0].opts.body);
    assert.equal(body.name, 'Prod');
    assert.equal(body.position, 7);
    assert.equal(body.description, 'keep');
});

test('refuses for a non-admin and does not fire a request', () => {
    const { hook, alerts, calls } = setup({ name: 'Canary', position: 1, description: '' });
    // isAdmin stays false: the hook does not call setAdmin(true).
    hook.submitCreate();
    assert.equal(calls.length, 0);
    assert.equal(alerts.length, 1);
    assert.match(alerts[0], /administrator/);
});
