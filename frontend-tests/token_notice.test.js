'use strict';
// The window that announces the lifetime of the API tokens (#76). It is tested with the
// real markup of menu.tmpl and the vendored Bootstrap.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createWindow, installJQuery, readWeb, evalScript, WEB_DIR } = require('./harness');

const menu = fs.readFileSync(path.join(WEB_DIR, '..', 'templates', 'menu.tmpl'), 'utf8');
const markup = menu.slice(menu.indexOf('<div class="modal fade" id="tokenNoticeModal"'), menu.indexOf('<script src='));

const TOKENS = [
    { id: 1, label: 'zabbix', is_active: true, revoked_at: null },
    { id: 2, label: '<img src=x id=injected>', is_active: true, revoked_at: null },
    { id: 3, label: 'old', is_active: false, revoked_at: '2026-01-01' },
];

// open loads a page for the user. storage carries what the browser kept from a previous page.
async function open(user, { tokens = [], users = [], storage = {}, status = 200 } = {}) {
    const dom = createWindow({ url: 'https://example.com/web', body: markup });
    const win = dom.window;
    installJQuery(dom);
    evalScript(dom, readWeb('vendor/bootstrap/bootstrap.bundle.min.js'));
    // The window is hidden at once, without the CSS transitions.
    win.document.getElementById('tokenNoticeModal').classList.remove('fade');
    Object.keys(storage).forEach((k) => win.localStorage.setItem(k, storage[k]));
    const calls = [];
    win.apiFetch = (url) => {
        calls.push(url);
        const body = url === '/api/v1/users' ? users : tokens;
        return Promise.resolve({ ok: status === 200, status, json: () => Promise.resolve(body) });
    };
    evalScript(dom, readWeb('token_notice.js'));
    win.currentUser = user;
    await win.__test.tokenNotice.start();
    const $ = (id) => win.document.getElementById(id);
    return {
        win, $, calls,
        shown: () => $('tokenNoticeModal').classList.contains('show'),
        items: (id) => Array.from($(id).children).map((li) => li.textContent),
        kept: () => Object.assign({}, win.localStorage),
    };
}

const USER = { id: 7, role: 'user', session_max_expires_at: 1000 };
const ADMIN = { id: 1, role: 'admin', session_max_expires_at: 1000 };

test('a user with active tokens sees their labels, as text', async () => {
    const p = await open(USER, { tokens: TOKENS });
    assert.ok(p.shown());
    assert.equal(p.$('tokenNoticeCount').textContent, '2 active API tokens');
    assert.deepEqual(p.items('tokenNoticeLabels'), ['zabbix', '<img src=x id=injected>']);
    assert.equal(p.$('injected'), null);
    assert.ok(p.$('tokenNoticeAccounts').hidden);
    assert.deepEqual(p.calls, ['/api/v1/users/7/tokens']);
});

test('a user without an active token sees nothing', async () => {
    assert.ok(!(await open(USER, { tokens: [] })).shown());
    assert.ok(!(await open(USER, { tokens: [TOKENS[2]] })).shown());
});

test('an administrator also sees the other accounts with active tokens', async () => {
    const users = [
        { id: 1, email: 'admin@x', is_active: true, active_api_tokens: 1 },
        { id: 2, email: 'svc-zabbix@x', is_active: true, active_api_tokens: 2 },
        { id: 3, email: 'none@x', is_active: true, active_api_tokens: 0 },
        { id: 4, email: 'disabled@x', is_active: false, active_api_tokens: 1 },
    ];
    const p = await open(ADMIN, { users });
    assert.ok(p.shown());
    assert.ok(p.$('tokenNoticeOwn').hidden);
    assert.deepEqual(p.items('tokenNoticeEmails'), ['svc-zabbix@x: 2 active API tokens']);
    assert.ok(!(await open(ADMIN, { users: [users[0], users[2]] })).shown());
});

test('"Remind me later" lasts until the next sign-in', async () => {
    const p = await open(USER, { tokens: TOKENS });
    p.win.document.querySelector('.modal-footer [data-dismiss="modal"]').click();
    assert.ok(!p.shown());
    assert.ok(!(await open(USER, { tokens: TOKENS, storage: p.kept() })).shown());
    const next = Object.assign({}, USER, { session_max_expires_at: 2000 });
    assert.ok((await open(next, { tokens: TOKENS, storage: p.kept() })).shown());
});

test('"Do not show again" is kept for this user only', async () => {
    const p = await open(USER, { tokens: TOKENS });
    p.$('tokenNoticeNever').click();
    p.win.document.querySelector('.modal-header .close').click();
    const next = Object.assign({}, USER, { session_max_expires_at: 2000 });
    assert.ok(!(await open(next, { tokens: TOKENS, storage: p.kept() })).shown());
    assert.ok((await open({ id: 8, role: 'user' }, { tokens: TOKENS, storage: p.kept() })).shown());
});

test('the links open their page, where the window does not come back', async () => {
    for (const href of ['/web/profile', '/web/users']) {
        const p = await open(USER, { tokens: TOKENS });
        const link = p.$('tokenNoticeModal').querySelector('a[href="' + href + '"]');
        link.addEventListener('click', (e) => e.preventDefault()); // jsdom does not navigate
        link.click();
        assert.ok(!p.shown(), href);
        assert.ok(!(await open(USER, { tokens: TOKENS, storage: p.kept() })).shown(), href);
    }
});

test('the window can be used with the keyboard', async () => {
    const p = await open(USER, { tokens: TOKENS });
    assert.ok(p.$('tokenNoticeModal').contains(p.win.document.activeElement));
    const esc = new p.win.KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true });
    Object.defineProperty(esc, 'which', { value: 27 });
    p.$('tokenNoticeModal').dispatchEvent(esc);
    assert.ok(!p.shown());
});

test('an error of the server shows nothing', async () => {
    assert.ok(!(await open(USER, { tokens: TOKENS, status: 500 })).shown());
});
