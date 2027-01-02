'use strict';
// The window for the API tokens that end soon (#75). It is tested with the
// real markup of menu.tmpl and the vendored Bootstrap.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createWindow, installJQuery, readWeb, evalScript, WEB_DIR } = require('./harness');

const menu = fs.readFileSync(path.join(WEB_DIR, '..', 'templates', 'menu.tmpl'), 'utf8');
const markup = menu.slice(menu.indexOf('<div class="modal fade" id="tokenNoticeModal"'), menu.indexOf('<script src='));

const DAY = 24 * 3600 * 1000;
const inDays = (n) => new Date(Date.now() + n * DAY + 3600 * 1000).toISOString();
const day = (n) => inDays(n).slice(0, 10);
const token = (id, label, days, more) => Object.assign({ id, label, user_id: 7, is_active: true, revoked_at: null, expires_at: inDays(days) }, more);

const TOKENS = [
    token(1, 'zabbix', 20),
    token(2, '<img src=x id=injected>', 3),
    token(3, 'revoked', 3, { is_active: false, revoked_at: '2026-01-01' }),
    token(4, 'far', 30),
    token(5, 'forgotten', -40, { last_used_at: inDays(-41) }),
    token(6, 'late', -2, { last_used_at: inDays(-0.5) }),
];

// open loads a page for the user. storage carries what the browser kept from a previous page.
async function open(user, { tokens = [], all = [], storage = {}, status = 200 } = {}) {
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
        const body = url === '/api/v1/tokens' ? all : tokens;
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

test('a user sees the tokens that end soon or are expired and still used, as text', async () => {
    const p = await open(USER, { tokens: TOKENS });
    assert.ok(p.shown());
    assert.deepEqual(p.items('tokenNoticeLabels'), [
        'zabbix: ends on ' + day(20),
        '<img src=x id=injected>: ends on ' + day(3),
        'late: expired on ' + day(-2) + ', still used',
    ]);
    assert.equal(p.$('injected'), null);
    assert.ok(p.$('tokenNoticeAccounts').hidden);
    assert.deepEqual(p.calls, ['/api/v1/users/7/tokens']);
});

test('a user without a token to replace sees nothing', async () => {
    assert.ok(!(await open(USER, { tokens: [] })).shown());
    assert.ok(!(await open(USER, { tokens: TOKENS.slice(2, 5) })).shown());
});

test('an administrator also sees the tokens of the other accounts', async () => {
    const all = [token(8, 'mine', 2, { user_id: 1, owner: 'admin@x' }), token(9, 'poll', 2, { user_id: 2, owner: 'svc@x' }), token(10, 'far', 90, { user_id: 2, owner: 'svc@x' })];
    const p = await open(ADMIN, { all });
    assert.ok(p.shown());
    assert.ok(p.$('tokenNoticeOwn').hidden);
    assert.deepEqual(p.items('tokenNoticeOthers'), ['poll, svc@x: ends on ' + day(2)]);
    assert.ok(!(await open(ADMIN, { all: [all[0], all[2]] })).shown());
});

test('the end of a token in a table: nothing, a warning, then urgent', async () => {
    const { win } = await open(USER);
    const cell = (days, more) => win.apiTokenDates.cell(token(1, 'x', days, more));
    assert.equal(cell(30), day(30));
    assert.match(cell(29), /badge-warning">29 days left</);
    assert.match(cell(7), /badge-warning">7 days left</);
    assert.match(cell(6), /badge-danger">6 days left</);
    assert.match(cell(0), /badge-danger">Less than a day left</);
    // A token of 5 days is not announced at its creation.
    assert.equal(cell(4, { created_at: inDays(-1) }), day(4));
    assert.match(cell(1, { created_at: inDays(-4) }), /badge-warning">1 day left</);
    assert.match(cell(0, { created_at: inDays(-5) }), /badge-danger">Less than a day left</);
    assert.match(cell(-1), /badge-danger">Expired</);
    assert.match(cell(1, { expires_at: null }), /badge-danger">Expired</);
});

test('"Remind me later" lasts until the next sign-in', async () => {
    const p = await open(USER, { tokens: TOKENS });
    p.win.document.querySelector('.modal-footer [data-dismiss="modal"]').click();
    assert.ok(!p.shown());
    assert.ok(!(await open(USER, { tokens: TOKENS, storage: p.kept() })).shown());
    const next = Object.assign({}, USER, { session_max_expires_at: 2000 });
    assert.ok((await open(next, { tokens: TOKENS, storage: p.kept() })).shown());
});

test('"Do not show again" lasts until another token, or until one is urgent', async () => {
    const p = await open(USER, { tokens: TOKENS });
    p.$('tokenNoticeNever').click();
    p.win.document.querySelector('.modal-header .close').click();
    const next = Object.assign({}, USER, { session_max_expires_at: 2000 });
    assert.ok(!(await open(next, { tokens: TOKENS, storage: p.kept() })).shown());
    assert.ok((await open({ id: 8, role: 'user' }, { tokens: TOKENS, storage: p.kept() })).shown());
    assert.ok((await open(next, { tokens: TOKENS.concat(token(11, 'new', 25)), storage: p.kept() })).shown());
    assert.ok((await open(next, { tokens: [token(1, 'zabbix', 5)], storage: p.kept() })).shown());
    assert.ok(!(await open(next, { tokens: [TOKENS[0]], storage: p.kept() })).shown());
});

test('the links open their page, where the window does not come back', async () => {
    for (const href of ['/web/profile', '/web/users#api-tokens']) {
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
