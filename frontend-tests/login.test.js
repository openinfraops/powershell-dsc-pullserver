'use strict';
// Tests for the `?next=` redirect target validation (item 7). The session-expired
// modal navigates to /web/login?next=<current path>; a forged value must never
// become an open redirect. safeNext accepts only a same-origin relative path under
// /web and rejects schemes, protocol-relative URLs, backslashes, javascript: and
// path traversal — matching the server-side web.SafeNext.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createWindow, installJQuery, readWeb, evalScript } = require('./harness');

function loadLogin() {
    const dom = createWindow();
    installJQuery(dom);
    dom.window.fetch = function () { return Promise.resolve({ ok: true }); };
    evalScript(dom, readWeb('login.js'));
    return dom.window.__test;
}

test('safeNext accepts same-origin relative paths under /web', () => {
    const hook = loadLogin();
    assert.equal(hook.safeNext('/web'), '/web');
    assert.equal(hook.safeNext('/web/users'), '/web/users');
    assert.equal(hook.safeNext('/web/rings?x=1#hash'), '/web/rings?x=1#hash');
});

test('safeNext defaults to the console root when empty', () => {
    const hook = loadLogin();
    assert.equal(hook.safeNext(''), '/web');
    assert.equal(hook.safeNext(null), '/web');
});

test('safeNext rejects open redirects and unsafe targets', () => {
    const hook = loadLogin();
    const bad = [
        'https://evil.example',
        'http://evil.example',
        '//evil.example',
        '/\\evil',
        'javascript:alert(1)',
        '/web/../../etc',
        '/other',          // outside the /web prefix
        'web/users',       // not a leading slash
    ];
    for (const v of bad) {
        assert.equal(hook.safeNext(v), null, 'must reject: ' + v);
    }
});

test('safeNext rejects encoded forms the browser would resolve', () => {
    const hook = loadLogin();
    // Percent-decoded // -> protocol-relative open redirect; %2e%2e -> traversal.
    assert.equal(hook.safeNext('%2F%2Fevil.example'), null);
    assert.equal(hook.safeNext('/web/%2e%2e/%2e%2e/etc'), null);
});

test('the login page explains that the SAML provider is unreachable', async () => {
    const dom = createWindow({ url: 'https://example.com/web/login?error=saml_unavailable' });
    installJQuery(dom);
    dom.window.document.body.innerHTML = '<div id="loginError" style="display:none"></div><form id="loginForm"></form>';
    evalScript(dom, readWeb('login.js'));
    await new Promise((r) => setTimeout(r, 5));
    const box = dom.window.document.getElementById('loginError');
    assert.match(box.textContent, /cannot reach the identity provider/);
    assert.notEqual(box.style.display, 'none');
});
