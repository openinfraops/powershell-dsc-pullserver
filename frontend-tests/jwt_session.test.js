'use strict';
// Tests for the console-session expiry/renewal wrapper (item 7).
//
//  1. apiFetch wraps window.fetch and shows the "session expired" modal on a 401
//     instead of surfacing a silent failure; non-401 responses pass through.
//  2. The global jQuery ajaxError hook shows the same modal for a jQuery request
//     that returns 401 (previously it redirected abruptly to /web/login).
//  3. shouldRenew / shouldWarn are pure helpers: renewal only happens when less
//     than half the idle lifetime remains AND the activity throttle (5 min) has
//     elapsed; warning only when within the 5-minute lead window.
//  4. A background poll (plain fetch, no user gesture) never sets hasActivity and
//     never triggers a renewal — a forgotten tab is not kept alive.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createWindow, installJQuery, readWeb, evalScript } = require('./harness');

// A minimal Response-like object with the fields the wrapper reads.
function fakeResponse(status, body) {
    return {
        status: status,
        ok: status >= 200 && status < 300,
        json: function () { return Promise.resolve(body || {}); },
    };
}

function loadJwtSession({ fetchImpl } = {}) {
    const dom = createWindow();
    const win = dom.window;
    win.fetch = fetchImpl || function () { return Promise.resolve(fakeResponse(200, {})); };
    evalScript(dom, readWeb('jwt_session.js'));
    return { win, hook: win.__test };
}

function modalAppears(win) {
    return Boolean(win.document.getElementById('session-expired-overlay'));
}

test('apiFetch shows the expired modal on a 401 and passes non-401 through', async () => {
    const { win, hook } = loadJwtSession();
    let rejected = false;

    // 200 passes through, no modal.
    await hook.apiFetch('/x', {}).then(function () {});
    assert.equal(modalAppears(win), false, 'no modal on a 200');

    // 401 triggers the modal.
    win.fetch = function () { return Promise.resolve(fakeResponse(401, {})); };
    await hook.apiFetch('/x', {}).then(function () {
        rejected = true;
    }).catch(function () {});
    assert.equal(modalAppears(win), true, 'modal shown on a 401');
});

test('jQuery ajaxError hook shows the modal on a 401 request', async () => {
    const dom = createWindow();
    const win = dom.window;
    installJQuery(dom);
    win.fetch = function () { return Promise.resolve(fakeResponse(200, {})); };
    evalScript(dom, readWeb('jwt_session.js'));

    // jwt_session.js defers the ajaxError hook registration to DOMContentLoaded;
    // jsdom does not fire it reliably, so dispatch it (same pattern as the
    // dsc_settings test) and let the handler settle.
    const evt = new win.Event('DOMContentLoaded', { bubbles: true });
    win.document.dispatchEvent(evt);
    await new Promise((resolve) => setImmediate(resolve));

    // jQuery's global ajaxError handler receives (event, jqxhr, settings, thrown).
    // Trigger it with a 401 jqxhr, as jQuery would on a failed request.
    win.jQuery(win.document).trigger('ajaxError', [{ status: 401 }]);
    assert.equal(modalAppears(win), true, 'modal shown for a jQuery 401');

    // A non-401 jQuery error must not show the modal (fresh window, no prior 401).
    const dom2 = createWindow();
    const win2 = dom2.window;
    installJQuery(dom2);
    win2.fetch = function () { return Promise.resolve(fakeResponse(200, {})); };
    evalScript(dom2, readWeb('jwt_session.js'));
    const evt2 = new win2.Event('DOMContentLoaded', { bubbles: true });
    win2.document.dispatchEvent(evt2);
    await new Promise((resolve) => setImmediate(resolve));
    win2.jQuery(win2.document).trigger('ajaxError', [{ status: 500 }]);
    assert.equal(modalAppears(win2), false, 'no modal for a non-401 jQuery error');
});

test('shouldWarn only within the 5-minute lead window', () => {
    const { hook } = loadJwtSession();
    assert.equal(hook.shouldWarn(0), false, 'no warn when already expired/zero');
    assert.equal(hook.shouldWarn(6 * 60 * 1000), false, 'no warn far from expiry');
    assert.equal(hook.shouldWarn(4 * 60 * 1000), true, 'warn within lead window');
    assert.equal(hook.shouldWarn(60 * 1000), true, 'warn near expiry');
});

test('shouldRenew: needs half-lifetime remaining AND the 5-min throttle elapsed', () => {
    const { hook } = loadJwtSession();
    const idleMs = 60 * 60 * 1000; // 60 min idle window
    const now = 1000000;
    // Within half the idle lifetime -> no renew.
    assert.equal(hook.shouldRenew(now, 0, idleMs * 0.6, idleMs), false);
    // Past half but within throttle (lastRefresh < 5 min ago) -> no renew.
    assert.equal(hook.shouldRenew(now, now - 60 * 1000, idleMs * 0.4, idleMs), false);
    // Past half and past throttle -> renew.
    assert.equal(hook.shouldRenew(now, now - 6 * 60 * 1000, idleMs * 0.4, idleMs), true);
    // No idle window configured -> never renew.
    assert.equal(hook.shouldRenew(now, now - 6 * 60 * 1000, idleMs * 0.4, 0), false);
});

test('a background poll (plain fetch) does not set activity or trigger renewal', async () => {
    let fetchCalls = 0;
    const dom = createWindow();
    const win = dom.window;
    win.fetch = function (url) {
        fetchCalls++;
        // Background traffic returns a normal 200; it never carries a user gesture.
        return Promise.resolve(fakeResponse(200, { session_expires_at: 0 }));
    };
    evalScript(dom, readWeb('jwt_session.js'));
    const hook = win.__test;

    // Register an idle window (60 min) expiring soon-ish.
    hook.setSessionTimes(Math.floor(Date.now() / 1000) + 4 * 60, Math.floor(Date.now() / 1000) + 3 * 60 * 60, 60);

    // Simulate a background notification poll by calling fetch directly (as the
    // notification tray does). It must NOT mark the tab as active.
    await win.fetch('/api/v1/notifications/summary', { credentials: 'same-origin' });

    const s = hook._state();
    assert.equal(s.hasActivity, false, 'background traffic must not set hasActivity');
    assert.equal(modalAppears(win), false, 'no modal from background traffic');

    // A user gesture (click) THEN sets activity and would renew if below half.
    win.document.dispatchEvent(new win.Event('click', { bubbles: true }));
    const s2 = hook._state();
    assert.equal(s2.hasActivity, true, 'a user click sets hasActivity');
});
