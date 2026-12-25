// web/jwt_session.js
// Console-session expiry and renewal (item 7). Loaded on every page via
// head.tmpl. It:
//   - exposes window.apiFetch, a wrapper that shows the "session expired" modal
//     on a 401 instead of a silent failure;
//   - taps the global jQuery ajaxError handler so jQuery requests that get a 401
//     show the same modal (previously they redirected abruptly to /web/login);
//   - shows a non-blocking "Your session expires in N min / Stay signed in"
//     banner a few minutes before expiry *only* when the tab has had user
//     activity (the point is to avoid losing work, not to keep idle tabs alive);
//   - renews the session on user activity (click / key press / submit), throttled
//     to once per 5 minutes and only once less than half the idle lifetime
//     remains. Background traffic (the notification poll, the ring monitor) never
//     triggers a renewal, so a forgotten tab is not kept alive for ever.
(function () {
    'use strict';

    var THROTTLE_MS = 5 * 60 * 1000;   // once per 5 minutes of activity
    var WARN_LEAD_MS = 5 * 60 * 1000;  // warn 5 minutes before expiry
    var RETRY_MS = 30 * 1000;          // after a failed renewal, wait before retrying
    var TICK_MS = 30 * 1000;           // how often the expiry is re-checked

    var state = {
        expiresAt: 0,    // ms epoch
        maxExpiresAt: 0, // ms epoch
        idleMs: 0,       // idle window (session_idle_minutes) in ms
        lastRefresh: 0,  // ms epoch of the last successful renewal
        lastAttempt: 0,  // ms epoch of the last renewal attempt (success or not)
        pending: null,   // promise of the renewal in progress, if any
        hasActivity: false,
        modalShown: false,
        banner: null
    };

    function nowMs() { return Date.now(); }
    function remainingMs() { return state.expiresAt ? state.expiresAt - nowMs() : 0; }

    // setSessionTimes records the expiry surfaced by /api/v1/my or the login /
    // refresh responses so the banner and renewal logic can be computed.
    function setSessionTimes(expiresSec, maxSec, idleMinutes) {
        state.expiresAt = expiresSec ? expiresSec * 1000 : 0;
        state.maxExpiresAt = maxSec ? maxSec * 1000 : 0;
        state.idleMs = (idleMinutes || 0) * 60000;
        updateWarning();
    }

    // Pure decision helpers (unit-tested via the __test hook).
    function shouldWarn(remaining) {
        return remaining > 0 && remaining <= WARN_LEAD_MS;
    }
    function shouldRenew(now, lastRefresh, remaining, idleMs) {
        if (idleMs <= 0) { return false; }
        // Only renew when less than half the idle lifetime remains.
        if (remaining > idleMs / 2) { return false; }
        // Throttle to once per 5 minutes of actual activity.
        if (now - lastRefresh < THROTTLE_MS) { return false; }
        return true;
    }

    // ---- expired modal ----
    function currentTarget() {
        var loc = window.location;
        return loc.pathname + loc.search + loc.hash;
    }
    function nextUrl() { return '/web/login?next=' + encodeURIComponent(currentTarget()); }

    function showExpiredModal() {
        if (state.modalShown) { return; }
        state.modalShown = true;
        window.__sessionExpiredModal = true;
        var overlay = document.createElement('div');
        overlay.id = 'session-expired-overlay';
        overlay.style.cssText = 'position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.5);z-index:99999;display:flex;align-items:center;justify-content:center;';
        var box = document.createElement('div');
        box.style.cssText = 'background:#fff;padding:24px;border-radius:8px;max-width:380px;text-align:center;font-family:inherit;box-shadow:0 8px 24px rgba(0,0,0,.2);';
        var h = document.createElement('div');
        h.textContent = 'Your session has expired';
        h.style.cssText = 'font-size:1.1rem;font-weight:600;margin-bottom:12px;';
        var p = document.createElement('div');
        p.textContent = 'Sign in again to continue. Unsaved changes on this page may be lost.';
        p.style.cssText = 'color:#555;margin-bottom:16px;';
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Sign in again';
        btn.className = 'btn btn-primary';
        btn.style.cssText = 'padding:8px 20px;';
        btn.addEventListener('click', function () { window.location.href = nextUrl(); });
        box.appendChild(h); box.appendChild(p); box.appendChild(btn);
        overlay.appendChild(box);
        (document.body || document.documentElement).appendChild(overlay);
    }

    // ---- warning banner ----
    // final = the absolute maximum is what ends the session: renewing cannot help.
    function showBanner(min, final) {
        var text = final
            ? 'Your session ends in ' + min + ' min. You will have to sign in again; save your work.'
            : 'Your session expires in ' + min + ' min';
        if (state.banner && state.banner.getAttribute('data-final') !== String(final)) { hideBanner(); }
        if (state.banner && document.body && document.body.contains(state.banner)) {
            state.banner.querySelector('span').textContent = text;
            return;
        }
        var b = document.createElement('div');
        b.id = 'session-expiry-banner';
        b.setAttribute('data-final', String(final));
        b.style.cssText = 'position:fixed;top:0;left:0;right:0;background:#fff3cd;color:#856404;padding:8px 16px;text-align:center;z-index:99998;font-family:inherit;';
        var span = document.createElement('span');
        span.textContent = text;
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Stay signed in';
        btn.className = 'btn btn-sm btn-outline-warning ml-2';
        btn.addEventListener('click', function () { refreshSession()['catch'](function () {}); });
        b.appendChild(span);
        if (!final) { b.appendChild(btn); }
        (document.body || document.documentElement).appendChild(b);
        state.banner = b;
    }
    function hideBanner() {
        if (state.banner && state.banner.parentNode) { state.banner.parentNode.removeChild(state.banner); }
        state.banner = null;
    }
    function updateWarning() {
        if (!state.expiresAt) { return; }
        var rem = remainingMs();
        if (rem <= 0) { hideBanner(); showExpiredModal(); return; }
        if (!state.hasActivity) { hideBanner(); return; } // do not warn an idle tab
        if (shouldWarn(rem)) {
            var final = state.maxExpiresAt > 0 && state.maxExpiresAt <= state.expiresAt;
            showBanner(Math.max(1, Math.ceil(rem / 60000)), final);
        } else { hideBanner(); }
    }

    // ---- refresh ----
    function refreshSession() {
        if (state.pending) { return state.pending; } // one renewal at a time
        state.lastAttempt = nowMs();
        var done = function () { state.pending = null; };
        state.pending = requestRefresh();
        state.pending.then(done, done);
        return state.pending;
    }
    function requestRefresh() {
        return window.fetch('/api/v1/session/refresh', { method: 'POST', credentials: 'same-origin' })
            .then(function (r) {
                if (r.status === 401) { showExpiredModal(); }
                if (!r.ok) { throw new Error('Session refresh failed'); }
                return r.json();
            })
            .then(function (js) {
                if (js.session_expires_at) { state.expiresAt = js.session_expires_at * 1000; }
                if (js.session_max_expires_at) { state.maxExpiresAt = js.session_max_expires_at * 1000; }
                if (js.session_idle_minutes) { state.idleMs = js.session_idle_minutes * 60000; }
                state.lastRefresh = nowMs();
                updateWarning();
                return js;
            });
    }

    // ---- activity-based renewal (never triggered by background traffic) ----
    function onActivity() {
        state.hasActivity = true;
        if (state.expiresAt && remainingMs() > 0) {
            var capped = state.maxExpiresAt > 0 && state.maxExpiresAt <= state.expiresAt;
            if (!capped && !state.pending && nowMs() - state.lastAttempt >= RETRY_MS &&
                shouldRenew(nowMs(), state.lastRefresh, remainingMs(), state.idleMs)) {
                refreshSession()['catch'](function () {});
            }
        }
        updateWarning();
    }
    ['click', 'keypress', 'keydown', 'submit'].forEach(function (ev) {
        document.addEventListener(ev, onActivity, true);
    });

    // Re-check the expiry without any user activity. This never renews.
    window.setInterval(updateWarning, TICK_MS);

    // Public: user_session.js calls setSessionTimes when it loads /api/v1/my so
    // this module knows the expiry for the banner/renewal logic.
    window.setSessionTimes = setSessionTimes;

    // ---- fetch wrapper ----
    window.apiFetch = function (input, init) {
        init = init || {};
        return window.fetch(input, init).then(function (resp) {
            if (resp.status === 401) { showExpiredModal(); }
            return resp;
        });
    };

    // ---- jQuery ajaxError hook (replaces the abrupt redirect) ----
    function installAjaxHook() {
        if (typeof window.jQuery === 'undefined') { return; }
        window.jQuery(document).ajaxError(function (event, jqxhr, settings, thrown) {
            if (jqxhr && jqxhr.status === 401) { showExpiredModal(); }
        });
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', installAjaxHook);
    } else {
        installAjaxHook();
    }

    // Test hook (node --test + jsdom).
    if (window.__ENABLE_TEST_HOOKS__) {
        window.__test = window.__test || {};
        window.__test.apiFetch = window.apiFetch;
        window.__test.setSessionTimes = setSessionTimes;
        window.__test.shouldWarn = shouldWarn;
        window.__test.shouldRenew = shouldRenew;
        window.__test.showExpiredModal = showExpiredModal;
        window.__test.refreshSession = refreshSession;
        window.__test._state = function () { return { expiresAt: state.expiresAt, idleMs: state.idleMs, modalShown: state.modalShown, hasActivity: state.hasActivity, lastRefresh: state.lastRefresh }; };
    }
})();
