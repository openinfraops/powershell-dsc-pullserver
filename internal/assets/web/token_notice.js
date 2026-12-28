// web/token_notice.js
// Announces that the API tokens will have an expiry date from 2.0.3 (#76). The window
// (menu.tmpl) opens after the sign-in for a user who owns an active token, and for an
// administrator when any account has one: nobody signs in with a service account.
//
// The choices stay in the browser. "Remind me later" (or closing the window) lasts
// until the next sign-in, "Do not show again" is kept for this user.
(function () {
    'use strict';

    function neverKey(user) { return 'tokenLifetimeNotice.never.' + user.id; }
    function laterKey(user) { return 'tokenLifetimeNotice.later.' + user.id; }
    // The end of the session does not move when it is renewed: it identifies the sign-in.
    function signIn(user) { return String(user.session_max_expires_at || 'session'); }

    // The storage can be refused by the browser: the window is then only shown again.
    function read(key) {
        try { return window.localStorage.getItem(key); } catch (e) { return null; }
    }
    function write(key, value) {
        try { window.localStorage.setItem(key, value); } catch (e) { /* see read */ }
    }

    function getJSON(url) {
        return window.apiFetch(url, { credentials: 'same-origin' }).then(function (resp) {
            if (!resp.ok) { throw new Error(url + ': ' + resp.status); }
            return resp.json();
        });
    }

    function isActive(token) { return token.is_active && !token.revoked_at; }

    // The labels and the e-mails are typed by users: textContent never reads them as HTML.
    function fillList(list, texts) {
        list.textContent = '';
        texts.forEach(function (text) {
            var item = document.createElement('li');
            item.textContent = text;
            list.appendChild(item);
        });
    }

    function plural(n) { return n + ' active API token' + (n > 1 ? 's' : ''); }

    function show(user, tokens, accounts) {
        var modal = document.getElementById('tokenNoticeModal');
        var own = document.getElementById('tokenNoticeOwn');
        var others = document.getElementById('tokenNoticeAccounts');
        own.hidden = tokens.length === 0;
        document.getElementById('tokenNoticeCount').textContent = plural(tokens.length);
        fillList(document.getElementById('tokenNoticeLabels'), tokens.map(function (t) {
            return t.label || '(no label)';
        }));
        others.hidden = accounts.length === 0;
        fillList(document.getElementById('tokenNoticeEmails'), accounts.map(function (u) {
            return u.email + ': ' + plural(u.active_api_tokens);
        }));

        // Every way to leave the window goes through here: a button, a link, the cross or Escape.
        window.jQuery(modal).one('hide.bs.modal', function () {
            write(laterKey(user), signIn(user));
            if (document.getElementById('tokenNoticeNever').checked) {
                write(neverKey(user), '1');
            }
        });
        window.jQuery(modal).find('a').on('click', function () {
            window.jQuery(modal).modal('hide');
        });
        window.jQuery(modal).modal('show');
    }

    function start() {
        var user = window.currentUser;
        // No window in the page: templates replaced through web_ui.ui_dir.
        if (!user || !user.id || !document.getElementById('tokenNoticeModal')) { return Promise.resolve(); }
        if (read(neverKey(user)) || read(laterKey(user)) === signIn(user)) { return Promise.resolve(); }
        return Promise.all([
            getJSON('/api/v1/users/' + encodeURIComponent(user.id) + '/tokens'),
            user.role === 'admin' ? getJSON('/api/v1/users') : []
        ]).then(function (answers) {
            var tokens = (answers[0] || []).filter(isActive);
            var accounts = (answers[1] || []).filter(function (u) {
                return u.id !== user.id && u.is_active && u.active_api_tokens > 0;
            });
            if (tokens.length || accounts.length) { show(user, tokens, accounts); }
        })['catch'](function () { /* only a notice: the next page tries again */ });
    }

    // user_session.js sends userReady once window.currentUser is known.
    window.addEventListener('userReady', start);

    if (window.__ENABLE_TEST_HOOKS__) {
        window.__test = window.__test || {};
        window.__test.tokenNotice = { start: start };
    }
})();
