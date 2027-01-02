// web/token_notice.js
// The end of the API tokens (#75): what the pages need to show it, and a window after the
// sign-in when a token ends soon. Its owner sees it, and the administrators see the tokens of
// every account, because nobody signs in with a service account.
//
// The choices stay in the browser. "Remind me later" (or closing the window) lasts until the
// next sign-in. "Do not show again" lasts until another token is concerned, or until one of
// them becomes urgent.
(function () {
    'use strict';

    var DAY = 24 * 3600 * 1000;

    // delays tells how long before its end a token is announced, a first time then as urgent:
    // 30 and 7 days, or a third and a tenth of a shorter lifetime. The server has the same rule
    // (apiTokenDelays).
    function delays(token) {
        var lifetime = Date.parse(token.expires_at) - Date.parse(token.created_at || '');
        if (isNaN(lifetime)) { lifetime = Infinity; }
        return { soon: Math.min(30 * DAY, lifetime / 3), urgent: Math.min(7 * DAY, lifetime / 10) };
    }

    // state describes the end of a token. Without a readable date, it counts as expired, as
    // on the server.
    function state(token) {
        var end = Date.parse(token.expires_at || '');
        if (isNaN(end) || end <= Date.now()) {
            var used = Date.parse(token.last_used_at || '');
            return { expired: true, stillUsed: used >= end && Date.now() - used < DAY, warn: true, text: 'Expired' };
        }
        var left = end - Date.now();
        var days = Math.floor(left / DAY);
        var limits = delays(token);
        return {
            expired: false, stillUsed: false, days: days,
            warn: left < limits.soon, urgent: left < limits.urgent,
            text: days < 1 ? 'Less than a day left' : days + ' day' + (days > 1 ? 's' : '') + ' left'
        };
    }

    // day and minute show a date of the server, in UTC.
    function day(value) { return value ? String(value).slice(0, 10) : ''; }
    function minute(value) { return value ? String(value).slice(0, 16).replace('T', ' ') : 'Never'; }

    // cell is the HTML of the end of a token in a table. It only holds a date and our words.
    function cell(token) {
        var s = state(token);
        var date = day(token.expires_at).replace(/[^0-9-]/g, '');
        if (!s.warn) { return date; }
        return date + ' <span class="badge badge-' + (s.expired || s.urgent ? 'danger' : 'warning') + '">' + s.text + '</span>';
    }

    window.apiTokenDates = { state: state, cell: cell, day: day, minute: minute };

    function neverKey(user) { return 'tokenEndNotice.never.' + user.id; }
    function laterKey(user) { return 'tokenEndNotice.later.' + user.id; }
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

    // An expired token that nothing uses any more needs no action.
    function toReplace(token) {
        if (token.is_active === false || token.revoked_at) { return false; }
        var s = state(token);
        return s.expired ? s.stillUsed : s.warn;
    }

    function step(token) {
        var s = state(token);
        return token.id + (s.expired ? 'x' : s.urgent ? 'u' : 'w');
    }

    // known tells whether the user already hid each of these tokens, at the same step.
    function known(user, tokens) {
        var hidden = (read(neverKey(user)) || '').split(',');
        return tokens.every(function (t) { return hidden.indexOf(step(t)) >= 0; });
    }

    function describe(token) {
        var s = state(token);
        var end = s.expired ? 'expired on ' + day(token.expires_at) + ', still used' : 'ends on ' + day(token.expires_at);
        return (token.label || '(no label)') + (token.owner ? ', ' + token.owner : '') + ': ' + end;
    }

    // The labels and the e-mails are typed by users: textContent never reads them as HTML.
    function fillList(list, tokens) {
        list.textContent = '';
        tokens.forEach(function (token) {
            var item = document.createElement('li');
            item.textContent = describe(token);
            list.appendChild(item);
        });
    }

    function show(user, own, others) {
        var modal = document.getElementById('tokenNoticeModal');
        document.getElementById('tokenNoticeOwn').hidden = own.length === 0;
        fillList(document.getElementById('tokenNoticeLabels'), own);
        document.getElementById('tokenNoticeAccounts').hidden = others.length === 0;
        fillList(document.getElementById('tokenNoticeOthers'), others);

        // Every way to leave the window goes through here: a button, a link, the cross or Escape.
        window.jQuery(modal).one('hide.bs.modal', function () {
            write(laterKey(user), signIn(user));
            if (document.getElementById('tokenNoticeNever').checked) {
                write(neverKey(user), own.concat(others).map(step).join(','));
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
        if (read(laterKey(user)) === signIn(user)) { return Promise.resolve(); }
        return Promise.all([
            getJSON('/api/v1/users/' + encodeURIComponent(user.id) + '/tokens'),
            user.role === 'admin' ? getJSON('/api/v1/tokens') : []
        ]).then(function (answers) {
            var own = (answers[0] || []).filter(toReplace);
            var others = (answers[1] || []).filter(function (t) { return t.user_id !== user.id && toReplace(t); });
            var all = own.concat(others);
            if (all.length && !known(user, all)) { show(user, own, others); }
        })['catch'](function () { /* only a notice: the next page tries again */ });
    }

    // user_session.js sends userReady once window.currentUser is known.
    window.addEventListener('userReady', start);

    if (window.__ENABLE_TEST_HOOKS__) {
        window.__test = window.__test || {};
        window.__test.tokenNotice = { start: start };
    }
})();
