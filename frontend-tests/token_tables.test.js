'use strict';
// The API tokens on the profile page and on the page "Users" (#75), with the real markup and
// the vendored DataTables.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createWindow, installJQuery, readWeb, evalScript, WEB_DIR } = require('./harness');

const DAY = 24 * 3600 * 1000;
const inDays = (n) => new Date(Date.now() + n * DAY + 3600 * 1000).toISOString();
const DATATABLES = fs.readdirSync(path.join(WEB_DIR, 'vendor', 'datatables')).filter((f) => /^jquery\.dataTables.*\.js$/.test(f))[0];

function page(template, script, answers) {
    const tmpl = fs.readFileSync(path.join(WEB_DIR, '..', 'templates', template), 'utf8').replace(/{{.*?}}/g, '').replace(/<script.*<\/script>/g, '');
    const dom = createWindow({ url: 'https://example.com/web', body: tmpl });
    const win = dom.window;
    const $ = installJQuery(dom);
    evalScript(dom, readWeb('vendor/datatables/' + DATATABLES));
    evalScript(dom, readWeb('token_notice.js'));
    const sent = [];
    $.fn.modal = function () { return this; };
    win.confirm = () => true;
    $.ajax = function (options) {
        sent.push(options);
        const answer = answers[(options.method || options.type || 'GET').toUpperCase() + ' ' + options.url];
        const d = $.Deferred();
        if (answer && answer.status) { d.reject(answer); } else { d.resolve(answer); }
        d.done((a) => options.success && options.success(a, 'success', {}));
        d.fail((x) => options.error && options.error(x));
        return Object.assign(d.promise(), { abort() {}, readyState: 4 });
    };
    $.get = (url, success) => $.ajax({ url, success });
    evalScript(dom, readWeb(script));
    return new Promise((resolve) => win.setTimeout(() => resolve({ win, $, sent }), 30));
}

// Array.from: an array of the page is not equal to an array of the test.
const cells = ($, selector) => Array.from($(selector).toArray(), (tr) => Array.from($(tr).children().toArray(), (td) => $(td).text().trim()));

test('the profile shows the end and the last use, and asks for a lifetime', async () => {
    const soon = inDays(5);
    const answers = {
        'GET /api/v1/my': { id: 7, email: 'a@x', first_name: 'A', last_name: 'B', api_token_max_days: 90 },
        'GET /api/v1/users/7/tokens': [
            { id: 1, label: '<b id=injected>x</b>', is_active: true, created_at: '2026-01-01', expires_at: soon, last_used_at: '2026-12-31T10:20:30Z' },
            { id: 2, label: 'unused', is_active: true, created_at: '2026-01-01', expires_at: inDays(60), last_used_at: null },
        ],
        'POST /api/v1/users/7/tokens': { token: 'secret', expires_at: soon },
    };
    const { $, sent, win } = await page('profile.tmpl', 'profile.js', answers);
    const rows = cells($, '#apiTokensTable tbody tr');
    assert.deepEqual(rows[0].slice(3, 5), [soon.slice(0, 10) + ' 5 days left', '2026-12-31 10:20']);
    assert.deepEqual(rows[1].slice(3, 5), [inDays(60).slice(0, 10), 'Never']);
    assert.equal($('#injected').length, 0);
    assert.notEqual($('#tokensToReplace').css('display'), 'none');

    assert.equal($('#tokenDays').val(), '90');
    assert.equal($('#tokenDays').attr('max'), '90');
    $('#tokenLabel').val('new');
    $('#tokenDays').val('30');
    $('#createTokenForm').trigger('submit');
    const post = sent.find((o) => o.method === 'POST');
    assert.deepEqual(JSON.parse(post.data), { label: 'new', expires_in_days: 30 });
    assert.match($('#copyTokenFeedback').text(), new RegExp(soon.slice(0, 10)));

    answers['POST /api/v1/users/7/tokens'] = { status: 400, responseText: 'expires_in_days must be between 1 and 90' };
    $('#createTokenForm').trigger('submit');
    assert.match($('#createTokenError').text(), /between 1 and 90/);
    answers['POST /api/v1/users/7/tokens'] = { status: 409, responseText: 'too many active API tokens' };
    $('#createTokenForm').trigger('submit');
    assert.match($('#createTokenError').text(), /too many active/);
    win.close();
});

test('the administrators see the tokens of every account, the first to end first', async () => {
    const { $, sent, win } = await page('users.tmpl', 'all_tokens.js', {
        'GET /api/v1/tokens': [
            { id: 5, user_id: 3, owner: 'far@x', label: 'far', expires_at: inDays(90), last_used_at: null },
            { id: 4, user_id: 2, owner: '<b id=injected>x</b>', label: '<b id=injected2>late</b>', expires_at: inDays(-3), last_used_at: inDays(-0.1) },
        ],
    });
    const rows = cells($, '#all-tokens-table tbody tr');
    assert.deepEqual(rows.map((r) => r[1]), ['<b id=injected2>late</b>', 'far']);
    assert.match(rows[0][2], /Expired$/);
    assert.equal($('#injected, #injected2').length, 0);
    $('#all-tokens-table .revoke-token').first().trigger('click');
    assert.equal(sent.find((o) => o.method === 'POST').url, '/api/v1/users/2/tokens/4/revoke');
    win.close();
});
