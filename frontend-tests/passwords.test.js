'use strict';
// The password forms: one's own password on the profile page, and the rules on the page
// "Authentication" (#74).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { readWeb, createWindow, installJQuery, evalScript } = require('./harness');

async function load(template, script, answers, url) {
    const page = fs.readFileSync(path.join(__dirname, '..', 'internal', 'assets', 'templates', template), 'utf8');
    const dom = createWindow({ url: url || 'https://example.com/web', body: page.replace(/<script.*?<\/script>/gs, '').replace(/{{.*?}}/g, '') });
    const win = dom.window;
    const sent = [];
    installJQuery(dom);
    win.$.get = (url, done) => {
        const d = win.$.Deferred();
        if (url in answers) { d.resolve(answers[url]); } else { d.reject({ status: 500 }); }
        return done ? d.done(done) : d;
    };
    win.$.ajax = (opts) => { const d = win.$.Deferred(); sent.push({ opts, d }); return d; };
    evalScript(dom, readWeb(script));
    await new Promise((r) => setTimeout(r, 20));
    return { $: win.$, sent };
}

const me = (source) => ({ '/api/v1/my': { source, password_rules: ['at least 12 characters', 'a digit'] } });
const shown = (p) => p.$('#ownPasswordCard').css('display') !== 'none';

test('a local account sees the form with its rules, a SAML account does not', async () => {
    const local = await load('profile.tmpl', 'own_password.js', me('local'));
    assert.equal(shown(local), true);
    assert.equal(local.$('#ownPasswordRules').text(), 'It needs: at least 12 characters; a digit.');
    assert.equal(shown(await load('profile.tmpl', 'own_password.js', me('saml'))), false);
});

test('the change is sent once the two new passwords are the same', async () => {
    const p = await load('profile.tmpl', 'own_password.js', me('local'));
    p.$('#currentPassword').val('old');
    p.$('#ownNewPassword').val('a new long one');
    p.$('#ownConfirmPassword').val('another');
    p.$('#ownPasswordForm').trigger('submit');
    assert.equal(p.sent.length, 0);
    assert.match(p.$('#ownPasswordMsg').text(), /different/);

    p.$('#ownConfirmPassword').val('a new long one').trigger('change');
    p.$('#ownPasswordForm').trigger('submit');
    assert.equal(p.sent[0].opts.url, '/api/v1/my/password');
    assert.deepEqual(JSON.parse(p.sent[0].opts.data), { current_password: 'old', new_password: 'a new long one' });
    p.sent[0].d.reject({ responseText: 'It needs: <b>a digit</b>' });
    assert.equal(p.$('#ownPasswordMsg').text(), 'It needs: <b>a digit</b>');
    assert.equal(p.$('#ownPasswordMsg b').length, 0);

    p.$('#ownPasswordForm').trigger('submit');
    p.sent[1].d.resolve();
    assert.equal(p.$('#ownNewPassword').val() + p.$('#currentPassword').val(), '');
    assert.ok(p.$('#ownPasswordMsg').hasClass('text-success') && !p.$('#ownPasswordMsg').hasClass('text-danger'));
});

const settings = {
    password_min_length: 14, password_require_upper: false, password_require_lower: false,
    password_require_digit: true, password_require_special: false, password_refuse_personal: true,
    password_history: 3, password_max_age_days: 0, password_change_at_first_sign_in: true,
    login_max_attempts: 5, login_max_attempts_per_address: 20, login_window_minutes: 15, api_token_max_days: 365
};

test('the rules are shown, then saved', async () => {
    const p = await load('saml_config.tmpl', 'password_policy.js', { '/api/v1/authentication/settings': settings });
    assert.equal(p.$('#password-policy-save').prop('disabled'), false);
    p.$('#password_min_length').val('16');
    p.$('#password_require_digit').prop('checked', false);
    p.$('#login_max_attempts').val('4');
    p.$('#password-policy-form').trigger('submit');
    assert.equal(p.sent[0].opts.method, 'PUT');
    assert.deepEqual(JSON.parse(p.sent[0].opts.data), { ...settings, password_min_length: 16, password_require_digit: false, login_max_attempts: 4 });
    p.sent[0].d.reject({ responseText: 'between 8 and 30' });
    assert.equal(p.$('#password-policy-status').text(), 'between 8 and 30');
});

test('the rules cannot be saved when they could not be read', async () => {
    const p = await load('saml_config.tmpl', 'password_policy.js', {});
    assert.equal(p.$('#password-policy-save').prop('disabled'), true);
    assert.match(p.$('#password-policy-status').text(), /could not be read/);
});

test('the page for a required change uses the same form, and then opens the console', async () => {
    const p = await load('password.tmpl', 'own_password.js', me('local'));
    assert.match(p.$('#ownPasswordRules').text(), /at least 12/);
    assert.equal(p.$('#ownPasswordForm').data('next'), '/web');
    p.$('#currentPassword').val('old');
    p.$('#ownNewPassword').val('a new long one');
    p.$('#ownConfirmPassword').val('a new long one');
    p.$('#ownPasswordForm').trigger('submit');
    assert.deepEqual(JSON.parse(p.sent[0].opts.data), { current_password: 'old', new_password: 'a new long one' });
    p.$('#passwordSignOut').trigger('click');
    assert.equal(p.sent[1].opts.url, '/api/v1/logout');
});

test('an administrator cannot reset their own password without the current one', async () => {
    const answers = { '/api/v1/my': { id: 7, source: 'local', password_rules: [] } };
    const page = (id) => load('user_password.tmpl', 'user_password.js', answers, 'https://example.com/web/user_password?id=' + id);
    const own = await page(7);
    assert.equal(own.$('#passwordForm').css('display'), 'none');
    assert.notEqual(own.$('#ownAccount').css('display'), 'none');
    assert.equal(own.$('#ownAccount a').attr('href'), '/web/profile');
    const other = await page(8);
    assert.notEqual(other.$('#passwordForm').css('display'), 'none');
    assert.equal(other.$('#ownAccount').css('display'), 'none');
});
