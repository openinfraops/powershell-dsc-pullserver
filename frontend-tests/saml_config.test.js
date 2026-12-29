'use strict';
// The metadata mode of the SAML page: the right field is shown, and the mode is saved.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { readWeb, createWindow, installJQuery, evalScript } = require('./harness');

// The form of the real page, without the directives of the template.
const page = fs.readFileSync(path.join(__dirname, '..', 'internal', 'assets', 'templates', 'saml_config.tmpl'), 'utf8');
const BODY = page.slice(page.indexOf('<form id="saml-config-form"'), page.lastIndexOf('</form>') + 7).replace(/{{.*?}}/g, '')
    + (page.lastIndexOf('</form>') > page.indexOf('id="saml-config-status"') ? '' : '<span id="saml-config-status"></span>');

function load(cfg) {
    const dom = createWindow({ body: BODY });
    const win = dom.window;
    const sent = [];
    installJQuery(dom);
    const done = new Promise((resolve) => win.$(resolve));
    win.$.get = (url) => win.$.Deferred().resolve(url === '/api/v1/saml/config' ? cfg : {});
    win.$.ajax = (opts) => { const d = win.$.Deferred(); sent.push({ opts, d }); return d; };
    evalScript(dom, readWeb('saml_config.js'));
    const $ = win.$;
    return done.then(() => new Promise((r) => setTimeout(r, 20))).then(() => ({
        $, win, sent,
        mode: () => $('[name=idp_metadata_mode]').val(),
        shown: () => ['url', 'file'].filter((f) => $('.saml-metadata-' + f).css('display') !== 'none').join()
    }));
}

test('the mode chosen by the server is shown when there is no setting', async () => {
    let p = await load({ enabled: true, idp_metadata_url: 'https://idp/metadata' });
    assert.deepEqual([p.mode(), p.shown()], ['hybrid', 'url']);
    p = await load({ enabled: true, idp_metadata_file: 'idp.xml' });
    assert.deepEqual([p.mode(), p.shown()], ['offline', 'file']);
    p = await load({ enabled: true, idp_metadata_mode: 'online', idp_metadata_file: 'idp.xml' });
    assert.deepEqual([p.mode(), p.shown()], ['online', 'url']);
});

test('the mode is saved, and a refusal gives its reason', async () => {
    const p = await load({ enabled: true, idp_metadata_url: 'https://idp/metadata' });
    p.$('[name=idp_metadata_mode]').val('offline').trigger('change');
    assert.equal(p.shown(), 'file');
    p.$('#saml-config-form').trigger('submit');
    assert.equal(JSON.parse(p.sent[0].opts.data).idp_metadata_mode, 'offline');
    p.sent[0].d.reject({ responseJSON: { error: 'the file is <b>required</b>' } });
    assert.equal(p.$('#saml-config-status').text(), 'Update failed: the file is <b>required</b>');
});

test('an uploaded certificate is used after a save, and can be removed', async () => {
    const p = await load({ enabled: true, idp_metadata_url: 'https://idp/metadata' });
    const saved = () => {
        p.$('#saml-config-form').trigger('submit');
        const d = JSON.parse(p.sent.pop().opts.data);
        return [d.sp_key_file, d.sp_cert_file];
    };
    assert.deepEqual(saved(), ['', '']);
    assert.equal(p.$('#sp-cert-state').text(), 'no certificate');

    const file = (id, name) => Object.defineProperty(p.$(id)[0], 'files', { value: [new p.win.File(['x'], name)] });
    file('#sp_key_upload', 'my.key');
    file('#sp_cert_upload', 'my.crt');
    p.$('#upload-sp-keycert').trigger('click');
    p.sent.pop().opts.success();
    assert.deepEqual(saved(), ['sp.key', 'sp.crt.pem']);
    assert.match(p.$('#sp-upload-status').text(), /Save the page/);

    p.$('#remove-sp-keycert').trigger('click');
    assert.deepEqual(saved(), ['', '']);
});
