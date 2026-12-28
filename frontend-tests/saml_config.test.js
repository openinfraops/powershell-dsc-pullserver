'use strict';
// The metadata mode of the SAML page: the right field is shown, and the mode is saved.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readWeb, createWindow, installJQuery, evalScript } = require('./harness');

const BODY = `<form id="saml-config-form">
  <input type="checkbox" name="enabled"><input name="entity_id"><input name="sp_cert_file"><input name="sp_key_file">
  <div class="saml-fields"><select name="idp_metadata_mode"><option value="hybrid"></option><option value="online"></option><option value="offline"></option></select></div>
  <div class="saml-fields saml-metadata-url"><input name="idp_metadata_url"></div>
  <div class="saml-fields saml-metadata-file"><input name="idp_metadata_file"></div>
</form><span id="saml-config-status"></span>`;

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
        $, sent,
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
