'use strict';
// Tests for the quarantine switch in the DSC settings page (item 2).
//
//  1. The pure helper quarantineConfirmCount decides whether a failed PUT needs a
//     confirmation dialog (a 409 that carries `would_quarantine` > 0) and, if so,
//     the count to resend as `quarantine_confirm_count`. A non-quarantine failure
//     and a 409 with `would_quarantine` == 0 both return 0 (no dialog).
//  2. The real submit flow is driven in a jsdom window: enabling on a fleet with
//     N tagless nodes produces a 409, a confirm() prompt naming the count, and a
//     second PUT carrying `quarantine_confirm_count = N`. Enabling when nothing
//     would be quarantined (N = 0) succeeds with a single PUT and no prompt.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readWeb, createWindow, installJQuery, evalScript } = require('./harness');

// Minimal form matching the ids dsc_settings.js reads at load/submit time.
function settingsBody() {
    return [
        '<div id="dsc-settings-form">',
        '  <input type="checkbox" id="quarantine_enabled" name="quarantine_enabled">',
        '  <input type="checkbox" id="group_deployment_enabled" name="group_deployment_enabled">',
        '  <input type="checkbox" id="rollout_console_only" name="rollout_console_only">',
        '  <input type="checkbox" id="reenroll_trashed_nodes" name="reenroll_trashed_nodes">',
        '  <input type="checkbox" id="certificate_rotation_enabled">',
        '  <input type="checkbox" id="default_persistent">',
        '  <input type="number" id="certificate_renewal_days" value="30">',
        '  <select id="reregistration_mode"><option value="deny">deny</option></select>',
        '  <select id="ephemeral_reregistration_mode"><option value="approval">approval</option></select>',
        '  <select id="registration_validation_mode"><option value="strict">strict</option></select>',
        '  <input id="persistent_name_regex" value="">',
        '  <input id="non_persistent_name_regex" value="">',
        '  <select id="drift_enabled"><option value=""></option></select>',
        '  <input id="drift_detection_interval_mins" value="">',
        '  <input id="drift_transition_threshold" value="">',
        '  <input id="drift_period_hours" value="">',
        '  <input id="drift_alert_repeat_minutes" value="">',
        '  <input id="drift_max_resources_per_report" value="">',
        '  <div id="dsc-settings-status"></div>',
        '  <button type="submit" id="submit">Save</button>',
        '</div>'
    ].join('');
}

// Load the script into a bare jsdom window (jQuery + a resolving $.get stub) and
// return the guarded hook. quarantineConfirmCount is installed synchronously, so
// there is no need to wait for the $(document).ready callback.
function pureHook() {
    const dom = createWindow();
    installJQuery(dom);
    dom.window.$.get = function () {
        const d = dom.window.$.Deferred();
        d.resolve({});
        return d;
    };
    evalScript(dom, readWeb('dsc_settings.js'));
    return dom.window.__test;
}

// Load dsc_settings.js into a jsdom window with jQuery, a controllable $.ajax
// stub (returns the Deferred so the test can resolve/reject it) and a confirm
// spy. The script wraps its body in $(document).ready, so poll a few event-loop
// turns until the ready callback has run (__test.ready) and the submit handler
// is bound.
async function loadSettings({ initial, confirmFn } = {}) {
    const dom = createWindow({ body: settingsBody() });
    const win = dom.window;
    installJQuery(dom);
    win.alert = function () {};
    win.confirm = confirmFn || function () { return true; };
    const pending = [];
    win.$.ajax = function (opts) {
        const d = win.$.Deferred();
        pending.push({ opts, d });
        return d;
    };
    win.$.get = function () {
        const d = win.$.Deferred();
        d.resolve(initial || {});
        return d;
    };
    evalScript(dom, readWeb('dsc_settings.js'));

    // jQuery's $(document).ready depends on jsdom firing DOMContentLoaded, which
    // is not reliable when several JSDOM windows are created in one process.
    // Dispatch it (a no-op once jQuery has already fired ready) on each poll turn
    // so the ready callback and the submit handler always run deterministically,
    // regardless of the order in which jsdom and this dispatcher fire.
    const doc = win.document;
    const evt = new win.Event('DOMContentLoaded', { bubbles: true });
    for (let i = 0; i < 200 && !(win.__test && win.__test.ready); i++) {
        doc.dispatchEvent(evt);
        await new Promise((resolve) => setImmediate(resolve));
    }
    if (!win.__test || !win.__test.ready) {
        throw new Error('dsc_settings.js did not reach $(document).ready (__test.ready was not set).');
    }
    return { win, $: win.$, pending };
}

function enableQuarantine($) {
    $('#quarantine_enabled').prop('checked', true);
    $('#dsc-settings-form').trigger('submit');
}

test('quarantineConfirmCount: a 409 with N>0 needs a confirmation', () => {
    const hook = pureHook();
    assert.equal(hook.quarantineConfirmCount(409, { would_quarantine: 5 }), 5);
    assert.equal(hook.quarantineConfirmCount(409, { would_quarantine: 1 }), 1);
});

test('quarantineConfirmCount: no dialog when N=0 or the failure is not a quarantine 409', () => {
    const hook = pureHook();
    assert.equal(hook.quarantineConfirmCount(409, { would_quarantine: 0 }), 0);
    assert.equal(hook.quarantineConfirmCount(409, { error: 'something else' }), 0);
    assert.equal(hook.quarantineConfirmCount(200, {}), 0);
    assert.equal(hook.quarantineConfirmCount(400, { error: 'bad request' }), 0);
});

test('enabling on a fleet with N tagless nodes: 409, confirm, resend with the count', async () => {
    let confirmed = false;
    const { $, pending } = await loadSettings({
        confirmFn: function () { confirmed = true; return true; }
    });
    enableQuarantine($);
    assert.equal(pending.length, 1, 'one PUT on the first submit');
    const first = JSON.parse(pending[0].opts.data);
    assert.equal(first.quarantine_enabled, true);
    assert.equal(first.quarantine_confirm_count, undefined, 'first PUT carries no confirm count');

    // Server refuses: N = 5 tagless nodes would be quarantined.
    pending[0].d.reject({ status: 409, responseJSON: { error: 'blocked', would_quarantine: 5 } });

    assert.equal(confirmed, true, 'a confirmation prompt was shown');
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(pending.length, 2, 'a second PUT is sent after confirmation');
    const second = JSON.parse(pending[1].opts.data);
    assert.equal(second.quarantine_confirm_count, 5, 'the resend carries the confirmed count');
});

test('enabling when nothing would be quarantined (N=0): success, no prompt', async () => {
    let confirmed = false;
    const { $, pending } = await loadSettings({
        confirmFn: function () { confirmed = true; return true; }
    });
    enableQuarantine($);
    assert.equal(pending.length, 1, 'one PUT on the first submit');
    // Server enables cleanly (no 409, nothing would be quarantined).
    pending[0].d.resolve({});
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(confirmed, false, 'no confirmation prompt when N=0');
    assert.equal(pending.length, 1, 'no second PUT when N=0');
});

test('"release from the console only" is loaded and sent back', async () => {
    const { $, pending } = await loadSettings({ initial: { rollout_console_only: true } });
    assert.equal($('#rollout_console_only').prop('checked'), true);
    $('#dsc-settings-form').trigger('submit');
    assert.equal(JSON.parse(pending[0].opts.data).rollout_console_only, true);
    $('#rollout_console_only').prop('checked', false);
    $('#dsc-settings-form').trigger('submit');
    assert.equal(JSON.parse(pending[1].opts.data).rollout_console_only, false);
});

test('"enrol again a node of the trash" is loaded and sent back', async () => {
    const { $, pending } = await loadSettings({ initial: { reenroll_trashed_nodes: true } });
    assert.equal($('#reenroll_trashed_nodes').prop('checked'), true);
    $('#dsc-settings-form').trigger('submit');
    assert.equal(JSON.parse(pending[0].opts.data).reenroll_trashed_nodes, true);
    $('#reenroll_trashed_nodes').prop('checked', false);
    $('#dsc-settings-form').trigger('submit');
    assert.equal(JSON.parse(pending[1].opts.data).reenroll_trashed_nodes, false);
});
