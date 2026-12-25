'use strict';
// Tests for the pre-enrollment tag editor in internal/assets/web/nodes.js.
// It holds the tag list and the "overlap confirmed" flag (SEC2/F31), so the
// suite drives the pure state functions exposed by the guarded test hook and
// asserts the add / remove / 409-overlap behaviour.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createWindow, loadNodes } = require('./harness');

function freshEditor() {
    return loadNodes(createWindow());
}

function tagsOf(hook) {
    // jsdom-realm objects have a different prototype, so compare the serialised
    // JSON rather than deepStrictEqual on the cross-realm objects.
    return JSON.stringify(hook.getTags());
}

test('addTag appends a tag and resets the overlap flag', async () => {
    const hook = await freshEditor();
    hook.setConfirmOverlap(true); // simulate a previous confirmed overlap
    const added = hook.addTag('Env', 'prod');
    assert.equal(added, true);
    assert.equal(tagsOf(hook), JSON.stringify([{ key: 'Env', value: 'prod' }]));
    assert.equal(hook.getConfirmOverlap(), false, 'adding a tag must reset the confirmed-overlap flag');
});

test('addTag ignores a tag with a blank key or value', async () => {
    const hook = await freshEditor();
    assert.equal(hook.addTag('', 'v'), false);
    assert.equal(hook.addTag('k', ''), false);
    assert.equal(hook.addTag('  ', 'v'), false, 'whitespace-only key is blank');
    assert.equal(hook.addTag('k', '  '), false, 'whitespace-only value is blank');
    assert.equal(tagsOf(hook), '[]');
});

test('removeTagAt removes the tag and resets the overlap flag', async () => {
    const hook = await freshEditor();
    hook.addTag('Env', 'prod');
    hook.addTag('Tier', 'web');
    hook.setConfirmOverlap(true);
    const removed = hook.removeTagAt(0);
    assert.equal(removed, true);
    assert.equal(tagsOf(hook), JSON.stringify([{ key: 'Tier', value: 'web' }]));
    assert.equal(hook.getConfirmOverlap(), false, 'removing a tag must reset the confirmed-overlap flag');
});

test('removeTagAt ignores an out-of-range index', async () => {
    const hook = await freshEditor();
    hook.addTag('Env', 'prod');
    assert.equal(hook.removeTagAt(-1), false);
    assert.equal(hook.removeTagAt(5), false);
    assert.equal(tagsOf(hook), JSON.stringify([{ key: 'Env', value: 'prod' }]));
});

test('defect: changing tags after a 409 clears the stale confirmation', async () => {
    // Regression for the known defect: after a first 409 (confirm_overlap:true),
    // preenrollConfirmOverlap stayed true when tags were added or removed, so a
    // NEW overlap was accepted without a new warning.
    const hook = await freshEditor();
    hook.addTag('Env', 'prod');

    // First 409 -> flag is raised.
    const msg = hook.recordOverlapWarning({ confirm_overlap: true, matched_rings: ['A', 'B'] });
    assert.ok(msg, 'a first confirm_overlap 409 must warn');
    assert.equal(hook.getConfirmOverlap(), true);

    // Adding a tag invalidates the confirmation.
    hook.addTag('Tier', 'web');
    assert.equal(hook.getConfirmOverlap(), false, 'adding a tag must clear the stale confirmation');
    // The next 409 must warn again.
    const msg2 = hook.recordOverlapWarning({ confirm_overlap: true, matched_rings: ['C'] });
    assert.ok(msg2, 'a new overlap after an edit must warn again');
    assert.equal(hook.getConfirmOverlap(), true);

    // Removing a tag also invalidates the confirmation.
    hook.removeTagAt(0);
    assert.equal(hook.getConfirmOverlap(), false, 'removing a tag must clear the stale confirmation');
    assert.ok(hook.recordOverlapWarning({ confirm_overlap: true, matched_rings: ['D'] }));
});

test('recordOverlapWarning lists the matched rings on the first 409', async () => {
    const hook = await freshEditor();
    const msg = hook.recordOverlapWarning({ confirm_overlap: true, matched_rings: ['prod', 'web'] });
    assert.match(msg, /would match more than one ring/);
    assert.match(msg, /prod, web/);
    assert.equal(hook.getConfirmOverlap(), true);
});

test('recordOverlapWarning does not re-warn for a repeated 409', async () => {
    const hook = await freshEditor();
    assert.ok(hook.recordOverlapWarning({ confirm_overlap: true }));
    // Second identical 409: flag already set, so no new warning.
    assert.equal(hook.recordOverlapWarning({ confirm_overlap: true }), null);
    assert.equal(hook.getConfirmOverlap(), true);
});

test('recordOverlapWarning ignores responses without confirm_overlap', async () => {
    const hook = await freshEditor();
    assert.equal(hook.recordOverlapWarning({}), null);
    assert.equal(hook.recordOverlapWarning(null), null);
    assert.equal(hook.recordOverlapWarning({ confirm_overlap: false }), null);
    assert.equal(hook.getConfirmOverlap(), false);
});
