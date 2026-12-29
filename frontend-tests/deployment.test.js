'use strict';
// Target, Served and Applied on the page of a node, with the commit of each MOF (#117).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createWindow, readWeb, evalScript } = require('./harness');

function details(d) {
    const dom = createWindow();
    evalScript(dom, readWeb('deployment.js'));
    dom.window.document.body.innerHTML = dom.window.Deployment.details(Object.assign({ status: 'pending' }, d));
    return dom.window.document;
}

test('the commit is shown next to the checksum when it is known', () => {
    const doc = details({
        target_checksum: 'AAAAAAAA11', target_date: '2026-12-28 10:00:00', target_commit: '0123456789abcdef',
        served_checksum: 'BBBBBBBB22', applied_checksum: 'CCCCCCCC33',
        applied_commit: '<img src=x id=injected>',
    });
    const rows = Array.from(doc.querySelectorAll('tr')).map((tr) => tr.textContent);
    assert.equal(rows[0], 'TargetAAAAAAAA commit 0123456 2026-12-28 10:00:00 UTC');
    assert.equal(rows[1], 'ServedBBBBBBBB');
    assert.equal(doc.querySelector('code[title="0123456789abcdef"]').textContent, '0123456');
    assert.equal(doc.getElementById('injected'), null);
});
