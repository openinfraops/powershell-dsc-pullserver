'use strict';
// The "Run" button of the Scheduler page: one launch at a time, and no pile of
// requests when the server is slow.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readWeb, createWindow, installJQuery, evalScript } = require('./harness');

const SYNC = 'configuration_repo_sync';

async function loadScheduler() {
    const dom = createWindow({ body: '<div id="scheduler-config-status"></div><table><tbody id="scheduler-tasks-body"></tbody></table>' });
    const win = dom.window;
    installJQuery(dom);
    win.currentUser = { role: 'admin' };
    const lists = [], posts = [];
    let tick;
    win.setInterval = function(fn) { tick = fn; return 1; };
    win.$.get = function(arg) {
        const url = arg.url || arg;
        const d = win.$.Deferred();
        if (url === '/api/v1/scheduler/tasks') { lists.push(d); } else { d.resolve({}); }
        return d;
    };
    win.$.ajax = function(opts) { const d = win.$.Deferred(); posts.push({ opts, d }); return d; };
    evalScript(dom, readWeb('scheduler_config.js'));
    for (let i = 0; i < 50 && !tick; i++) { await new Promise((r) => setTimeout(r, 5)); }
    const answer = (running, status, message, extra) => lists.pop().resolve([
        { ...extra, task_name: SYNC, display_name: 'Sync', enabled: true, running, last_status: status, last_message: message },
        { task_name: 'log_cleanup', display_name: 'Logs', enabled: true, running: false, last_status: 'success' }
    ]);
    return {
        win, lists, posts, answer, tick: () => tick(),
        button: (name) => win.$('.js-task-run[data-task="' + name + '"]'),
        status: () => win.$('#scheduler-config-status').text()
    };
}

test('the Run button is disabled from the click to the end of the task', async () => {
    const p = await loadScheduler();
    p.answer(false, 'idle');
    assert.equal(p.button(SYNC).prop('disabled'), false);

    p.tick(); // a request that leaves before the click
    p.button(SYNC).trigger('click').trigger('click');
    assert.equal(p.posts.length, 1, 'a double click launches once');
    assert.equal(p.button(SYNC).prop('disabled'), true);
    assert.equal(p.button('log_cleanup').prop('disabled'), false, 'the other tasks stay available');

    p.posts[0].d.resolve({ status: 'started' });
    p.answer(false, 'idle'); // its answer is older than the run
    assert.equal(p.button(SYNC).prop('disabled'), true);
    assert.equal(p.status(), 'Task started: ' + SYNC);

    p.tick(); p.answer(true, 'running');
    assert.equal(p.button(SYNC).prop('disabled'), true);
    p.tick(); p.answer(false, 'error', 'no MOF');
    assert.equal(p.button(SYNC).prop('disabled'), false);
    assert.equal(p.status(), 'Task failed: ' + SYNC);
});

test('a task launched elsewhere disables the button, and a refusal is shown', async () => {
    const p = await loadScheduler();
    p.answer(false, 'idle');
    p.button(SYNC).trigger('click');
    p.posts[0].d.reject({ status: 409, responseText: 'This task is already running' });
    assert.equal(p.status(), 'This task is already running');
    p.answer(true, 'running');
    assert.equal(p.button(SYNC).prop('disabled'), true);
});

test('the list is not asked again while an answer is pending', async () => {
    const p = await loadScheduler();
    assert.equal(p.lists.length, 1);
    p.tick(); p.tick(); p.tick();
    assert.equal(p.lists.length, 1);
    p.lists.pop().reject({ status: 0, statusText: 'timeout' });
    p.tick();
    assert.equal(p.lists.length, 1, 'the refresh goes on after a lost answer');
});

test('a refresh during a click does not replace the button', async () => {
    const p = await loadScheduler();
    p.answer(false, 'idle');
    const button = p.button(SYNC)[0];

    p.tick(); p.answer(false, 'idle');
    assert.equal(p.button(SYNC)[0], button, 'nothing changed: nothing is drawn');

    const mouse = (type) => button.dispatchEvent(new p.win.MouseEvent(type, { bubbles: true }));
    mouse('mousedown');
    p.tick(); p.answer(false, 'success', 'done meanwhile');
    assert.equal(p.button(SYNC)[0], button, 'the button stays while the mouse is down');
    mouse('mouseup'); mouse('click');
    assert.equal(p.posts.length, 1, 'the click counts');

    // A refused launch gives the button back.
    p.posts[0].d.reject({ status: 500, responseText: 'refused' });
    await new Promise((r) => setTimeout(r, 5));
    p.answer(false, 'success', 'done meanwhile');
    assert.equal(p.button(SYNC).prop('disabled'), false);
});

test('Stop replaces Run while the synchronisation can be stopped', async () => {
    const p = await loadScheduler();
    const stop = () => p.win.$('.js-task-stop[data-task="' + SYNC + '"]');
    p.answer(true, 'running', '', { can_stop: true });
    assert.equal(p.button(SYNC).length, 0);
    assert.equal(stop().text(), 'Stop');

    stop().trigger('click').trigger('click');
    assert.equal(p.posts.length, 1, 'a double click stops once');
    assert.equal(p.posts[0].opts.url, '/api/v1/scheduler/configuration-repo/stop');
    assert.equal(stop().prop('disabled'), true);

    p.posts[0].d.resolve({ status: 'stopping' });
    p.answer(true, 'running', '', { stopping: true });
    assert.equal(stop().text(), 'Stopping...');
    assert.equal(stop().prop('disabled'), true);

    p.tick(); p.answer(false, 'cancelled', 'Stopped by an administrator');
    assert.equal(p.status(), 'Task stopped: ' + SYNC);
    assert.equal(p.button(SYNC).prop('disabled'), false);
});

test('there is no Stop during the import, and a refused stop is shown', async () => {
    const p = await loadScheduler();
    p.answer(true, 'running', '', { can_stop: true });
    p.win.$('.js-task-stop').trigger('click');
    p.posts[0].d.reject({ status: 409, responseText: 'too late' });
    assert.equal(p.status(), 'too late');
    p.answer(true, 'running');
    assert.equal(p.win.$('.js-task-stop').length, 0);
    assert.equal(p.button(SYNC).prop('disabled'), true);
});
