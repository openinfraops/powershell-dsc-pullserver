'use strict';
// Shared jsdom harness for the front-end tests. This lives OUTSIDE the embedded
// web asset tree (internal/assets/web) so it is never compiled into the binary
// and never ships in a release artifact. It loads the real browser scripts into a
// jsdom window with a test-only hook flag enabled, and returns the guarded
// window.__test hooks for assertion.
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM, VirtualConsole } = require('jsdom');
const { after } = require('node:test');

// Close every window at the end of the file: a page timer (setInterval) would
// otherwise keep the test process alive for ever.
const openWindows = [];
after(() => { openWindows.forEach((w) => w.close()); });

const WEB_DIR = path.join(__dirname, '..', 'internal', 'assets', 'web');

function readWeb(rel) {
    return fs.readFileSync(path.join(WEB_DIR, rel), 'utf8');
}

function jquerySource() {
    return readWeb(path.join('vendor', 'jquery', 'jquery-3.6.0.min.js'));
}

// quietConsole forwards page console output but swallows jsdom's own resource-load
// errors (e.g. an XHR to a dev URL that is unreachable in the test sandbox), so
// they do not pollute the test output.
function quietConsole() {
    const vc = new VirtualConsole();
    vc.on('error', () => {});
    vc.on('jsdomError', () => {});
    return vc;
}

// createWindow builds a jsdom window with the test hook flag enabled and the
// given body markup. url defaults to a plain origin so window.location.pathname
// is defined for scripts that inspect it.
function createWindow({ url, body } = {}) {
    const html = '<!doctype html><html><head><meta charset="utf-8"></head><body>' +
        (body || '') + '</body></html>';
    const dom = new JSDOM(html, {
        url: url || 'http://localhost/',
        runScripts: 'dangerously',
        pretendToBeVisual: true,
        virtualConsole: quietConsole(),
    });
    dom.window.__ENABLE_TEST_HOOKS__ = true;
    openWindows.push(dom.window);
    return dom;
}

// installJQuery evaluates the vendored jQuery into the window and returns it.
function installJQuery(dom) {
    dom.window.eval(jquerySource());
    return dom.window.jQuery;
}

// evalScript evaluates a browser script (hooks already enabled) in the window.
function evalScript(dom, src) {
    dom.window.eval(src);
    return dom.window;
}

// loadNodes loads the full nodes.js into a jsdom window with jQuery, stubbing the
// DataTables and Bootstrap-modal plugins that nodes.js touches at load time. It
// returns the exposed pre-enrollment tag-editor hook. It is async because
// nodes.js wraps its body in $(document).ready(...), which jsdom fires once the
// document reaches 'complete' (a tick after the script is evaluated).
async function loadNodes(dom) {
    const win = dom.window;
    installJQuery(dom);
    // Stubs for the plugins nodes.js uses at load time (DataTables init) and in
    // handlers (modal). nodes.js is otherwise driven through pure hooks.
    win.$.fn.DataTable = function () {
        return {
            ajax: { reload: function () {} },
            columns: function () { return { adjust: function () {} }; }
        };
    };
    win.$.fn.modal = function () {};
    win.alert = function () {};
    win.confirm = function () { return true; };
    win.fetch = function () { return Promise.resolve({ ok: true, json: function () { return Promise.resolve({}); } }); };

    evalScript(dom, readWeb('nodes.js'));

    // Let jsdom reach document.readyState 'complete' so the $(document).ready
    // callback runs and installs the guarded hook. Poll a few event-loop turns so
    // the transition is not timing-dependent.
    for (let i = 0; i < 100 && !(win.__test && win.__test.preenroll); i++) {
        await new Promise((resolve) => setImmediate(resolve));
    }
    if (!win.__test || !win.__test.preenroll) {
        throw new Error('nodes.js test hook (window.__test.preenroll) was not installed; the $(document).ready callback did not run.');
    }
    return win.__test.preenroll;
}

// loadScript evaluates a single browser script (an IIFE) and returns window.__test.
function loadScript(dom, file) {
    evalScript(dom, readWeb(file));
    if (!dom.window.__test) {
        throw new Error(file + ' did not install a window.__test hook.');
    }
    return dom.window.__test;
}

module.exports = {
    WEB_DIR,
    readWeb,
    jquerySource,
    createWindow,
    installJQuery,
    evalScript,
    loadNodes,
    loadScript,
};
