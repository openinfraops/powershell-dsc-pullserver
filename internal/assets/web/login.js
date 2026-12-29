// Validates a `?next=` redirect target (item 7). The session-expired modal
// navigates to /web/login?next=<current path>; a forged value must never become
// an open redirect. Same rules as the server-side web.SafeNext: only a
// same-origin relative path under /web, no scheme, no protocol-relative `//`,
// no backslash, no `javascript:`, no path traversal. Returns the safe path (or
// the console root for an empty input) or null when the target is unsafe.
function safeNext(raw) {
    if (raw == null || raw === '') { return '/web'; }
    // Validate the decoded form, but return the original: decoding it again would
    // corrupt an encoded filter value (%26, %23...).
    var original = String(raw);
    var s = original;
    if (s.indexOf('/web') !== 0) { return null; }
    try { s = decodeURIComponent(s); } catch (e) { return null; }
    if (s.indexOf('/web') !== 0) { return null; }
    if (s.indexOf('://') !== -1) { return null; }
    if (s.indexOf('//') === 0) { return null; }
    if (s.indexOf('\\') !== -1) { return null; }
    if (s.toLowerCase().indexOf('javascript:') !== -1) { return null; }
    if (s.indexOf('..') !== -1) { return null; }
    // The prefix is a constant of ours, not the caller's text: the result can only
    // be a path of this site.
    return '/web' + original.slice('/web'.length);
}

// Test hook (node --test + jsdom): exposes the pure next-validator synchronously
// so the suite can assert the open-redirect rejection table without the
// $(document).ready callback.
if (window.__ENABLE_TEST_HOOKS__) {
    window.__test = window.__test || {};
    window.__test.safeNext = safeNext;
}

$(function() {
    function getUrlParam(name) {
        const results = new RegExp('[?&]' + name + '=([^&#]*)').exec(window.location.search);
        return results ? decodeURIComponent(results[1].replace(/\+/g, ' ')) : null;
    }
    var error = getUrlParam('error');
    if (error) {
        var msg = '';
        if (error === 'deny') {
            msg = 'Access denied: your account is not part of any group authorized to access the console. Please contact an administrator.';
        } else if (error === 'blocked') {
            msg = 'Your account is disabled. Please contact an administrator to reactivate it.';
        } else if (error === 'saml_unavailable') {
            msg = 'SAML sign-in is not available: the server has no valid metadata of the identity provider, or cannot load its own certificate. Try again in a few minutes, or sign in with a local account.';
        } else {
            msg = 'An error occurred during login. Please try again or contact an administrator.';
        }
        $('#loginError').text(msg).show();
    }
    $('#loginForm').on('submit', function(e) {
        e.preventDefault();
        $('#loginError').hide();
        $.ajax({
            url: '/api/v1/login',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({
                username: $('#username').val(),
                password: $('#password').val()
            }),
            success: function(resp) {
                // After a successful login, land back on the page the operator was
                // working on (validated; default to the console root).
                var next = safeNext(getUrlParam('next'));
                window.location.href = next || '/web';
            },
            error: function(xhr) {
                $('#loginError').text('Invalid credentials').show();
            }
        });
    });
});
