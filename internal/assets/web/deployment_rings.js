// Shared behaviour for the "Deployment rings" screen (Groups management +
// Rollout tabs): manages the administrator-only "New group" modal. The active
// tab is rendered server-side from the route (see rings_header.tmpl), so the
// client only needs to reveal the create button and submit the modal.
//
// The admin role is populated asynchronously by user_session.js (a fetch of
// /api/v1/my, which sets window.currentUser and dispatches 'userReady'), so we
// must not snapshot isAdmin at script load.
(function () {
    'use strict';

    var isAdmin = false;

    function msg(text) {
        var el = document.getElementById('ring-group-msg');
        if (el) { el.textContent = text || ''; }
    }

    function openCreateModal() {
        var modal = document.getElementById('ring-group-modal');
        if (!modal) { return; }
        msg('');
        if (window.jQuery && window.jQuery.fn.modal) { window.jQuery(modal).modal('show'); }
    }

    function closeCreateModal() {
        var modal = document.getElementById('ring-group-modal');
        if (!modal) { return; }
        if (window.jQuery && window.jQuery.fn.modal) { window.jQuery(modal).modal('hide'); }
    }

    function submitCreate() {
        if (!isAdmin) { alert('Only an administrator can create a group.'); return; }
        var name = (document.getElementById('ring-group-name').value || '').trim();
        var position = parseInt(document.getElementById('ring-group-position').value || '0', 10);
        var description = (document.getElementById('ring-group-description').value || '').trim();
        if (!name) { msg('Name is required.'); return; }
        var btn = document.getElementById('ring-group-save');
        if (btn) { btn.disabled = true; }
        window.apiFetch('/api/v1/groups', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: name, position: position, description: description })
        }).then(function (resp) {
            if (!resp.ok) {
                return resp.text().then(function (t) { throw new Error(t || ('HTTP ' + resp.status)); });
            }
            return resp.json();
        }).then(function () {
            closeCreateModal();
            // Reload the current tab so the new ring appears in the groups table
            // (Groups management) or in the rollout data (Rollout tab).
            window.location.reload();
        }).catch(function (err) {
            msg(err.message || 'Failed to create group.');
        }).finally(function () {
            if (btn) { btn.disabled = false; }
        });
    }

    function bind() {
        var create = document.getElementById('ring-group-create');
        if (create) { create.addEventListener('click', openCreateModal); }
        var save = document.getElementById('ring-group-save');
        if (save) { save.addEventListener('click', submitCreate); }
    }

    // Re-evaluate the admin role once the current user is available. The create
    // button is rendered hidden and revealed here for admins only; the API also
    // refuses the POST for a non-admin (defense in depth).
    window.addEventListener('userReady', function () {
        isAdmin = !!(window.currentUser && window.currentUser.role === 'admin');
        var create = document.getElementById('ring-group-create');
        if (create) { create.style.display = isAdmin ? '' : 'none'; }
    });

    document.addEventListener('DOMContentLoaded', bind);

    // Test hook (node --test + jsdom): exposes the group-creation submit logic
    // and an admin setter so the suite can assert on the request body / validation
    // without driving the Bootstrap modal. Guarded by a flag production never sets.
    if (window.__ENABLE_TEST_HOOKS__) {
        window.__test = window.__test || {};
        window.__test.submitCreate = submitCreate;
        window.__test.setAdmin = function (v) { isAdmin = !!v; };
        window.__test.msg = msg;
    }
})();
