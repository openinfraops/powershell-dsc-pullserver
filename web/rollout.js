// Deployment rollout (deployment rings / gate) tracking screen. The overview is
// readable by any authenticated user; force/freeze/unfreeze, policy editing and
// dependency management are only shown/executed for admins (the API also refuses
// them for non-admin — defense in depth).
(function () {
    'use strict';

    const isAdmin = !!(window.currentUser && window.currentUser.role === 'admin');
    let state = { groups: [], enabled: false, selectedId: null };

    function apiUrl(path) { return path; }

    function req(method, url, body) {
        const opts = { method: method, headers: { 'Content-Type': 'application/json' } };
        if (body) { opts.body = JSON.stringify(body); }
        return fetch(url, opts).then(function (r) {
            if (!r.ok) {
                return r.text().then(function (t) { throw new Error(t || ('HTTP ' + r.status)); });
            }
            if (r.status === 204) { return null; }
            return r.json().catch(function () { return null; });
        });
    }

    function stateBadge(s) {
        const map = {
            open: 'success', closed: 'warning', frozen: 'danger',
            forced_open: 'info', manual_wait: 'secondary'
        };
        return '<span class="badge badge-' + (map[s] || 'secondary') + '">' + escapeHtml(s) + '</span>';
    }

    function escapeHtml(v) {
        return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }

    function renderMasterBadge() {
        const b = document.getElementById('rollout-master-badge');
        if (state.enabled) {
            b.className = 'badge badge-success';
            b.textContent = 'Deploy by group: ON';
        } else {
            b.className = 'badge badge-secondary';
            b.textContent = 'Deploy by group: OFF (legacy)';
        }
    }

    function renderTable() {
        const tbody = document.querySelector('#rollout-table tbody');
        if (!tbody) { return; }
        tbody.innerHTML = '';
        state.groups.forEach(function (g) {
            const tr = document.createElement('tr');
            tr.style.cursor = 'pointer';
            const gate = g.gate || {};
            const prog = g.progress || {};
            const promo = (g.policy && g.policy.promotion_mode) || 'automatic';
            tr.innerHTML =
                '<td>' + escapeHtml(g.name) + (g.orphaned ? ' <span class="badge badge-light">virtual</span>' : '') + '</td>' +
                '<td>' + stateBadge(gate.state) + '</td>' +
                '<td>' + (prog.validated || 0) + '/' + (prog.total || 0) + '</td>' +
                '<td>' + escapeHtml(promo) + '</td>' +
                '<td>' + escapeHtml(gate.blocking_reason || '') + '</td>' +
                '<td class="text-right">' +
                    (isAdmin ? '<button class="btn btn-outline-secondary btn-xs rollout-select" data-id="' + g.id + '">Details</button>' : '<span class="text-muted small">view</span>') +
                '</td>';
            tr.addEventListener('click', function () { selectGroup(g.id); });
            const selBtn = tr.querySelector('.rollout-select');
            if (selBtn) { selBtn.addEventListener('click', function (e) { e.stopPropagation(); selectGroup(g.id); }); }
            tbody.appendChild(tr);
        });
    }

    function findGroup(id) {
        for (let i = 0; i < state.groups.length; i++) {
            if (String(state.groups[i].id) === String(id)) { return state.groups[i]; }
        }
        return null;
    }

    function selectGroup(id) {
        state.selectedId = id;
        const g = findGroup(id);
        if (!g) { return; }
        const detail = document.getElementById('rollout-detail');
        detail.style.display = '';
        document.getElementById('rollout-detail-name').textContent = '(' + g.name + ')';
        renderGate(g);
        renderPolicyForm(g);
        renderDeps(g);
        renderActions(g);
        loadEvents(id);
    }

    function renderGate(g) {
        const gate = g.gate || {};
        const dl = document.getElementById('rollout-detail-gate');
        dl.innerHTML =
            '<dt>State</dt><dd>' + stateBadge(gate.state) + ' <span class="text-muted small">' + escapeHtml(gate.version || '') + '</span></dd>' +
            '<dt>Members</dt><dd>' + (gate.applied_members || 0) + ' applied / ' + (gate.validated_members || 0) + ' validated / ' + (gate.total_members || 0) + ' total</dd>' +
            '<dt>Percent</dt><dd>' + (gate.percent == null ? '-' : (gate.percent + '%')) + '</dd>' +
            '<dt>Blocking</dt><dd>' + escapeHtml(gate.blocking_reason || 'none') + '</dd>' +
            '<dt>Forced</dt><dd>' + (gate.forced_by ? escapeHtml(gate.forced_by) + ' (' + escapeHtml(gate.forced_reason || '') + ')' : 'no') + '</dd>';
    }

    function renderPolicyForm(g) {
        const p = g.policy || {};
        document.getElementById('rp-mode').value = p.promotion_mode || 'automatic';
        document.getElementById('rp-percent').value = p.promotion_percent != null ? p.promotion_percent : 100;
        document.getElementById('rp-tolerance').value = p.failure_tolerance_percent != null ? p.failure_tolerance_percent : 10;
        document.getElementById('rp-gate-enabled').checked = !!p.gate_enabled;
        const form = document.getElementById('rollout-policy-form');
        const note = document.getElementById('rollout-policy-note');
        if (isAdmin) { form.style.display = ''; note.textContent = ''; }
        else { form.style.display = 'none'; note.textContent = 'Policy editing requires an administrator.'; }
    }

    function renderDeps(g) {
        const ul = document.getElementById('rollout-deps');
        const deps = (g.dependencies || []).map(Number);
        ul.innerHTML = '';
        state.groups.filter(function (x) { return !x.orphaned; }).forEach(function (x) {
            const li = document.createElement('li');
            const has = deps.indexOf(Number(x.id)) !== -1;
            li.textContent = x.name;
            if (has) {
                li.innerHTML = escapeHtml(x.name) + (isAdmin ? ' <button class="btn btn-outline-danger btn-xs dep-remove" data-id="' + x.id + '">remove</button>' : '');
            }
            ul.appendChild(li);
        });
        if (ul.children.length === 0) { ul.innerHTML = '<li class="text-muted small">No upstream dependencies.</li>'; }
        ul.querySelectorAll('.dep-remove').forEach(function (btn) {
            btn.addEventListener('click', function (e) {
                e.stopPropagation();
                removeDep(g.id, Number(btn.getAttribute('data-id')));
            });
        });
        // populate add selector
        const sel = document.getElementById('rollout-deps-select');
        sel.innerHTML = '';
        state.groups.filter(function (x) { return !x.orphaned && Number(x.id) !== Number(g.id) && deps.indexOf(Number(x.id)) === -1; })
            .forEach(function (x) {
                const opt = document.createElement('option');
                opt.value = x.id; opt.textContent = x.name;
                sel.appendChild(opt);
            });
        document.getElementById('rollout-deps-add').style.display = isAdmin ? '' : 'none';
    }

    function renderActions(g) {
        const box = document.getElementById('rollout-actions');
        if (!isAdmin) { box.innerHTML = '<span class="text-muted small">Force/freeze requires an administrator.</span>'; return; }
        box.style.display = '';
        // hide the unfreeze button unless the gate is frozen
        const frozen = g.gate && (g.gate.state === 'frozen' || g.gate.frozen_manually);
        document.getElementById('rollout-unfreeze-btn').style.display = frozen ? '' : 'none';
    }

    function loadEvents(id) {
        req('GET', '/api/v1/rollout/gates/' + id + '/events?limit=50').then(function (events) {
            const tbody = document.querySelector('#rollout-events tbody');
            tbody.innerHTML = '';
            (events || []).forEach(function (e) {
                const tr = document.createElement('tr');
                tr.innerHTML = '<td>' + escapeHtml(e.action) + '</td><td>' + escapeHtml(e.version || '') + '</td><td>' + (e.percent || 0) + '</td><td>' + escapeHtml(e.actor || '') + '</td><td>' + escapeHtml(e.reason || '') + '</td><td>' + escapeHtml(e.created_at || '') + '</td>';
                tbody.appendChild(tr);
            });
        }).catch(function (err) { console.error('load events', err); });
    }

    function load() {
        req('GET', apiUrl('/api/v1/rollout')).then(function (data) {
            state.groups = (data.groups || []).sort(function (a, b) { return (a.id === 0 ? 1 : 0) - (b.id === 0 ? 1 : 0) || (a.id - b.id); });
            state.enabled = !!data.enabled;
            renderMasterBadge();
            renderTable();
            if (state.selectedId != null) { const g = findGroup(state.selectedId); if (g) { selectGroup(state.selectedId); } }
            else {
                // auto-select first non-orphan ring for convenience
                const first = state.groups.find(function (x) { return !x.orphaned; });
                if (first) { selectGroup(first.id); }
            }
        }).catch(function (err) {
            console.error('load rollout', err);
        });
    }

    function doAction(url, reason, okMsg) {
        if (!isAdmin) { alert('Admin only'); return; }
        if (!reason) { alert('A justification is required.'); return; }
        req('POST', url, { reason: reason }).then(function () { load(); }).catch(function (err) { alert(err.message); });
    }

    function bindButtons() {
        document.getElementById('rollout-refresh').addEventListener('click', load);
        document.getElementById('rollout-detail-close').addEventListener('click', function () {
            document.getElementById('rollout-detail').style.display = 'none';
            state.selectedId = null;
        });
        if (!isAdmin) { return; }
        document.getElementById('rollout-force-btn').addEventListener('click', function () {
            doAction('/api/v1/rollout/gates/' + state.selectedId + '/force', document.getElementById('rollout-action-reason').value, 'forced');
        });
        document.getElementById('rollout-freeze-btn').addEventListener('click', function () {
            doAction('/api/v1/rollout/gates/' + state.selectedId + '/freeze', document.getElementById('rollout-action-reason').value, 'frozen');
        });
        document.getElementById('rollout-unfreeze-btn').addEventListener('click', function () {
            doAction('/api/v1/rollout/gates/' + state.selectedId + '/unfreeze', document.getElementById('rollout-action-reason').value, 'unfrozen');
        });
        document.getElementById('rp-save').addEventListener('click', function () {
            const g = findGroup(state.selectedId);
            if (!g) { return; }
            const reason = document.getElementById('rp-reason').value;
            if (!reason) { alert('A justification is required.'); return; }
            const body = {
                promotion_mode: document.getElementById('rp-mode').value,
                promotion_percent: parseFloat(document.getElementById('rp-percent').value),
                failure_tolerance_percent: parseFloat(document.getElementById('rp-tolerance').value),
                gate_enabled: document.getElementById('rp-gate-enabled').checked
            };
            req('PUT', '/api/v1/rollout/groups/' + state.selectedId + '/policy', body).then(function () { load(); }).catch(function (err) { alert(err.message); });
        });
        document.getElementById('rollout-deps-add-btn').addEventListener('click', function () {
            const sel = document.getElementById('rollout-deps-select');
            if (!sel.value) { return; }
            req('POST', '/api/v1/rollout/groups/' + state.selectedId + '/dependencies', { depends_on_group_id: Number(sel.value) })
                .then(function () { load(); }).catch(function (err) { alert(err.message); });
        });
    }

    function removeDep(groupId, depId) {
        req('DELETE', '/api/v1/rollout/groups/' + groupId + '/dependencies/' + depId).then(function () { load(); }).catch(function (err) { alert(err.message); });
    }

    document.addEventListener('DOMContentLoaded', function () {
        bindButtons();
        load();
    });
})();
