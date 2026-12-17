// Deployment rollout (deployment rings / gate) tracking screen. The overview is
// readable by any authenticated user; force/freeze/unfreeze, policy editing and
// dependency management are only shown/executed for admins (the API also refuses
// them for non-admin — defense in depth).
//
// All dynamic content is inserted via createElement/textContent (never via
// innerHTML with user data) so a group/event/policy value cannot be injected as
// markup.
(function () {
    'use strict';

    // The admin role is populated asynchronously by user_session.js (fetch of
    // /api/v1/my), which dispatches 'userReady' once window.currentUser is set.
    // We therefore must NOT snapshot isAdmin at script load: it is false at that
    // point for everyone. We re-evaluate it on 'userReady' (see below).
    let isAdmin = false;
    let state = { groups: [], enabled: false, paused: false, selectedId: null };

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

    // stateBadge returns a DOM <span> badge for a gate state (no markup string).
    function stateBadge(state) {
        const map = {
            open: 'success', closed: 'warning', frozen: 'danger',
            forced_open: 'info', manual_wait: 'secondary',
            error: 'danger', paused: 'warning'
        };
        const badge = document.createElement('span');
        badge.className = 'badge badge-' + (map[state] || 'secondary');
        badge.textContent = String(state == null ? '' : state);
        return badge;
    }

    function cell(text) {
        const td = document.createElement('td');
        td.textContent = String(text == null ? '' : text);
        return td;
    }

    // blockingCell returns a <td> for the "Blocking reason" table column. When a
    // gate is blocked (a non-empty reason) the reason is drawn as a red, framed
    // box so the operator sees it immediately; otherwise the cell is empty.
    function blockingCell(reason) {
        const td = document.createElement('td');
        if (reason) {
            td.className = 'rollout-blocking-badge';
            td.textContent = reason;
        }
        return td;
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
        renderStatusBanner();
        renderPauseButton();
    }

    // renderStatusBanner shows a global banner for the deployment state: paused
    // (global pause active) or a plain status when enabled/off. It is kept
    // separate from the per-ring gate badges so an operator sees the global
    // state even when a ring is open.
    function renderStatusBanner() {
        const banner = document.getElementById('rollout-status-banner');
        if (!banner) { return; }
        if (state.paused) {
            banner.style.display = '';
            banner.className = 'alert alert-warning mb-3';
            banner.textContent = 'Deployment is globally PAUSED. Rings are suspended until resumed; the gate state shown reflects the real (un-paused) evaluation.';
        } else if (state.enabled) {
            banner.style.display = '';
            banner.className = 'alert alert-info mb-3';
            banner.textContent = 'Deploy by group is ON. Rings are evaluated by the rollout monitor.';
        } else {
            banner.style.display = '';
            banner.className = 'alert alert-secondary mb-3';
            banner.textContent = 'Deploy by group is OFF (legacy): every node is served its configuration without gating.';
        }
    }

    // renderPauseButton labels the global Pause/Resume button for the current
    // state and hides it for non-admins.
    function renderPauseButton() {
        const btn = document.getElementById('rollout-pause-btn');
        if (!btn) { return; }
        if (!isAdmin) { btn.style.display = 'none'; return; }
        btn.style.display = '';
        if (state.enabled) {
            btn.className = state.paused
                ? 'btn btn-outline-success btn-sm mr-2'
                : 'btn btn-outline-danger btn-sm mr-2';
            btn.textContent = state.paused ? 'Resume' : 'Pause';
        } else {
            // A global pause has no visible effect when the master switch is off;
            // hide the control to avoid confusion.
            btn.style.display = 'none';
        }
    }

    function renderTable() {
        const tbody = document.querySelector('#rollout-table tbody');
        if (!tbody) { return; }
        tbody.replaceChildren();
        state.groups.forEach(function (g) {
            const tr = document.createElement('tr');
            tr.style.cursor = 'pointer';
            const gate = g.gate || {};
            const prog = g.progress || {};
            const promo = (g.policy && g.policy.promotion_mode) || 'automatic';

            const nameCell = cell(g.name);
            if (g.orphaned) {
                const virt = document.createElement('span');
                virt.className = 'badge badge-light';
                virt.textContent = 'virtual';
                nameCell.appendChild(virt);
            }
            tr.appendChild(nameCell);

            const stateCell = document.createElement('td');
            stateCell.appendChild(stateBadge(gate.state));
            tr.appendChild(stateCell);

            tr.appendChild(cell((prog.validated || 0) + '/' + (prog.total || 0)));
            tr.appendChild(cell(promo));
            tr.appendChild(blockingCell(gate.blocking_reason));

            const actionCell = document.createElement('td');
            actionCell.className = 'text-right';
            if (isAdmin) {
                const btn = document.createElement('button');
                btn.className = 'btn btn-outline-secondary btn-xs rollout-select';
                btn.setAttribute('data-id', String(g.id));
                btn.textContent = 'Details';
                btn.addEventListener('click', function (e) { e.stopPropagation(); selectGroup(g.id); });
                actionCell.appendChild(btn);
            } else {
                const span = document.createElement('span');
                span.className = 'text-muted small';
                span.textContent = 'view';
                actionCell.appendChild(span);
            }
            tr.appendChild(actionCell);

            tr.addEventListener('click', function () { selectGroup(g.id); });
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

    function renderDt(dl, label, valueNode) {
        const dt = document.createElement('dt');
        dt.textContent = label;
        dl.appendChild(dt);
        const dd = document.createElement('dd');
        if (typeof valueNode === 'string') {
            dd.textContent = valueNode;
        } else if (valueNode) {
            dd.appendChild(valueNode);
        }
        dl.appendChild(dd);
        return dd;
    }

    function renderGate(g) {
        const gate = g.gate || {};
        const dl = document.getElementById('rollout-detail-gate');
        dl.replaceChildren();

        const stateWrap = document.createElement('span');
        stateWrap.appendChild(stateBadge(gate.state));
        if (gate.version) {
            const v = document.createElement('span');
            v.className = 'text-muted small';
            v.textContent = ' ' + gate.version;
            stateWrap.appendChild(v);
        }
        renderDt(dl, 'State', stateWrap);
        renderDt(dl, 'Members', (gate.applied_members || 0) + ' applied / ' + (gate.validated_members || 0) + ' validated / ' + (gate.total_members || 0) + ' total');
        renderDt(dl, 'Percent', gate.percent == null ? '-' : (gate.percent + '%'));
        if (gate.blocking_reason) {
            const box = document.createElement('span');
            box.className = 'rollout-blocking-badge';
            box.textContent = gate.blocking_reason;
            renderDt(dl, 'Blocking', box);
        } else {
            renderDt(dl, 'Blocking', 'none');
        }
        renderDt(dl, 'Forced', gate.forced_by ? (gate.forced_by + ' (' + (gate.forced_reason || '') + ')') : 'no');
        // Partie B.1: an open version-scoped deployment window (stable denominator).
        renderDt(dl, 'Deploying window', gate.deploying_version ? ('version ' + gate.deploying_version + ' (members pinned)') : 'closed (live membership)');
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
        ul.replaceChildren();
        // Only list REAL upstream dependencies (not every ring). Each real
        // dependency gets a "remove" button for admins.
        if (deps.length === 0) {
            const li = document.createElement('li');
            li.className = 'text-muted small';
            li.textContent = 'No upstream dependencies.';
            ul.appendChild(li);
        } else {
            deps.forEach(function (depId) {
                const x = state.groups.find(function (gr) { return Number(gr.id) === Number(depId); });
                if (!x) { return; }
                const li = document.createElement('li');
                const nameSpan = document.createElement('span');
                nameSpan.textContent = x.name;
                li.appendChild(nameSpan);
                if (isAdmin) {
                    const btn = document.createElement('button');
                    btn.className = 'btn btn-outline-danger btn-xs dep-remove';
                    btn.setAttribute('data-id', String(x.id));
                    btn.textContent = 'remove';
                    btn.addEventListener('click', function (e) {
                        e.stopPropagation();
                        removeDep(g.id, Number(btn.getAttribute('data-id')));
                    });
                    li.appendChild(btn);
                }
                ul.appendChild(li);
            });
        }
        // populate add selector (exclude self and already-added dependencies)
        const sel = document.getElementById('rollout-deps-select');
        sel.replaceChildren();
        state.groups.filter(function (x) { return !x.orphaned && Number(x.id) !== Number(g.id) && deps.indexOf(Number(x.id)) === -1; })
            .forEach(function (x) {
                const opt = document.createElement('option');
                opt.value = String(x.id);
                opt.textContent = x.name;
                sel.appendChild(opt);
            });
        document.getElementById('rollout-deps-add').style.display = isAdmin ? '' : 'none';
    }

    function renderActions(g) {
        const box = document.getElementById('rollout-actions');
        if (!isAdmin) {
            box.replaceChildren();
            const span = document.createElement('span');
            span.className = 'text-muted small';
            span.textContent = 'Force/freeze requires an administrator.';
            box.appendChild(span);
            return;
        }
        box.style.display = '';
        // hide the unfreeze button unless the gate is frozen
        const frozen = g.gate && (g.gate.state === 'frozen' || g.gate.frozen_manually);
        document.getElementById('rollout-unfreeze-btn').style.display = frozen ? '' : 'none';
    }

    function loadEvents(id) {
        req('GET', '/api/v1/rollout/gates/' + id + '/events?limit=50').then(function (events) {
            const tbody = document.querySelector('#rollout-events tbody');
            tbody.replaceChildren();
            (events || []).forEach(function (e) {
                const tr = document.createElement('tr');
                tr.appendChild(cell(e.action));
                tr.appendChild(cell(e.version || ''));
                tr.appendChild(cell(e.percent || 0));
                tr.appendChild(cell(e.actor || ''));
                tr.appendChild(cell(e.reason || ''));
                tr.appendChild(cell(e.created_at || ''));
                tbody.appendChild(tr);
            });
        }).catch(function (err) { console.error('load events', err); });
    }

    function load() {
        req('GET', apiUrl('/api/v1/rollout')).then(function (data) {
            state.groups = (data.groups || []).sort(function (a, b) { return (a.id === 0 ? 1 : 0) - (b.id === 0 ? 1 : 0) || (a.id - b.id); });
            state.enabled = !!data.enabled;
            state.paused = !!data.paused;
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
        // Bind the admin-only controls unconditionally: they are hidden for
        // non-admins by the render functions, and each handler re-checks
        // isAdmin at click time as defense in depth (matching the server). This
        // avoids a race where isAdmin is still false when bindButtons first runs
        // (before userReady), which would leave these controls permanently inert
        // for admins too.
        // Global pause / resume (Partie B.2): a clean stop for every ring.
        document.getElementById('rollout-pause-btn').addEventListener('click', function () {
            if (!isAdmin) { return; }
            const paused = !state.paused;
            req('PUT', '/api/v1/rollout/pause', { paused: paused }).then(function () { load(); }).catch(function (err) { alert(err.message); });
        });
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
            if (!isAdmin) { return; }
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
            if (!isAdmin) { return; }
            const sel = document.getElementById('rollout-deps-select');
            if (!sel.value) { return; }
            req('POST', '/api/v1/rollout/groups/' + state.selectedId + '/dependencies', { depends_on_group_id: Number(sel.value) })
                .then(function () { load(); }).catch(function (err) { alert(err.message); });
        });
    }

    function removeDep(groupId, depId) {
        if (!isAdmin) { return; }
        req('DELETE', '/api/v1/rollout/groups/' + groupId + '/dependencies/' + depId).then(function () { load(); }).catch(function (err) { alert(err.message); });
    }

    document.addEventListener('DOMContentLoaded', function () {
        bindButtons();
        load();
    });
    // Re-evaluate the admin role once the current user is available. bindButtons
    // already ran on DOMContentLoaded with isAdmin=false (the role is only
    // fetched asynchronously), so the admin-only controls are bound but hidden.
    // Re-render now so an admin sees and can use them.
    window.addEventListener('userReady', function () {
        isAdmin = !!(window.currentUser && window.currentUser.role === 'admin');
        load();
    });
})();
