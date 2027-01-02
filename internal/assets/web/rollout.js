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

    // The list screen (/web/rings/rollout) shows the rings table; the dedicated
    // detail screen (/web/rings/rollout/{id}) shows a single ring's full
    // configuration. Detect which screen we are on so load() renders the right
    // thing (the ring id is read from the URL; no per-request server data).
    const detailIdMatch = window.location.pathname.match(/\/web\/rings\/rollout\/(\d+)/);
    const detailRingId = detailIdMatch ? Number(detailIdMatch[1]) : null;
    const isDetailPage = detailRingId != null;

    function apiUrl(path) { return path; }

    function req(method, url, body) {
        const opts = { method: method, headers: { 'Content-Type': 'application/json' } };
        if (body) { opts.body = JSON.stringify(body); }
        return window.apiFetch(url, opts).then(function (r) {
            if (!r.ok) {
                return r.text().then(function (t) { throw new Error(t || ('HTTP ' + r.status)); });
            }
            if (r.status === 204) { return null; }
            return r.json().catch(function () { return null; });
        });
    }

    // stateBadge returns a DOM <span> badge for a gate state (no markup string).
    // The raw state value drives the colour; a human label is shown to the
    // operator (e.g. `forced_open` -> "Forced open") so the recap reads like a
    // status rather than an internal enum.
    function stateBadge(state) {
        const map = {
            open: 'success', closed: 'warning', frozen: 'danger',
            forced_open: 'info', manual_wait: 'secondary',
            error: 'danger', paused: 'warning'
        };
        const label = {
            open: 'Open', closed: 'Closed', frozen: 'Frozen',
            forced_open: 'Forced open', manual_wait: 'Waiting',
            error: 'Error', paused: 'Paused'
        };
        const badge = document.createElement('span');
        badge.className = 'badge badge-' + (map[state] || 'secondary');
        badge.textContent = String((label[state] || state) == null ? '' : (label[state] || state));
        return badge;
    }

    // decisionBadge shows the decision that a node of the ring gets now. Without deployment
    // by group there is none, and the last stored state must not be taken for it (#42).
    function decisionBadge(g) {
        const d = g.decision;
        if (!d) {
            const none = document.createElement('span');
            none.className = 'text-muted';
            none.textContent = 'Not used';
            return none;
        }
        const badge = stateBadge(d.state);
        if (d.state === 'error' && d.outdated) {
            // Not a failure: the configuration just changed, the next evaluation settles it.
            badge.className = 'badge badge-secondary';
            badge.textContent = 'To be evaluated';
        }
        return badge;
    }

    // waitsForApproval: the ring waits for an administrator, and its nodes with it.
    function waitsForApproval(g) {
        return !!(g.decision && g.decision.state === 'manual_wait');
    }

    function blockingReason(g) {
        return (g.decision && g.decision.blocked && g.decision.reason) || '';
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

    // validatedCell renders the "Validated" table column: the validated/total ratio
    // plus, when the ring holds pre-enrolled (non-enrolled) nodes, a badge showing
    // how many are excluded from the progression maths (item 5).
    function validatedCell(prog) {
        const td = document.createElement('td');
        td.textContent = (prog.validated || 0) + '/' + (prog.total || 0);
        const ne = prog.not_enrolled || 0;
        if (ne > 0) {
            const b = document.createElement('span');
            b.className = 'badge badge-secondary ml-2';
            b.textContent = ne + ' pre-enrolled';
            const names = (prog.not_enrolled_names || []);
            b.title = (names.length ? names.join(', ') : ne) + ' not counted';
            td.appendChild(b);
        }
        // Newly registered nodes are not counted until their first report.
        const waiting = prog.awaiting_first_report || 0;
        if (waiting > 0) {
            const b = document.createElement('span');
            b.className = 'badge badge-info ml-2';
            b.textContent = waiting + ' awaiting first report';
            const names = (prog.awaiting_first_report_names || []);
            b.title = (names.length ? names.join(', ') : waiting) + ' not counted yet';
            td.appendChild(b);
        }
        return td;
    }

    // --- Dependency map (vis-network) -----------------------------------------
    // The rollout overview shows the rings + their dependency DAG in a fullscreen
    // map, toggled by the "Show map" button. Only REAL rings (id > 0) become
    // nodes: the virtual Orphaned group (id=0) is not a deployment ring and can
    // never be a dependency, so it is excluded.
    let mapNetwork = null;

    // gateBoxColor maps a gate state to a node fill + border colour so the map
    // reads like the rollout table (open=green, frozen=red, ...). Neutral grey
    // when the gate has no meaningful state.
    function gateBoxColor(state) {
        const m = {
            open: { background: '#d4edda', border: '#28a745' },
            forced_open: { background: '#cce5ff', border: '#17a2b8' },
            closed: { background: '#fff3cd', border: '#ffc107' },
            paused: { background: '#fff3cd', border: '#ffc107' },
            manual_wait: { background: '#e2e3e5', border: '#6c757d' },
            frozen: { background: '#f8d7da', border: '#dc3545' },
            error: { background: '#f8d7da', border: '#dc3545' }
        };
        return m[state] || { background: '#e9ecef', border: '#6c757d' };
    }

    // buildMapNodes returns vis-network nodes for every real ring. The node
    // colour reflects the ring's gate state; the tooltip carries the gate state,
    // validated/total progress and any blocking reason.
    function buildMapNodes() {
        const nodes = [];
        state.groups.forEach(function (g) {
            const id = Number(g.id);
            if (!(id > 0)) { return; } // skip virtual Orphaned (id=0)
            const prog = g.progress || {};
            const shown = g.decision ? g.decision.state : null;
            const reason = blockingReason(g);
            const colour = gateBoxColor(shown);
            nodes.push({
                id: id,
                label: g.name,
                shape: 'box',
                margin: 12,
                color: {
                    background: colour.background,
                    border: colour.border,
                    highlight: { background: colour.background, border: colour.border }
                },
                font: { size: 15, color: '#212529', face: 'sans-serif' },
                borderWidth: 2,
                borderWidthSelected: 3,
                title: g.name +
                    ' · state: ' + (shown || 'not used') +
                    ' · ' + (prog.validated || 0) + '/' + (prog.total || 0) + ' validated' +
                    (reason ? ' · ' + reason : '')
            });
        });
        return nodes;
    }

    // buildMapEdges returns a directed edge for every dependency: `from` is the
    // upstream ring (the one depended upon) and `to` is the dependent ring, so
    // the arrows follow the progressive-rollout direction (canary -> pilot -> ...).
    // Virtual groups are guarded against as a dependency target/from.
    function buildMapEdges() {
        const edges = [];
        const seen = new Set();
        state.groups.forEach(function (g) {
            const to = Number(g.id);
            if (!(to > 0)) { return; }
            (g.dependencies || []).forEach(function (depId) {
                const from = Number(depId);
                if (!(from > 0)) { return; } // virtual group cannot be a dependency
                const key = from + '>' + to;
                if (seen.has(key)) { return; }
                seen.add(key);
                edges.push({ from: from, to: to, arrows: { to: { enabled: true, scaleFactor: 0.6 } }, color: { color: '#adb5bd', highlight: '#6c757d' }, width: 2 });
            });
        });
        return edges;
    }

    function openMap() {
        const overlay = document.getElementById('rollout-map-overlay');
        const container = document.getElementById('rollout-map');
        if (!overlay || !container) { return; }
        overlay.style.display = 'flex';
        container.replaceChildren();
        if (mapNetwork) { mapNetwork.destroy(); mapNetwork = null; }
        if (!window.vis || !window.vis.Network) {
            const msg = document.createElement('div');
            msg.className = 'text-muted p-3';
            msg.textContent = 'The dependency map library (vis-network) is not available.';
            container.appendChild(msg);
            return;
        }
        const data = { nodes: new vis.DataSet(buildMapNodes()), edges: new vis.DataSet(buildMapEdges()) };
        const options = {
            nodes: {
                shape: 'box',
                font: { size: 15, color: '#212529', face: 'sans-serif' },
                borderWidth: 2,
                borderWidthSelected: 3,
                margin: 12
            },
            edges: {
                arrows: { to: { enabled: true, scaleFactor: 0.6 } },
                color: { color: '#adb5bd', highlight: '#6c757d' },
                width: 2,
                smooth: { enabled: true, type: 'continuous' }
            },
            physics: { enabled: true, stabilization: true },
            layout: { improvedLayout: true },
            interaction: { hover: true, tooltipDelay: 150, navigationButtons: true, keyboard: true },
            autoResize: true,
            height: '100%',
            width: '100%'
        };
        mapNetwork = new vis.Network(container, data, options);
    }

    function closeMap() {
        const overlay = document.getElementById('rollout-map-overlay');
        if (overlay) { overlay.style.display = 'none'; }
        if (mapNetwork) { mapNetwork.destroy(); mapNetwork = null; }
    }

    function renderMasterBadge() {
        const b = document.getElementById('rollout-master-badge');
        if (!b) { return; }
        if (state.enabled) {
            b.className = 'badge badge-success';
            b.textContent = 'Deploy by group: ON';
        } else {
            b.className = 'badge badge-secondary';
            b.textContent = 'Deploy by group: OFF (legacy)';
        }
    }

    // renderStatusBanner shows a global banner for the deployment state: paused
    // (global pause active) or a plain status when enabled/off. It is kept
    // separate from the per-ring gate badges so an operator sees the global
    // state even when a ring is open. When a ring is waiting for a manual
    // promotion approval (item 6), the banner surfaces a count so the ring that
    // needs an action is visible at a glance.
    function renderStatusBanner() {
        const banner = document.getElementById('rollout-status-banner');
        if (!banner) { return; }
        const waitingApproval = (state.groups || []).filter(waitsForApproval).length;
        if (state.paused) {
            banner.style.display = '';
            banner.className = 'alert alert-warning mb-3';
            banner.textContent = 'Deployment is globally PAUSED. Until it is resumed, only a ring that was forced open gets a new configuration.';
        } else if (state.enabled) {
            banner.style.display = '';
            banner.className = 'alert alert-info mb-3';
            banner.textContent = 'Deploy by group is ON. Rings are evaluated by the rollout monitor.' +
                (waitingApproval > 0 ? (' ' + waitingApproval + ' ring(s) waiting for manual approval.') : '');
        } else {
            banner.style.display = '';
            banner.className = 'alert alert-secondary mb-3';
            banner.textContent = 'Deploy by group is OFF (legacy): every node is served its configuration without gating, so the rings have no state.';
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

    // groupDetailUrl builds the detail URL for a ring. Ring ids are database
    // integers (0 = Orphaned; Quarantine/-1 is not listed on the overview). We
    // coerce and validate the id to a non-negative safe integer, then URL-encode
    // it, so an unexpected/attacker-controlled value can never inject a scheme
    // (javascript:, data:) or path traversal into the redirect.
    function groupDetailUrl(id) {
        const n = Number(id);
        if (!Number.isSafeInteger(n) || n < 0) { return null; }
        return '/web/rings/rollout/' + encodeURIComponent(String(n));
    }

    function renderTable() {
        const tbody = document.querySelector('#rollout-table tbody');
        if (!tbody) { return; }
        tbody.replaceChildren();
        state.groups.forEach(function (g) {
            const tr = document.createElement('tr');
            tr.style.cursor = 'pointer';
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
            stateCell.appendChild(decisionBadge(g));
            if (waitsForApproval(g)) {
                const waiting = document.createElement('span');
                waiting.className = 'badge badge-primary ml-1';
                waiting.textContent = 'Waiting for approval';
                stateCell.appendChild(waiting);
            }
            tr.appendChild(stateCell);

            tr.appendChild(validatedCell(prog));
            tr.appendChild(cell(promo));
            tr.appendChild(blockingCell(blockingReason(g)));

            const actionCell = document.createElement('td');
            actionCell.className = 'text-right';
            const link = document.createElement('a');
            link.className = 'btn btn-outline-secondary btn-xs';
            link.href = groupDetailUrl(g.id) || '#';
            link.textContent = 'Details';
            actionCell.appendChild(link);
            tr.appendChild(actionCell);

            tr.addEventListener('click', function () { const href = groupDetailUrl(g.id); if (href) { window.location.href = href; } });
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
        const nameEl = document.getElementById('rollout-detail-name');
        if (nameEl) { nameEl.textContent = g.name; }
        const detail = document.getElementById('rollout-detail');
        if (detail) { detail.style.display = ''; }
        renderGate(g);
        renderPolicyForm(g);
        renderDeps(g);
        renderActions(g);
        loadEvents(id);
    }

    function renderGate(g) {
        const gate = g.gate || {};
        const prog = g.progress || {};
        // Summary recap (state / members / ring validation / gate promotion).
        const stateEl = document.getElementById('rd-state');
        stateEl.replaceChildren();
        const stateWrap = document.createElement('span');
        stateWrap.appendChild(decisionBadge(g));
        stateEl.appendChild(stateWrap);
        // Members come from the live progress (same source as the ring list), so
        // a detail page can never show 0/0/0 while the list shows e.g. 3/6.
        document.getElementById('rd-members').textContent = (prog.applied || 0) + ' applied / ' + (prog.validated || 0) + ' validated / ' + (prog.total || 0) + ' total';
        // "Ring validation" is the ring's own validated/total ratio (N/A when the
        // ring has no member). It is NOT the gate's promotion percent.
        const total = prog.total || 0;
        document.getElementById('rd-percent').textContent =
            total === 0 ? 'N/A' : Math.round(((prog.validated || 0) / total) * 100) + '%';
        // "Gate promotion" is the percent the gate itself uses to decide (forced
        // to 100 when the ring is open) — distinct from ring validation.
        document.getElementById('rd-gate-percent').textContent =
            !g.decision || gate.percent == null ? '-' : (gate.percent + '%');

        // Pre-enrolled (non-enrolled) members are excluded from the progression
        // maths (item 5); surface them so an operator does not mistake a low ratio
        // for a rule typo.
        const preRow = document.getElementById('rd-pre-enrolled-row');
        const preEl = document.getElementById('rd-pre-enrolled');
        if (preRow && preEl) {
            const prog = g.progress || {};
            const ne = prog.not_enrolled || 0;
            if (ne > 0) {
                preRow.style.display = '';
                preEl.textContent = ne + ' pre-enrolled (not counted)';
            } else {
                preRow.style.display = 'none';
                preEl.textContent = '';
            }
        }

        const waitRow = document.getElementById('rd-awaiting-report-row');
        const waitEl = document.getElementById('rd-awaiting-report');
        if (waitRow && waitEl) {
            const waiting = (g.progress || {}).awaiting_first_report || 0;
            waitRow.style.display = waiting > 0 ? '' : 'none';
            waitEl.textContent = waiting > 0 ? waiting + ' new node(s)' : '';
        }

        // Blocking reason: a full-width red alert, only when the gate is blocked.
        const blockEl = document.getElementById('rd-blocking');
        const reason = blockingReason(g);
        if (reason) {
            blockEl.style.display = '';
            blockEl.className = 'alert alert-danger py-2 px-3 mb-3';
            blockEl.replaceChildren();
            const txt = document.createElement('span');
            txt.textContent = reason;
            blockEl.appendChild(txt);
            // For an "empty upstream ring" block (item 3) give a one-click shortcut
            // to the policy that controls it (empty_dependency), so an operator is
            // not taken by surprise by the reason.
            if (reason.indexOf('blocked by empty group') !== -1) {
                const sep = document.createElement('span');
                sep.textContent = ' ';
                blockEl.appendChild(sep);
                const link = document.createElement('a');
                link.href = '#rollout-policy-form';
                link.className = 'font-weight-bold';
                link.textContent = 'Review policy';
                blockEl.appendChild(link);
            }
        } else {
            blockEl.style.display = 'none';
            blockEl.replaceChildren();
            blockEl.textContent = '';
        }

        // "Forced" recap row: who forced the gate open (and why), or "no". The
        // version-scoped "deploying window" is intentionally not shown: it is an
        // internal denominator detail with limited operator value.
        const forcedEl = document.getElementById('rd-forced');
        forcedEl.textContent = gate.forced_by ? (gate.forced_by + ' (' + (gate.forced_reason || '') + ')') : 'no';

        // "Approval" recap row: a manual-promotion ring that is waiting for an
        // administrator, or that has been approved (who, when) — distinct from a
        // force.
        const approvedEl = document.getElementById('rd-approved');
        if (approvedEl) {
            if (waitsForApproval(g)) {
                approvedEl.textContent = 'Waiting for approval';
            } else if (gate.approved_version) {
                approvedEl.textContent = (gate.approved_by || 'yes') + (gate.approved_reason ? ' (' + gate.approved_reason + ')' : '');
            } else {
                approvedEl.textContent = 'no';
            }
        }
    }

    function renderPolicyForm(g) {
        const p = g.policy || {};
        document.getElementById('rp-mode').value = p.promotion_mode || 'automatic';
        document.getElementById('rp-percent').value = p.promotion_percent != null ? p.promotion_percent : 100;
        document.getElementById('rp-tolerance').value = p.failure_tolerance_percent != null ? p.failure_tolerance_percent : 10;
        document.getElementById('rp-gate-enabled').checked = !!p.gate_enabled;
        document.getElementById('rp-empty-dep').value = p.empty_dependency || 'block';
        const form = document.getElementById('rollout-policy-form');
        const note = document.getElementById('rollout-policy-note');
        if (isAdmin) { form.style.display = ''; note.textContent = ''; }
        else { form.style.display = 'none'; note.textContent = 'Policy editing requires an administrator.'; }
    }

    // Pure helper (item 3): switching a ring's empty_dependency to "open" lets a
    // version reach it with no upstream validation, so the operator must confirm.
    // Returns true only on a transition to "open" from any other value.
    function needsEmptyDepConfirm(prev, next) {
        return String(prev || 'block') !== 'open' && next === 'open';
    }

    // setupDepsSelect turns the dependency-add <select> into a select2 searchable
    // dropdown. It is called after the options are repopulated (renderDeps), and
    // degrades gracefully to the native <select> when jQuery/select2 is absent.
    function setupDepsSelect() {
        const sel = document.getElementById('rollout-deps-select');
        if (!sel || !window.jQuery || !jQuery.fn.select2) { return; }
        const $sel = jQuery(sel);
        if ($sel.next('.select2-container').length) { $sel.select2('destroy'); }
        $sel.select2({ width: 'resolve', placeholder: 'Select a ring...', allowClear: false });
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
        const add = document.getElementById('rollout-deps-add');
        const note = document.getElementById('rollout-deps-note');
        if (!isAdmin) {
            // Non-admins never see the add control.
            add.style.display = 'none';
            note.style.display = 'none';
            return;
        }
        // Candidate rings to add: every real (non-virtual) ring that is neither
        // this ring nor already an upstream dependency of it. The virtual
        // Orphaned group (id=0) is not a real deployment ring and cannot be a
        // dependency.
        const candidates = state.groups.filter(function (x) {
            return !x.orphaned && Number(x.id) > 0 && Number(x.id) !== Number(g.id) && deps.indexOf(Number(x.id)) === -1;
        });
        if (candidates.length === 0) {
            // Nothing left to add: hide the dropdown + Add button and explain why
            // (an empty control would be confusing). Removing a dependency frees
            // a ring up and re-shows the control on the next render.
            add.style.display = 'none';
            note.style.display = '';
            note.textContent = 'No other ring available to add as a dependency.';
            return;
        }
        add.style.display = '';
        note.style.display = 'none';
        note.textContent = '';
        sel.replaceChildren();
        candidates.forEach(function (x) {
            const opt = document.createElement('option');
            opt.value = String(x.id);
            opt.textContent = x.name;
            sel.appendChild(opt);
        });
        setupDepsSelect();
    }

    // approvalButtonVisibility decides which manual-promotion buttons to show for
    // a gate: "Approve promotion" only while the ring is waiting for approval
    // (manual_wait); "Undo approval" only while the ring is open through an
    // approval (approved, not forced). Pure so the front-end test can assert it
    // without a full DOM, and shared with renderActions.
    function approvalButtonVisibility(gate) {
        const state = gate && gate.state;
        const manualWait = state === 'manual_wait';
        const open = state === 'open';
        // An approval given by the server (nothing to deploy) has nothing to undo.
        const approved = open && !!gate.approved_version && gate.approved_by !== 'system';
        return { approve: manualWait, unapprove: approved };
    }

    // canForce: a force has an effect only when the nodes of the ring are held back, also by the
    // global pause. It opens a gate, so it does nothing for a ring without one.
    function canForce(g) {
        const gated = !!(g.policy && g.policy.gate_enabled);
        return !!(g.decision && g.decision.blocked) && gated && !g.orphaned;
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
        const gate = g.gate || {};
        const frozen = gate.state === 'frozen' || !!gate.frozen_manually;
        // Without deployment by group there is nothing to approve. The freeze stays: it can be
        // prepared before the switch is turned on.
        const vis = g.decision ? approvalButtonVisibility(gate) : { approve: false, unapprove: false };
        // Approve only applies when the ring is actually waiting for a manual
        // promotion; once opened (through approval or force) there is nothing to
        // approve.
        document.getElementById('rollout-approve-btn').style.display = vis.approve ? '' : 'none';
        // Undo approval shows only when the ring is open through an approval
        // (approved_version for the current version), not a force.
        document.getElementById('rollout-unapprove-btn').style.display = vis.unapprove ? '' : 'none';
        document.getElementById('rollout-force-btn').style.display = canForce(g) ? '' : 'none';
        // Freeze is redundant when already frozen; show Unfreeze instead.
        document.getElementById('rollout-freeze-btn').style.display = frozen ? 'none' : '';
        document.getElementById('rollout-unfreeze-btn').style.display = frozen ? '' : 'none';
    }

    // eventRow renders one entry of the gate history. Unlike the rest of the rollout
    // API, the events carry the Go field names; Actor and Reason are admin only.
    function eventRow(e) {
        const tr = document.createElement('tr');
        [e.Action, e.Version || '', e.Percent || 0, e.Actor || '', e.Reason || '', e.CreatedAt || ''].forEach(function (v) {
            tr.appendChild(cell(v));
        });
        return tr;
    }

    function loadEvents(id) {
        req('GET', '/api/v1/rollout/gates/' + id + '/events?limit=50').then(function (events) {
            const tbody = document.querySelector('#rollout-events tbody');
            tbody.replaceChildren();
            (events || []).forEach(function (e) { tbody.appendChild(eventRow(e)); });
        }).catch(function (err) { console.error('load events', err); });
    }

    function load() {
        req('GET', apiUrl('/api/v1/rollout')).then(function (data) {
            // Real deployment rings first (ascending id); the virtual Orphaned
            // group (id=0) sorts last so the rollout overview lists the gated
            // rings first.
            state.groups = (data.groups || []).sort(function (a, b) {
                var av = (a.id < 0 || a.id === 0) ? 1 : 0;
                var bv = (b.id < 0 || b.id === 0) ? 1 : 0;
                if (av !== bv) { return av - bv; }
                return a.id - b.id;
            });
            state.enabled = !!data.enabled;
            state.paused = !!data.paused;
            renderMasterBadge();
            renderStatusBanner();
            renderPauseButton();
            // Keep the dependency map in sync when its overlay is already open
            // (e.g. a refresh, or the first load finishing after the operator
            // clicked the button): rebuild it from the fresh ring data.
            const mapOverlay = document.getElementById('rollout-map-overlay');
            if (mapOverlay && mapOverlay.style.display !== 'none') { openMap(); }
            if (isDetailPage) {
                // Dedicated ring detail screen: render that ring only.
                const g = findGroup(detailRingId);
                if (g) { selectGroup(detailRingId); }
                else {
                    const nameEl = document.getElementById('rollout-detail-name');
                    if (nameEl) { nameEl.textContent = '(not found)'; }
                }
            } else {
                // Overview: render the rings table; each row links to its page.
                renderTable();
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
        // Bind a click listener only if the element exists: the overview page and
        // the dedicated ring detail page expose different controls, so guard each
        // binding against a missing element (the admin controls exist only on the
        // detail page; the pause/refresh/master badge exist on both).
        const on = function (id, fn) { const e = document.getElementById(id); if (e) { e.addEventListener('click', fn); } };
        on('rollout-refresh', load);
        on('rollout-map-btn', openMap);
        on('rollout-map-close', closeMap);
        on('rollout-detail-close', function () {
            const detail = document.getElementById('rollout-detail');
            if (detail) { detail.style.display = 'none'; }
            state.selectedId = null;
        });
        // Bind the admin-only controls unconditionally: they are hidden for
        // non-admins by the render functions, and each handler re-checks
        // isAdmin at click time as defense in depth (matching the server). This
        // avoids a race where isAdmin is still false when bindButtons first runs
        // (before userReady), which would leave these controls permanently inert
        // for admins too.
        // Global pause / resume (Partie B.2): a clean stop for every ring.
        on('rollout-pause-btn', function () {
            if (!isAdmin) { return; }
            const paused = !state.paused;
            req('PUT', '/api/v1/rollout/pause', { paused: paused }).then(function () { load(); }).catch(function (err) { alert(err.message); });
        });
        on('rollout-force-btn', function () {
            doAction('/api/v1/rollout/gates/' + state.selectedId + '/force', document.getElementById('rollout-action-reason').value, 'forced');
        });
        on('rollout-approve-btn', function () {
            doAction('/api/v1/rollout/gates/' + state.selectedId + '/approve', document.getElementById('rollout-action-reason').value, 'approved');
        });
        on('rollout-unapprove-btn', function () {
            doAction('/api/v1/rollout/gates/' + state.selectedId + '/unapprove', document.getElementById('rollout-action-reason').value, 'unapproved');
        });
        on('rollout-freeze-btn', function () {
            doAction('/api/v1/rollout/gates/' + state.selectedId + '/freeze', document.getElementById('rollout-action-reason').value, 'frozen');
        });
        on('rollout-unfreeze-btn', function () {
            doAction('/api/v1/rollout/gates/' + state.selectedId + '/unfreeze', document.getElementById('rollout-action-reason').value, 'unfrozen');
        });
        on('rp-save', function () {
            if (!isAdmin) { return; }
            const g = findGroup(state.selectedId);
            if (!g) { return; }
            const reason = document.getElementById('rp-reason').value;
            if (!reason) { alert('A justification is required.'); return; }
            const prevEmpty = (g.policy && g.policy.empty_dependency) || 'block';
            const nextEmpty = document.getElementById('rp-empty-dep').value;
            if (needsEmptyDepConfirm(prevEmpty, nextEmpty)) {
                if (!confirm('Allow "let this ring through"?\n\nThe version can then reach this ring with no validation from the upstream ring.')) { return; }
            }
            const body = {
                promotion_mode: document.getElementById('rp-mode').value,
                promotion_percent: parseFloat(document.getElementById('rp-percent').value),
                failure_tolerance_percent: parseFloat(document.getElementById('rp-tolerance').value),
                gate_enabled: document.getElementById('rp-gate-enabled').checked,
                empty_dependency: nextEmpty
            };
            req('PUT', '/api/v1/rollout/groups/' + state.selectedId + '/policy', body).then(function () { load(); }).catch(function (err) { alert(err.message); });
        });
        on('rollout-deps-add-btn', function () {
            if (!isAdmin) { return; }
            const sel = document.getElementById('rollout-deps-select');
            if (!sel || !sel.value) { return; }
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
        // Escape closes the fullscreen dependency map (no-op when it is hidden).
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') { closeMap(); }
        });
    });
    // Re-evaluate the admin role once the current user is available. bindButtons
    // already ran on DOMContentLoaded with isAdmin=false (the role is only
    // fetched asynchronously), so the admin-only controls are bound but hidden.
    // Re-render now so an admin sees and can use them.
    window.addEventListener('userReady', function () {
        isAdmin = !!(window.currentUser && window.currentUser.role === 'admin');
        load();
    });

    // Test hook (node --test + jsdom): exposes the pure ring-detail URL builder so
    // the suite can assert on its validation/encoding without a full DOM harness.
    // Guarded by a flag that production never sets, so it is a no-op in the page.
    if (window.__ENABLE_TEST_HOOKS__) {
        window.__test = window.__test || {};
        window.__test.groupDetailUrl = groupDetailUrl;
        window.__test.approvalButtonVisibility = approvalButtonVisibility;
        window.__test.validatedCell = validatedCell;
        window.__test.renderGate = renderGate;
        window.__test.decisionBadge = decisionBadge;
        window.__test.canForce = canForce;
        window.__test.eventRow = eventRow;
        window.__test.renderPolicyForm = renderPolicyForm;
        window.__test.needsEmptyDepConfirm = needsEmptyDepConfirm;
    }
})();
