// Deployment group edit page (create + edit).
function esc(text) {
    if (text === null || text === undefined) return '';
    return String(text)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

$(document).ready(function() {
    var p = window.location.pathname;
    if (p.indexOf('/web/rings/groups') !== 0) {
        return;
    }
    // /web/rings/groups/new => create mode; /web/rings/groups/{id} => edit mode.
    var idPart = p.replace('/web/rings/groups', '').replace(/^\//, '');
    var isNew = idPart === 'new';
    var groupId = isNew ? null : parseInt(idPart, 10);

    var rulesTable = $('#rules-table').DataTable({ autoWidth: false, pageLength: 10, columnDefs: [{ targets: 5, orderable: false }] });
    var membersTable = $('#members-table').DataTable({ autoWidth: false, pageLength: 10, columnDefs: [{ targets: 4, orderable: false }] });

    // Current group name, used as the delete-confirmation secret.
    var groupName = '';

    function msg(text) { $('#group-form-msg').text(text || ''); }

    function loadGroup() {
        if (isNew) {
            $('#page-title').text('New deployment group');
            $('#group-delete-col').hide();
            return;
        }
        $('#page-title').text('Deployment group');
        $('#group-delete-col').show();
        $.get('/api/v1/groups/' + groupId).done(function(g) {
            groupName = g.name || '';
            $('#page-title').text(groupName);
            $('#group-name').val(groupName);
            $('#group-position').val(g.position);
            $('#group-description').val(g.description || '');
            $('#group-meta').text('Members: ' + g.member_count + ' · Rules: ' + g.rule_count);
        }).fail(function() { alert('Failed to load group'); });
    }

    function loadRules() {
        if (isNew) { rulesTable.clear().draw(); return; }
        $.get('/api/v1/groups/' + groupId + '/rules').done(function(rules) {
            rulesTable.clear();
            (rules || []).forEach(function(rule) {
                // R3 — a rule based on the node name only is no longer supported.
                // A legacy 'name' rule (migrated to 'both' with no tag) is shown as
                // 'Both' and is inert until an admin adds a tag.
                var matchDesc = rule.match_on === 'tag' ? 'Tag' : 'Both';
                var pattern = (rule.match_on === 'both') ? esc(rule.name_pattern || '') : '-';
                var tag = (rule.match_on === 'tag' || rule.match_on === 'both') ? esc(rule.tag_key + '=' + rule.tag_value) : '-';
                rulesTable.row.add([
                    esc(rule.priority),
                    matchDesc,
                    pattern,
                    tag,
                    rule.enabled ? '<span class="text-success">yes</span>' : '<span class="text-muted">no</span>',
                    '<button class="btn btn-outline-secondary btn-xs rule-toggle" data-id="' + rule.id + '" data-enabled="' + (rule.enabled ? '0' : '1') + '">' + (rule.enabled ? 'Disable' : 'Enable') + '</button> ' +
                    '<button class="btn btn-outline-danger btn-xs rule-delete" data-id="' + rule.id + '">Delete</button>'
                ]);
            });
            rulesTable.draw();
        }).fail(function() { alert('Failed to load rules'); });
    }

    function loadMembers() {
        if (isNew) { membersTable.clear().draw(); renderStatusSummary([]); return; }
        $.get('/api/v1/groups/' + groupId + '/members').done(function(members) {
            members = members || [];
            membersTable.clear();
            members.forEach(function(m) {
                var isForced = m.forced_by ? 'forced' : 'auto';
                var nodeLabel = (m.node_name && m.node_name !== '') ? esc(m.node_name) : esc(m.agent_id);
                membersTable.row.add([
                    '<a href="/web/node/' + esc(m.agent_id) + '">' + nodeLabel + '</a>',
                    isForced,
                    esc(m.reason || ''),
                    statusBadge(m.status),
                    '<button class="btn btn-outline-danger btn-xs member-unforce" data-agent="' + esc(m.agent_id) + '" data-forced="' + (m.forced_by ? '1' : '0') + '">' + (m.forced_by ? 'Unforce' : 'Remove') + '</button>'
                ]);
            });
            membersTable.draw();
            renderStatusSummary(members);
        }).fail(function() { alert('Failed to load members'); });
    }

    // Renders a segmented pending/ok/ko progress bar (with percentages) plus a
    // light legend for the group's nodes, from the status each member carries.
    function renderStatusSummary(members) {
        members = members || [];
        var total = members.length;
        var pending = members.filter(function(m) { return m.status === 'pending'; }).length;
        var ok = members.filter(function(m) { return m.status === 'ok'; }).length;
        var ko = members.filter(function(m) { return m.status === 'ko'; }).length;
        var pct = function(n) { return total ? Math.round(n * 100 / total) : 0; };
        var label = function(n) { return (total ? Math.round(n * 100 / total) : 0) + '%'; };
        $('#group-status-summary').html(
            '<div class="d-flex justify-content-between align-items-center mb-1">' +
                '<span class="small text-muted">Configuration status</span>' +
                '<span class="small text-muted">' + esc(total) + ' node(s)</span>' +
            '</div>' +
            '<div class="progress" style="height:24px;background:#e9ecef;">' +
                '<div class="progress-bar bg-secondary font-weight-bold" title="pending ' + esc(pending) + '" style="width:' + pct(pending) + '%;font-size:12px;line-height:24px;overflow:visible;">' + (pct(pending) > 0 ? label(pending) : '') + '</div>' +
                '<div class="progress-bar bg-success font-weight-bold" title="ok ' + esc(ok) + '" style="width:' + pct(ok) + '%;font-size:12px;line-height:24px;overflow:visible;">' + (pct(ok) > 0 ? label(ok) : '') + '</div>' +
                '<div class="progress-bar bg-danger font-weight-bold" title="ko ' + esc(ko) + '" style="width:' + pct(ko) + '%;font-size:12px;line-height:24px;overflow:visible;">' + (pct(ko) > 0 ? label(ko) : '') + '</div>' +
            '</div>' +
            '<div class="small text-muted mt-1">' +
                '<span class="mr-3"><span class="text-secondary">&#9679;</span> pending ' + esc(pending) + '</span>' +
                '<span class="mr-3"><span class="text-success">&#9679;</span> ok ' + esc(ok) + '</span>' +
                '<span><span class="text-danger">&#9679;</span> ko ' + esc(ko) + '</span>' +
            '</div>'
        );
    }

    function statusBadge(status) {
        if (status === 'ok') return '<span class="badge badge-success">OK</span>';
        if (status === 'ko') return '<span class="badge badge-danger">KO</span>';
        return '<span class="badge badge-secondary">Pending</span>';
    }

    function reloadAll() {
        loadGroup();
        loadRules();
        loadMembers();
    }

    // --- Save (create or update) ---
    $('#group-save').on('click', function() {
        var payload = {
            name: $('#group-name').val().trim(),
            position: parseInt($('#group-position').val() || '0', 10),
            description: $('#group-description').val().trim()
        };
        if (!payload.name) { msg('Name is required'); return; }
        var url = isNew ? '/api/v1/groups' : '/api/v1/groups/' + groupId;
        var method = isNew ? 'POST' : 'PUT';
        $.ajax({ url: url, method: method, contentType: 'application/json', data: JSON.stringify(payload) })
            .done(function(resp) {
                if (isNew && resp && resp.id) {
                    window.location.href = '/web/rings/groups/' + resp.id;
                } else {
                    msg('Saved');
                    reloadAll();
                }
            })
            .fail(function() { msg('Failed to save group'); });
    });

    $('#group-delete').on('click', function() {
        if (!groupId) return;
        $('#group-delete-name').text(groupName || ('#' + groupId));
        $('#group-delete-confirm').val('');
        $('#group-delete-confirm-btn').prop('disabled', true);
        $('#group-delete-msg').text('');
        $('#group-delete-modal').modal('show');
    });

    // Enable the confirm button only while the typed name exactly matches.
    $('#group-delete-confirm').on('input', function() {
        var typed = $(this).val();
        var matches = typed.trim() === groupName;
        $('#group-delete-confirm-btn').prop('disabled', !matches);
        $('#group-delete-msg').text(matches ? '' : 'The name does not match.');
    });

    $('#group-delete-confirm-btn').on('click', function() {
        if ($(this).prop('disabled')) return;
        $.ajax({ url: '/api/v1/groups/' + groupId, method: 'DELETE' })
            .done(function() { window.location.href = '/web/rings/groups'; })
            .fail(function() { alert('Failed to delete group'); });
    });

    // --- Rules ---
    $('#rule-add').on('click', function() {
        if (isNew || !groupId) { alert('Save the group first'); return; }
        var matchOn = $('#rule-match-on').val();
        var tagKey = $('#rule-tag-key').val().trim();
        var namePattern = $('#rule-name-pattern').val().trim();
        // R3 — a rule must match on a tag (or a tag AND a name regex); a rule
        // based on the node name only is not allowed, and a tag/both rule needs a
        // tag key. Validate here so the admin gets a clear message instead of a
        // generic 400 from the server.
        if (tagKey === '') { alert('A tag key is required (the node cannot self-tag).'); return; }
        if (matchOn === 'both' && namePattern === '') { alert('Name regex is required when "Both" is selected.'); return; }
        var payload = {
            group_id: groupId,
            match_on: matchOn,
            name_pattern: namePattern,
            tag_key: tagKey,
            tag_value: $('#rule-tag-value').val().trim(),
            priority: parseInt($('#rule-priority').val() || '0', 10),
            enabled: $('#rule-enabled').val() === '1'
        };
        $.ajax({ url: '/api/v1/groups/' + groupId + '/rules', method: 'POST', contentType: 'application/json', data: JSON.stringify(payload) })
            .done(function() { loadRules(); })
            .fail(function() { alert('Failed to create rule'); });
    });

    rulesTable.on('click', '.rule-toggle', function() {
        var id = parseInt($(this).data('id'), 10);
        var enabled = $(this).data('enabled') === '1';
        $.get('/api/v1/groups/' + groupId + '/rules').done(function(rules) {
            var rule = (rules || []).filter(function(x) { return x.id === id; })[0];
            if (!rule) return;
            rule.enabled = enabled;
            $.ajax({ url: '/api/v1/groups/rules/' + id, method: 'PUT', contentType: 'application/json', data: JSON.stringify(rule) })
                .done(function() { loadRules(); })
                .fail(function() { alert('Failed to update rule'); });
        });
    });

    rulesTable.on('click', '.rule-delete', function() {
        var id = parseInt($(this).data('id'), 10);
        if (!confirm('Delete this rule?')) return;
        $.ajax({ url: '/api/v1/groups/rules/' + id, method: 'DELETE' })
            .done(function() { loadRules(); })
            .fail(function() { alert('Failed to delete rule'); });
    });

    // --- Members ---
    $('#member-force').on('click', function() {
        if (isNew || !groupId) { alert('Save the group first'); return; }
        var agent = $('#member-agent-id').val().trim();
        if (!agent) { alert('Agent ID is required'); return; }
        // R3 — forcing a node into a ring (out of quarantine / out of the auto
        // calculation) requires a justification; it is audited on the server.
        var reason = $('#member-reason').val().trim();
        if (!reason) { alert('A reason (justification) is required to force a node into a ring.'); return; }
        forceAgent(agent, reason);
    });

    membersTable.on('click', '.member-unforce', function() {
        var agent = $(this).data('agent');
        var forced = $(this).data('forced') === '1';
        if (forced) {
            $.ajax({ url: '/api/v1/agents/' + encodeURIComponent(agent) + '/group', method: 'PUT', contentType: 'application/json', data: JSON.stringify({ group_id: 0 }) })
                .done(function() { loadMembers(); })
                .fail(function() { alert('Failed to unforce node'); });
        } else {
            forceAgent(agent, 'auto -> pinned');
        }
    });

    function forceAgent(agent, reason) {
        $.ajax({ url: '/api/v1/agents/' + encodeURIComponent(agent) + '/group', method: 'PUT', contentType: 'application/json', data: JSON.stringify({ group_id: groupId, reason: reason }) })
            .done(function() { loadMembers(); })
            .fail(function() { alert('Failed to force node into group'); });
    }

    // --- Sync ---
    $('#group-sync').on('click', function() {
        if (isNew || !groupId) { alert('Save the group first'); return; }
        $.ajax({ url: '/api/v1/groups/' + groupId + '/sync', method: 'POST' })
            .done(function(resp) {
                var n = (resp && resp.synced) || 0;
                alert('Configuration refresh requested for ' + n + ' node(s).');
                loadMembers();
            })
            .fail(function() { alert('Failed to refresh group configuration'); });
    });

    loadGroup();
    loadRules();
    loadMembers();
});
