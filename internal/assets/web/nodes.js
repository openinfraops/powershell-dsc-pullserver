$(document).ready(function() {
    var viewMode = 'active'; // 'active' | 'deleted' (trash)
    var staleFilter = false; // "silent nodes" filter
    var certFilter = false;  // "at-risk certificates" filter
    var orphanFilter = false; // "orphaned (group)" filter
    var deployFilter = '';   // deployment filter (config_apply_state)
    var quarantineFilter = false; // "quarantined (no tag)" filter (R3)
    var tagFilter = { key: '', value: '' };
    var selected = {}; // agent_id -> true, persisted across pages
    var STALE_DAYS = 7;
    var CERT_EXPIRING_DAYS = 30;

    // --- Helpers -------------------------------------------------------------

    function esc(text) {
        if (text === null || text === undefined) return '';
        return String(text)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    // Parses a date stored as "YYYY-MM-DD HH:MM:SS" (UTC) into a JS Date.
    function parseUtc(s) {
        if (!s) return null;
        var str = String(s).trim();
        // "YYYY-MM-DD[ T]HH:MM:SS[.f...][Z|z]" -> treated as UTC. DSC sends
        // sometimes a 7-digit fraction (.0000000Z) that Date() rejects;
        // we truncate it to 3 digits (milliseconds) for reliable parsing.
        var m = str.match(/^(\d{4}-\d{2}-\d{2})[\sT]+(\d{2}:\d{2}:\d{2})(?:\.(\d+))?(?:Z|z)?$/);
        if (m) {
            var frac = (m[3] || '').slice(0, 3);
            var iso = m[1] + 'T' + m[2] + (frac ? '.' + frac : '') + 'Z';
            var d = new Date(iso);
            return isNaN(d.getTime()) ? null : d;
        }
        // Format with explicit timezone (±HH:MM) or other ISO: native parsing.
        var d2 = new Date(str);
        return isNaN(d2.getTime()) ? null : d2;
    }

    function isStale(lastComm) {
        var d = parseUtc(lastComm);
        if (!d) return false;
        var cutoff = new Date(Date.now() - STALE_DAYS * 24 * 60 * 60 * 1000);
        return d < cutoff;
    }

    function formatDate(dateStr) {
        if (!dateStr) return '';
        var d = parseUtc(dateStr);
        if (!d) return esc(dateStr);
        return d.toLocaleString();
    }

    // Days remaining before certificate expiration (negative if already expired).
    function daysUntil(dateStr) {
        var d = parseUtc(dateStr);
        if (!d) return null;
        return Math.ceil((d.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
    }

    // Certificate status badge: expired / expiring soon / valid / absent.
    function certRender(data, type, row) {
        if (type === 'sort') return data || '';
        var notAfter = row.certificate_notafter || '';
        if (!notAfter) {
            return '<span class="badge bg-secondary text-light" title="No certificate">N/A</span>';
        }
        var days = daysUntil(notAfter);
        if (days === null || isNaN(days)) {
            return '<span class="badge bg-secondary text-light" title="Unparseable date">' + esc(notAfter) + '</span>';
        }
        if (days < 0) {
            return '<span class="badge bg-danger" title="Expired on ' + esc(notAfter) + '">Expired</span>';
        }
        if (days <= CERT_EXPIRING_DAYS) {
            return '<span class="badge bg-warning text-dark" title="Expires on ' + esc(notAfter) + '">' + days + ' d</span>';
        }
        return '<span class="badge bg-success" title="Expires on ' + esc(notAfter) + '">' + days + ' d</span>';
    }

    function agentsEndpoint() {
        return '/api/v1/agents';
    }

    function selectedIds() {
        return Object.keys(selected);
    }

    function updateBulkToolbar() {
        var count = selectedIds().length;
        $('#bulk-selection-count').text(count);
        if (count > 0) {
            $('#bulk-toolbar').show();
            $('#bulk-restore-btn').toggle(viewMode === 'deleted');
            // The trash/recompile/tag actions only apply to active nodes.
            var active = viewMode !== 'deleted';
            var isAdmin = window.currentUser && window.currentUser.role === 'admin';
            $('#bulk-recompile-btn').toggle(active);
            $('#bulk-tag-btn').toggle(active && isAdmin);
            $('#bulk-trash-btn').toggle(active);
        } else {
            $('#bulk-toolbar').hide();
        }
    }

    function clearSelection() {
        selected = {};
        $('.agent-select-checkbox').prop('checked', false);
        $('#select-all-rows').prop('checked', false);
        updateBulkToolbar();
    }

    function afterBulk(res) {
        var msg = 'Processed: ' + res.processed + ' / Failed: ' + res.failed;
        if(res.errors && res.errors.length) msg += '\n' + res.errors.join('\n');
        alert(msg);
        clearSelection();
        dataTable.ajax.reload(null, false);
    }

    function bulkPost(url) {
        var ids = selectedIds();
        if(!ids.length) return;
        $.ajax({
            url: url, method: 'POST', contentType: 'application/json',
            data: JSON.stringify({ agent_ids: ids }),
            success: function(res) { afterBulk(res); },
            error: function(xhr) { alert('Error: ' + (xhr.responseText || xhr.status)); }
        });
    }

    function bulkPut(url, extra) {
        var ids = selectedIds();
        if(!ids.length) return;
        var payload = { agent_ids: ids };
        $.extend(payload, extra);
        $.ajax({
            url: url, method: 'PUT', contentType: 'application/json',
            data: JSON.stringify(payload),
            success: function(res) { afterBulk(res); },
            error: function(xhr) { alert('Error: ' + (xhr.responseText || xhr.status)); }
        });
    }

    // --- Table (server-side) ------------------------------------------------

    function statusRender(data, type, row) {
        if (row.deleted_at) {
            return '<span class="badge bg-dark" style="min-width:60px;">Trash</span>';
        }
        var badge = window.Deployment.lastReport(row.deployment);
        if (isStale(row.last_communication)) {
            badge += ' <span class="badge bg-warning text-dark" style="min-width:60px;">Silent</span>';
        }
        if ((row.group_name || '') === 'Quarantine') {
            badge += ' <span class="badge bg-danger" style="min-width:60px;" title="No tag — never served a configuration (R3 quarantine)"><i class="fas fa-ban"></i> Quarantined</span>';
        }
        return badge;
    }

    function deploymentRender(data, type, row) {
        return window.Deployment.status(row.deployment);
    }

    function detailRender(data, type, row) {
        const isAdmin = window.currentUser && window.currentUser.role === 'admin';
        if (row.deleted_at) {
            let actions = `<a class='btn btn-outline-secondary btn-sm' href="/web/node/${encodeURIComponent(data)}">View</a>`;
            if (isAdmin) {
                actions = `<button class="btn btn-outline-success btn-sm mr-1 restore-agent-btn" data-id="${encodeURIComponent(data)}">Restore</button>` +
                          `<button class="btn btn-outline-danger btn-sm mr-1 purge-agent-btn" data-id="${encodeURIComponent(data)}">Purge</button>` + actions;
            }
            return actions;
        }
        return `<a class='btn btn-info btn-sm' href="/web/node/${encodeURIComponent(data)}">View</a>`;
    }

    // Syncs the URL with the state of the "at-risk certificates" filter (link
    // dashboard -> ?cert_at_risk=1). The filter becomes deterministic: when enabled, it
    // survives a reload; when disabled, the param is removed so the state
    // is not "re-imposed" by a URL that still carries cert_at_risk=1.
    function syncCertFilterUrl(enabled) {
        try {
            var url = new URL(window.location.href);
            if (enabled) {
                url.searchParams.set('cert_at_risk', '1');
            } else {
                url.searchParams.delete('cert_at_risk');
            }
            history.replaceState(null, '', url.toString());
        } catch (e) { /* malformed URL: ignore the sync. */ }
    }

    // Automatically enables the "at-risk certificates" filter if the URL contains
    // ?cert_at_risk=1 (link from the dashboard). The DataTable must be
    // initialized AFTER this setting: with serverSide, its first ajax request is
    // sent during initialization, so certFilter must already be true for
    // that request to carry the filter (otherwise the list is shown unfiltered and
    // stays that way for lack of reload).
    if (/[?&]cert_at_risk=1\b/.test(window.location.search)) {
        certFilter = true;
        $('#cert-filter-indicator').show();
        $('#cert-filter-btn').addClass('active');
    }

    // Automatically enables the "Orphaned" filter if the URL contains
    // ?group=orphaned (link from the groups page). Must be set before the
    // DataTable initialization so its first ajax request carries the filter.
    if (/[?&]group=orphaned\b/.test(window.location.search)) {
        orphanFilter = true;
        $('#orphan-filter-indicator').show();
        $('#orphan-filter-btn').addClass('active');
    }
    if (/[?&]group=quarantine\b/.test(window.location.search)) {
        quarantineFilter = true;
        $('#quarantine-filter-indicator').show();
        $('#quarantine-filter-btn').addClass('active');
    }

    var dataTable = $('#agents-table').DataTable({
        processing: true,
        serverSide: true,
        ajax: function(data, callback) {
            var params = {
                draw: data.draw,
                start: data.start,
                length: data.length,
                'search[value]': (data.search && data.search.value) || '',
                'order[0][column]': (data.order && data.order.length) ? data.order[0].column : 1,
                'order[0][dir]': (data.order && data.order.length) ? data.order[0].dir : 'asc'
            };
            if (viewMode === 'deleted') params.deleted = 'true';
            if (staleFilter) params.stale = 'true';
            if (deployFilter) params.config_apply_state = deployFilter;
            if (certFilter) params['cert_at_risk'] = 'true';
            if (orphanFilter) params['group'] = 'orphaned';
            if (quarantineFilter) params['group'] = 'quarantine';
            if (tagFilter.key && tagFilter.value) params['tag'] = tagFilter.key + ':' + tagFilter.value;
            $.ajax({
                url: agentsEndpoint(),
                type: 'GET',
                data: params,
                dataType: 'json',
                success: function(resp) { callback(resp); },
                error: function(xhr) { callback({ draw: data.draw, recordsTotal: 0, recordsFiltered: 0, data: [] }); }
            });
        },
        columns: [
            {
                data: null, orderable: false, searchable: false, width: '30px',
                render: function(data, type, row) {
                    var checked = selected[row.agent_id] ? ' checked' : '';
                    return '<input type="checkbox" class="agent-select-checkbox" value="' + esc(row.agent_id) + '"' + checked + '>';
                }
            },
            {
                data: 'node_name', title: 'Name',
                render: function(data) { return esc(data); }
            },
            {
                data: 'last_communication', title: 'Last Communication',
                render: function(data, type) { return type === 'sort' ? data : formatDate(data); }
            },
            {
                data: 'certificate_thumbprint', title: 'Thumbprint',
                render: function(data) { return data ? esc(data) : ''; }
            },
            { data: 'has_error_last_report', title: 'Last report', className: 'text-center', render: statusRender },
            {
                data: 'config_apply_state', title: 'Deployment', className: 'text-center',
                render: deploymentRender
            },
            {
                data: 'group_name', title: 'Group', orderable: false, className: 'text-center',
                render: function(data) {
                    if (!data) return '';
                    if (data === 'Orphaned') return '<span class="badge bg-secondary" title="Node is not in any group">Orphaned</span>';
                    if (data === 'Quarantine') return '<span class="badge bg-warning text-dark" title="No tag — never served a configuration (R3 quarantine)"><i class="fas fa-ban"></i> Quarantine</span>';
                    return esc(data);
                }
            },
            {
                data: 'certificate_notafter', title: 'Certificates', className: 'text-center',
                render: certRender
            },
            { data: 'agent_id', title: 'Detail', render: detailRender }
        ],
        order: [[1, 'asc']],
        pageLength: 25,
        lengthMenu: [10, 25, 50, 100]
    });

    $(window).on('resize', function() {
        $('#agents-table').DataTable().columns.adjust();
    });

    // --- Selection / bulk actions -------------------------------------------

    $(document).on('change', '.agent-select-checkbox', function() {
        var id = $(this).val();
        if (this.checked) selected[id] = true; else delete selected[id];
        updateBulkToolbar();
    });

    $('#select-all-rows').on('change', function() {
        var checked = this.checked;
        $('.agent-select-checkbox').each(function() {
            var id = $(this).val();
            if (checked) selected[id] = true; else delete selected[id];
        });
        $('.agent-select-checkbox').prop('checked', checked);
        updateBulkToolbar();
    });

    $('#bulk-recompile-btn').click(function() {
        bulkPost('/api/v1/agents/bulk/recompile');
    });
    $('#bulk-trash-btn').click(function() {
        if (!confirm('Move the selected nodes to trash?')) return;
        bulkPost('/api/v1/agents/bulk/trash');
    });
    $('#bulk-restore-btn').click(function() {
        if (!confirm('Restore the selected nodes from trash?')) return;
        bulkPost('/api/v1/agents/bulk/restore');
    });
    $('#bulk-tag-btn').click(function() {
        var key = prompt('Tag key (e.g. environment)');
        if (!key) return;
        var value = prompt('Tag value (e.g. production)');
        if (!value) return;
        bulkPut('/api/v1/agents/bulk/tags', { key: key, value: value });
    });
    $('#bulk-clear-btn').click(function() {
        clearSelection();
    });

    // --- Filters -------------------------------------------------------------

    // Deployment filter
    $('#deploy-filter').on('change', function() {
        deployFilter = $(this).val();
        dataTable.ajax.reload();
    });

    // "Silent nodes" filter
    $('#stale-filter-btn').click(function() {
        staleFilter = !staleFilter;
        $('#stale-filter-indicator').toggle(staleFilter);
        $(this).toggleClass('active', staleFilter);
        dataTable.ajax.reload(null, false);
    });

    // "At-risk certificates" filter (expired or expiring within N days)
    $('#cert-filter-btn').click(function() {
        certFilter = !certFilter;
        $('#cert-filter-indicator').toggle(certFilter);
        $(this).toggleClass('active', certFilter);
        syncCertFilterUrl(certFilter);
        dataTable.ajax.reload(null, false);
    });

    // "Orphaned" filter (nodes not in any group)
    $('#orphan-filter-btn').click(function() {
        orphanFilter = !orphanFilter;
        $('#orphan-filter-indicator').toggle(orphanFilter);
        $(this).toggleClass('active', orphanFilter);
        dataTable.ajax.reload(null, false);
    });

    // "Quarantined" filter (nodes with no tag, never served a config — R3)
    $('#quarantine-filter-btn').click(function() {
        quarantineFilter = !quarantineFilter;
        $('#quarantine-filter-indicator').toggle(quarantineFilter);
        $(this).toggleClass('active', quarantineFilter);
        dataTable.ajax.reload(null, false);
    });

    // Tag key options for the filter
    $.getJSON('/api/v1/agents/tags/options', function(resp) {
        var keys = (resp && resp.keys) || [];
        var html = '<option value="">(all)</option>';
        keys.forEach(function(k) { html += '<option value="' + esc(k) + '">' + esc(k) + '</option>'; });
        $('#tag-filter-key').html(html);
    });

    $('#tag-filter-apply').click(function() {
        tagFilter.key = $('#tag-filter-key').val();
        tagFilter.value = $('#tag-filter-value').val().trim();
        if (!tagFilter.key || !tagFilter.value) {
            alert('Choose a tag key and enter a value.');
            return;
        }
        dataTable.ajax.reload(null, false);
    });
    $('#tag-filter-clear').click(function() {
        tagFilter = { key: '', value: '' };
        $('#tag-filter-key').val('');
        $('#tag-filter-value').val('');
        dataTable.ajax.reload(null, false);
    });

    // --- Pre-enrollment ------------------------------------------------------

    // The pre-enrollment ("Add node") API is admin-only. Hide the action from
    // users without the admin role so the button is not offered to them. The
    // role is populated asynchronously by user_session.js, which dispatches
    // 'userReady' once window.currentUser is available.
    window.addEventListener('userReady', function() {
        if (!(window.currentUser && window.currentUser.role === 'admin')) {
            $('#preenroll-btn').hide();
        }
    });

    // The CSV export endpoint is admin-only (enforced server-side). Hide the
    // control from users without the admin role as a UI consistency measure; the
    // server-side check is the authority.
    window.addEventListener('userReady', function() {
        if (!(window.currentUser && window.currentUser.role === 'admin')) {
            $('#export-agents-csv-btn').hide();
        }
    });

    // The pre-enroll modal collects an optional set of tags (key/value pairs)
    // that are applied at enrollment. The backend accepts `tags` and also
    // enforces the SEC2/F31 overlap rule: if the tags would make the node match
    // more than one ring, it answers 409 with `confirm_overlap: true` and the
    // operator must confirm before the enrollment is persisted.
    var preenrollConfirmOverlap = false;
    var preenrollTags = []; // [{key, value}]

    // addTag appends a key/value tag and clears the "overlap confirmed" flag. A
    // change of tags invalidates any earlier confirmation, so a NEW overlap must
    // warn the operator again instead of being silently accepted (the node still
    // lands in the highest-priority ring, but a missing warning is a UX defect).
    // The key/value are trimmed (the calling handler also trims, this is
    // idempotent) so a whitespace-only tag is rejected. Returns true when a tag
    // was actually added.
    function addTag(key, value) {
        key = String(key == null ? '' : key).trim();
        value = String(value == null ? '' : value).trim();
        if (!key || !value) return false;
        preenrollTags.push({ key: key, value: value });
        preenrollConfirmOverlap = false;
        return true;
    }

    // removeTagAt removes the tag at index i and clears the overlap flag (see
    // addTag). Returns true when a tag was actually removed.
    function removeTagAt(i) {
        if (!(i >= 0 && i < preenrollTags.length)) return false;
        preenrollTags.splice(i, 1);
        preenrollConfirmOverlap = false;
        return true;
    }

    // recordOverlapWarning handles a 409 "confirm_overlap" response (SEC2/F31):
    // the first time an overlap is refused it flags the confirmation and returns
    // the message to show. A subsequent identical 409 (flag already set) returns
    // null so the earlier warning is not re-issued. Pure: only mutates
    // preenrollConfirmOverlap.
    function recordOverlapWarning(orig) {
        if (orig && orig.confirm_overlap && !preenrollConfirmOverlap) {
            preenrollConfirmOverlap = true;
            return 'These tags would match more than one ring (' +
                (orig.matched_rings || []).join(', ') +
                '). Submit again to confirm the overlap.';
        }
        return null;
    }

    function renderPreenrollTags() {
        var container = $('#preenroll-tags-selected');
        if (!container.length) return;
        container.html('');
        preenrollTags.forEach(function(tag, i) {
            container.append(
                '<span class="badge badge-secondary mr-1 mb-1">' +
                esc(tag.key) + '=' + esc(tag.value) +
                ' <a href="#" class="text-white ml-1 preenroll-tag-remove" data-index="' + i + '">&times;</a>' +
                '</span>'
            );
        });
    }

    $('#preenroll-tag-add').click(function() {
        var key = $('#preenroll-tag-key').val().trim();
        var value = $('#preenroll-tag-value').val().trim();
        if (addTag(key, value)) {
            $('#preenroll-tag-key').val('');
            $('#preenroll-tag-value').val('');
            renderPreenrollTags();
        }
    });

    $(document).on('click', '.preenroll-tag-remove', function(e) {
        e.preventDefault();
        if (removeTagAt(parseInt($(this).data('index'), 10))) {
            renderPreenrollTags();
        }
    });

    $('#preenroll-btn').click(function() {
        $('#preenrollModal').modal('show');
    });
    // Reset the collected tags whenever the modal is dismissed (Cancel, close,
    // or a successful submit) so a later re-open starts from a clean state.
    $('#preenrollModal').on('hidden.bs.modal', function() {
        preenrollTags = [];
        preenrollConfirmOverlap = false;
        renderPreenrollTags();
    });
    $('#preenroll-submit').click(function() {
        var nodeName = $('#preenroll-node-name').val();
        if (!nodeName) {
            $('#preenroll-error').text('Node name is required');
            return;
        }
        $('#preenroll-error').text('');
        $.ajax({
            url: '/api/v1/agents/preenroll',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({
                node_name: nodeName,
                tags: preenrollTags,
                confirm_overlap: preenrollConfirmOverlap
            }),
            success: function(data) {
                $('#preenrollModal').modal('hide');
                $('#preenroll-node-name').val('');
                preenrollTags = [];
                preenrollConfirmOverlap = false;
                renderPreenrollTags();
                dataTable.ajax.reload(null, false);
            },
            error: function(xhr) {
                var msg = xhr.responseText || 'Error';
                var orig = xhr.responseJSON;
                var warn = recordOverlapWarning(orig);
                if (warn) msg = warn;
                $('#preenroll-error').text(msg);
            }
        });
    });

    // --- Trash ---------------------------------------------------------------

    $('#toggle-trash-btn').click(function() {
        viewMode = viewMode === 'deleted' ? 'active' : 'deleted';
        clearSelection();
        dataTable.ajax.reload(null, false);
        if (viewMode === 'deleted') {
            $(this).html('<i class="fas fa-server"></i> View active nodes');
            $('#purge-trash-btn').show();
        } else {
            $(this).html('<i class="fas fa-trash"></i> View trash');
            $('#purge-trash-btn').hide();
        }
    });

    // The purge runs in the background: show its outcome when it ends.
    function waitForPurge() {
        $.get('/api/v1/scheduler/tasks')
            .done(function(tasks) {
                const task = (tasks || []).find(function(t) { return t.task_name === 'agent_purge'; });
                if (task && task.running) {
                    setTimeout(waitForPurge, 1000);
                    return;
                }
                const failed = task && task.last_status === 'error';
                alert((failed ? 'Purge error: ' : '') + ((task && task.last_message) || 'Trash purged.'));
                dataTable.ajax.reload(null, false);
            })
            .fail(function(xhr) {
                alert('Purge error: ' + (xhr.responseText || xhr.status));
            });
    }

    $('#purge-trash-btn').click(function() {
        if (!confirm('Permanently purge all trashed nodes beyond the retention period?')) return;
        $.ajax({
            url: '/api/v1/scheduler/agent-purge/run',
            method: 'POST',
            success: function() {
                waitForPurge();
            },
            error: function(xhr) {
                alert('Purge error: ' + (xhr.responseText || xhr.status));
            }
        });
    });

    // Restore an individual node from the trash (admin)
    $(document).on('click', '.restore-agent-btn', function() {
        const id = $(this).data('id');
        if (!id) return;
        if (!confirm('Restore this node from trash?')) return;
        $.ajax({
            url: '/api/v1/agents/' + encodeURIComponent(id) + '/restore',
            method: 'POST',
            success: function() {
                dataTable.ajax.reload(null, false);
            },
            error: function(xhr) {
                alert('Restore error: ' + (xhr.responseText || xhr.status));
            }
        });
    });

    // Permanently purge an individual node from the trash, bypassing retention
    // (admin). Irreversible, so the row is removed from the trash view directly.
    $(document).on('click', '.purge-agent-btn', function() {
        const id = $(this).data('id');
        if (!id) return;
        if (!confirm('Permanently delete this node now, bypassing the retention period? This cannot be undone.')) return;
        $.ajax({
            url: '/api/v1/agents/' + encodeURIComponent(id) + '/purge',
            method: 'POST',
            success: function() {
                dataTable.ajax.reload(null, false);
            },
            error: function(xhr) {
                alert('Purge error: ' + (xhr.responseText || xhr.status));
            }
        });
    });

    // --- CSV export ----------------------------------------------------------

    $('#export-agents-csv-btn').click(function() {
        var url = '/api/v1/agents/export?deleted=' + (viewMode === 'deleted' ? 'true' : 'false');
        if (staleFilter) url += '&stale=true';
        if (certFilter) url += '&cert_at_risk=true';
        if (tagFilter.key && tagFilter.value) url += '&tag=' + encodeURIComponent(tagFilter.key + ':' + tagFilter.value);
        var xhr = new XMLHttpRequest();
        xhr.open('GET', url, true);
        xhr.responseType = 'blob';
        xhr.onload = function() {
            if(xhr.status === 200) {
                var blob = xhr.response;
                var link = document.createElement('a');
                link.href = window.URL.createObjectURL(blob);
                link.download = viewMode === 'deleted' ? 'agents_trash.csv' : 'agents_export.csv';
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);
            } else {
                alert('Export failed: ' + xhr.status);
            }
        };
        xhr.onerror = function() { alert('Export error'); };
        xhr.send();
    });

    // Test hook (node --test + jsdom): exposes the pure pre-enrollment tag-editor
    // state transitions so the suite can assert on add/remove/overlap behaviour
    // without a full DOM + DataTables harness. Guarded by a flag that production
    // never sets, so it is a no-op in the shipped page.
    if (window.__ENABLE_TEST_HOOKS__) {
        window.__test = window.__test || {};
        window.__test.preenroll = {
            addTag: addTag,
            removeTagAt: removeTagAt,
            recordOverlapWarning: recordOverlapWarning,
            getTags: function () { return preenrollTags.slice(); },
            getConfirmOverlap: function () { return preenrollConfirmOverlap; },
            setConfirmOverlap: function (v) { preenrollConfirmOverlap = !!v; }
        };
    }
});
