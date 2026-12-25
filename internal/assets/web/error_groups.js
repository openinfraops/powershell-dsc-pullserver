// error_groups.js — page /web/errors (DSC errors)
// The main table (error groups) is a server-side jQuery DataTable reading
// /api/v1/error_groups (pagination, sorting, search and the archived toggle are
// handled server-side). The JWT is sent automatically via the HttpOnly cookie
// (jwt_ajax.js).

const egState = {
    archived: false,
    detail: null,
    nodes: [],
};

function egIsAdmin() {
    return !!(window.currentUser && window.currentUser.role === 'admin');
}

function egEsc(s) {
    if (s === null || s === undefined) return '';
    return String(s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function egFmtDate(val) {
    if (!val) return '—';
    let d = new Date(val);
    if (isNaN(d.getTime())) return egEsc(val);
    let y = d.getFullYear();
    let m = String(d.getMonth()+1).padStart(2,'0');
    let day = String(d.getDate()).padStart(2,'0');
    let h = String(d.getHours()).padStart(2,'0');
    let min = String(d.getMinutes()).padStart(2,'0');
    return `${y}-${m}-${day} ${h}:${min}`;
}

function egStatusBadge(status) {
    const map = {
        open:     ['badge-warning', 'Open'],
        known:    ['badge-info', 'Known'],
        resolved: ['badge-success', 'Resolved'],
        reopened: ['badge-danger', 'Reopened'],
    };
    const entry = map[status] || ['badge-secondary', status || '—'];
    return `<span class="badge ${entry[0]}">${egEsc(entry[1])}</span>`;
}

function egDetectionBadges(g) {
    const parts = [];
    if (g.new) parts.push('<span class="badge badge-danger">New</span>');
    if (g.spike) parts.push('<span class="badge badge-danger">Spike</span>');
    if (g.after_deployment) parts.push('<span class="badge badge-primary">Post-deployment</span>');
    if (g.trend) parts.push(`<span class="badge badge-secondary" title="Trend">${egEsc(g.trend)}</span>`);
    if (g.detection_suppressed) parts.push('<span class="badge badge-light">Dismissed</span>');
    if (parts.length === 0) return '—';
    return parts.join(' ');
}

// --- Error-groups server-side DataTable ---

var egTable = null;

function egReload() {
    if (egTable) egTable.ajax.reload(null, false);
}

function egInitTable() {
    egTable = $('#eg-table').DataTable({
        processing: true,
        serverSide: true,
        ajax: {
            url: '/api/v1/error_groups',
            type: 'GET',
            data: function(d) {
                // Carry the page filters into the server-side request.
                d.status = $('#eg-filter-status').val() || '';
                d.category = $('#eg-filter-category').val().trim() || '';
                d.min_nodes = $('#eg-filter-minnodes').val() || 0;
                d.since = $('#eg-filter-since').val() || '';
                d.archived = egState.archived ? 'true' : 'false';
            }
        },
        order: [[8, 'desc']],
        pageLength: 25,
        lengthMenu: [10, 25, 50, 100],
        columns: [
            { data: 'fingerprint', render: function(data, type) { return '<code>' + egEsc((data || '').substring(0, 12)) + '…</code>'; } },
            { data: 'category', render: function(data) { return egEsc(data || '—'); } },
            {
                data: 'sample_message',
                render: function(data) {
                    // sample_message is HTML-escaped server-side, so insert it
                    // as pre-rendered HTML without double-escaping.
                    const s = data || '';
                    return s.length > 120 ? s.substring(0, 120) + '…' : (s || '');
                }
            },
            { data: 'status', render: function(data) { return egStatusBadge(data); } },
            { data: 'node_count', render: function(data) { return egEsc(data); } },
            { data: 'node_count_last_hour', render: function(data, type, row) { return egEsc(data + ' / ' + row.node_count_prev_hour); } },
            { data: null, render: function(data, type, row) { return egDetectionBadges(row); } },
            { data: 'first_seen', render: function(data) { return egFmtDate(data); } },
            { data: 'last_seen', render: function(data) { return egFmtDate(data); } },
            {
                data: null,
                orderable: false,
                searchable: false,
                render: function(data, type, row) {
                    if (!egIsAdmin()) return '—';
                    const label = row.archived ? 'Unarchive' : 'Archive';
                    const cls = row.archived ? 'btn-success' : 'btn-warning';
                    return '<button class="btn ' + cls + ' btn-sm eg-archive" data-fp="' + egEsc(row.fingerprint) + '" data-archived="' + (row.archived ? '1' : '0') + '">' + label + '</button>';
                }
            }
        ],
        createdRow: function(row, data) {
            $(row).attr('data-fp', egEsc(data.fingerprint));
            $(row).css('cursor', 'pointer');
        },
        drawCallback: function() {
            const info = this.api().page.info();
            $('#eg-count').text(info.recordsTotal + ' error group(s).');
        }
    });

    // Row click opens the detail modal (ignores the archive button, which stops
    // propagation).
    $('#eg-table tbody').off('click', 'tr').on('click', 'tr', function(e) {
        const $btn = $(e.target).closest('.eg-archive');
        if ($btn.length) return;
        const fp = $(this).attr('data-fp');
        if (fp) egOpenDetail(fp);
    });

    // Archive / unarchive from the row action button.
    $('#eg-table tbody').off('click', '.eg-archive').on('click', '.eg-archive', function(e) {
        e.stopPropagation();
        const fp = $(this).attr('data-fp');
        const toArchived = $(this).attr('data-archived') !== '1';
        if (!fp) return;
        if (!egIsAdmin()) { alert('Admin only.'); return; }
        egSetArchived(fp, toArchived);
    });
}

function egSetArchived(fp, archived) {
    $.ajax({
        url: '/api/v1/error_groups/' + encodeURIComponent(fp) + '/archive',
        method: 'PUT',
        contentType: 'application/json',
        data: JSON.stringify({ archived: archived }),
        success: function() {
            egReload();
        },
        error: function(xhr) {
            alert('Error: ' + (xhr.responseText || xhr.status));
        }
    });
}

function egToggleArchived() {
    egState.archived = !egState.archived;
    $('#eg-toggle-archived')
        .text(egState.archived ? 'Active Errors' : 'Archived Errors')
        .toggleClass('btn-outline-secondary', egState.archived)
        .toggleClass('btn-secondary', !egState.archived);
    if (egTable) {
        egTable.page(0).draw(false);
    } else {
        egReload();
    }
}

// --- Error-group detail modal ---

function egOpenDetail(fingerprint) {
    if (egIsAdmin()) {
        $('#eg-archive').show();
    }
    egState.detail = null;
    egState.nodes = [];
    $.ajax({
        url: '/api/v1/error_groups/' + encodeURIComponent(fingerprint),
        method: 'GET',
        dataType: 'json',
        success: function(g) {
            egState.detail = g;
            egRenderDetailModal();
        },
        error: function(xhr) {
            $('#eg-detail-body').html('<span class="text-danger">Error: ' + egEsc(xhr.responseText || xhr.status) + '</span>');
        }
    });
    $.ajax({
        url: '/api/v1/error_groups/' + encodeURIComponent(fingerprint) + '/nodes?limit=200',
        method: 'GET',
        dataType: 'json',
        success: function(resp) {
            egState.nodes = resp.nodes || [];
            egRenderDetailNodes();
        },
        error: function() { egState.nodes = []; egRenderDetailNodes(); }
    });
}

function egDetailHeaderHtml() {
    const g = egState.detail;
    const rows = [
        ['Fingerprint', '<code>' + egEsc(g.fingerprint) + '</code>'],
        ['Status', egStatusBadge(g.status)],
        ['Category', egEsc(g.category || '—')],
        ['Resource type', egEsc(g.resource_type || '—')],
        ['Affected nodes', String(g.node_count)],
        ['Detection', egDetectionBadges(g)],
        ['1h / previous 1h', g.node_count_last_hour + ' / ' + g.node_count_prev_hour],
        ['First seen', egFmtDate(g.first_seen)],
        ['Last seen', egFmtDate(g.last_seen)],
        ['First config version', egEsc(g.first_config_version || '—')],
        ['Archived', g.archived ? 'Yes' : 'No'],
    ];
    if (g.status_changed_by) rows.push(['Modified on', egFmtDate(g.status_changed_at) + ' by ' + egEsc(g.status_changed_by)]);
    let html = '<table class="table table-bordered table-sm mb-3">';
    rows.forEach(function(r) {
        html += '<tr><th style="width:180px;">' + egEsc(r[0]) + '</th><td>' + r[1] + '</td></tr>';
    });
    html += '</table>';
    return html;
}

function egDetailBodyHtml() {
    const g = egState.detail;
    let html = egDetailHeaderHtml();
    html += '<h6>Message</h6><pre style="white-space:pre-wrap;background:#f4f4f4;border-radius:4px;padding:10px;max-height:160px;overflow:auto;">' + (g.sample_message || '') + '</pre>';
    html += '<h6 class="mt-3">Note</h6>';
    if (egIsAdmin()) {
        html += '<textarea id="eg-note-input" class="form-control form-control-sm" rows="3" placeholder="Triage note…">' + egEsc(g.note || '') + '</textarea>';
    } else {
        html += '<div>' + (g.note ? egEsc(g.note) : '<em class="text-muted">No note.</em>') + '</div>';
    }
    html += '<h6 class="mt-3">Affected nodes</h6><div id="eg-nodes-block"></div>';
    return html;
}

function egRenderDetailModal() {
    if (!egState.detail) return;
    const g = egState.detail;
    $('#eg-detail-title').text('Error — ' + (g.category || ''));
    $('#eg-detail-body').html(egDetailBodyHtml());
    // Re-renders the nodes if their response arrived before the detail (race
    // possible between the two AJAX calls of egOpenDetail).
    egRenderDetailNodes();
    let footer = '<button type="button" class="btn btn-outline-secondary btn-sm" data-dismiss="modal">Close</button>';
    if (egIsAdmin()) {
        footer += '<button id="eg-archive" class="btn btn-warning btn-sm ml-1">' + (g.archived ? 'Unarchive' : 'Archive') + '</button>';
        footer += '<button id="eg-status-known" class="btn btn-info btn-sm ml-1">Mark as known</button>';
        footer += '<button id="eg-status-resolved" class="btn btn-success btn-sm ml-1">Resolve</button>';
        footer += '<button id="eg-status-open" class="btn btn-warning btn-sm ml-1">Reopen</button>';
        footer += '<button id="eg-save" class="btn btn-primary btn-sm ml-1">Save</button>';
    }
    $('#eg-detail-footer').html(footer);
    $('#eg-detail-modal').modal('show');
    if (egIsAdmin()) {
        $('#eg-status-known').on('click', function() { egChangeStatus('known'); });
        $('#eg-status-resolved').on('click', function() { egChangeStatus('resolved'); });
        $('#eg-status-open').on('click', function() { egChangeStatus('open'); });
        $('#eg-save').on('click', function() { egChangeStatus(null); });
        $('#eg-archive').on('click', function() {
            egSetArchived(g.fingerprint, !g.archived);
        });
    }
}

function egRenderDetailNodes() {
    const $nodes = $('#eg-nodes-block');
    if (!$nodes.length) return;
    if (!egState.nodes.length) {
        $nodes.html('<em class="text-muted">No nodes registered for this group.</em>');
        return;
    }
    let html = '<table class="table table-bordered table-sm"><thead><tr><th>Node</th><th>Occurrences</th><th>First</th><th>Last</th></tr></thead><tbody>';
    egState.nodes.forEach(function(o) {
        var nodeLabel = o.NodeName || o.node_name || o.NodeID || o.node_id;
        html += '<tr><td>' + egEsc(nodeLabel) + '</td><td>' + egEsc(String(o.Count || o.count)) + '</td><td>' + egFmtDate(o.FirstSeen || o.first_seen) + '</td><td>' + egFmtDate(o.LastSeen || o.last_seen) + '</td></tr>';
    });
    html += '</tbody></table>';
    $nodes.html(html);
}

function egChangeStatus(status) {
    const g = egState.detail;
    if (!g) return;
    const note = (typeof $('#eg-note-input').val() === 'string') ? $('#eg-note-input').val() : g.note;
    const body = { status: status || g.status, note: note || '' };
    $.ajax({
        url: '/api/v1/error_groups/' + encodeURIComponent(g.fingerprint),
        method: 'PUT',
        contentType: 'application/json',
        data: JSON.stringify(body),
        success: function() {
            egReload();
            egOpenDetail(g.fingerprint);
        },
        error: function(xhr) {
            alert('Error: ' + (xhr.responseText || xhr.status));
        }
    });
}

// --- Configuration drift events (GET /api/v1/drift_events) ---

// The drift badge helpers return jQuery elements so the caller can append them
// with .append() — no untrusted status/type value ever reaches an .html() sink.
function dgStatusBadge(status) {
    const map = {
        open:     ['badge-warning', 'Open'],
        resolved: ['badge-success', 'Resolved'],
    };
    const entry = map[status] || ['badge-secondary', status || '—'];
    return $('<span>').addClass('badge ' + entry[0]).text(entry[1]);
}

function dgTypeBadge(t) {
    if (t === 'regression') return $('<span>').addClass('badge badge-danger').text('Regression');
    if (t === 'flip') return $('<span>').addClass('badge badge-warning').text('Flip');
    return $('<span>').addClass('badge badge-secondary').text(t || '—');
}

function dgLoadDrift() {
    const status = $('#dg-filter-status').val();
    const url = '/api/v1/drift_events?limit=200' + (status ? '&status=' + encodeURIComponent(status) : '');
    $('#dg-count').html('<span class="spinner-border spinner-border-sm"></span> Loading…');
    $.ajax({
        url: url,
        method: 'GET',
        dataType: 'json',
        success: function(resp) {
            const events = resp.events || [];
            const $tbody = $('#dg-tbody').empty();
            if (!events.length) {
                $tbody.html('<tr><td colspan="9" class="text-center text-muted">No drift events.</td></tr>');
                $('#dg-count').text('0 drift event(s).');
                return;
            }
            events.forEach(function(e) {
                const resource = e.resource_name || e.resource_id || '—';
                const tr = $('<tr>');
                tr.append($('<td>').text(e.node_name || '—'));
                tr.append($('<td>').append($('<code>').text(resource)));
                tr.append($('<td>').text(e.instance_name || '—'));
                tr.append($('<td>').text(e.module_name || '—'));
                tr.append($('<td>').append(dgTypeBadge(e.drift_type)));
                tr.append($('<td>').text(e.transition_count));
                tr.append($('<td>').append(dgStatusBadge(e.status)));
                tr.append($('<td>').text(egFmtDate(e.first_seen)));
                tr.append($('<td>').text(egFmtDate(e.last_seen)));
                $tbody.append(tr);
            });
            $('#dg-count').text(events.length + ' drift event(s).');
        },
        error: function(xhr) {
            $('#dg-count').html('<span class="text-danger">Load error: ' + egEsc(xhr.responseText || xhr.status) + '</span>');
        }
    });
}

$(document).ready(function() {
    egInitTable();
    // Filter controls re-query the table (server side), resetting to page 1.
    $('#eg-filter-apply').on('click', function() { if (egTable) egTable.page(0).draw(false); });
    $('#eg-filter-reset').on('click', function() {
        $('#eg-filter-status').val('');
        $('#eg-filter-category').val('');
        $('#eg-filter-minnodes').val('0');
        $('#eg-filter-since').val('');
        if (egTable) egTable.page(0).draw(false);
    });
    $('#eg-refresh').on('click', function() { egReload(); });
    $('#eg-toggle-archived').on('click', function() { egToggleArchived(); });
    // Typing in a filter field also triggers filtering.
    $('#eg-filter-category').on('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); if (egTable) egTable.page(0).draw(false); } });
    $('#eg-filter-minnodes').on('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); if (egTable) egTable.page(0).draw(false); } });
    $('#dg-refresh').on('click', function() { dgLoadDrift(); });
    $('#dg-filter-status').on('change', function() { dgLoadDrift(); });
    dgLoadDrift();
});
