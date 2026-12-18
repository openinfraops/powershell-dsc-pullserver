// Deployment groups list page.
function esc(text) {
    if (text === null || text === undefined) return '';
    return String(text)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

$(document).ready(function() {
    if (window.location.pathname !== '/web/admin/groups') {
        return;
    }

    var table = $('#groups-table').DataTable({ autoWidth: false, pageLength: 20, ordering: true, order: [[1, 'asc']] });

    function load() {
        $.get('/api/v1/groups').done(function(groups) {
            table.clear();
            (groups || []).forEach(function(g) {
                if (g.orphaned) {
                    table.row.add([
                        '<span class="badge bg-secondary">Orphaned</span> <span class="text-muted small">(default)</span>',
                        '<span class="text-muted">-</span>',
                        esc(g.member_count),
                        '<span class="text-muted">-</span>',
                        esc('Tagged nodes matching no ring rule (built-in, non-deletable, served last)'),
                        '<a href="/web/nodes?group=orphaned" class="btn btn-outline-secondary btn-xs">View</a>'
                    ]);
                    return;
                }
                if (g.quarantine) {
                    table.row.add([
                        '<span class="badge bg-warning">Quarantine</span> <span class="text-muted small">(no tag)</span>',
                        '<span class="text-muted">-</span>',
                        esc(g.member_count),
                        '<span class="text-muted">-</span>',
                        esc('Nodes with no tag (never served a configuration; built-in, non-deletable)'),
                        '<a href="/web/nodes?group=quarantine" class="btn btn-outline-warning btn-xs">View</a>'
                    ]);
                    return;
                }
                table.row.add([
                    esc(g.name),
                    esc(g.position),
                    esc(g.member_count),
                    esc(g.rule_count),
                    esc(g.description || ''),
                    '<a href="/web/admin/groups/' + g.id + '" class="btn btn-outline-primary btn-xs">Edit</a>'
                ]);
            });
            table.draw();
        }).fail(function() { alert('Failed to load groups'); });
    }

    $('#groups-refresh').on('click', load);
    load();
});
