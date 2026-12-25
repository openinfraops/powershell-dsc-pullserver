// Deployment groups (rings) list page — the "Groups management" tab of the
// Deployment rings screen. Readable by any authenticated user; the "Edit" (per
// ring) and "New group" (header) controls are administrator-only. The admin role
// is populated asynchronously by user_session.js (window.currentUser /
// 'userReady'), so isAdmin is re-evaluated there and the table re-rendered.
function esc(text) {
    if (text === null || text === undefined) return '';
    return String(text)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

$(document).ready(function() {
    if (window.location.pathname !== '/web/rings/groups') {
        return;
    }

    var isAdmin = false;
    // Columns: Name | Membership priority | Members | Description | Actions.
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
                        esc('Nodes with no tag (never served a configuration; built-in, non-deletable)'),
                        '<a href="/web/nodes?group=quarantine" class="btn btn-outline-warning btn-xs">View</a>'
                    ]);
                    return;
                }
                var actions = '';
                if (isAdmin) {
                    actions = '<a href="/web/rings/groups/' + esc(g.id) + '" class="btn btn-outline-primary btn-xs">Edit</a>';
                }
                table.row.add([
                    esc(g.name),
                    esc(g.position),
                    esc(g.member_count),
                    esc(g.description || ''),
                    actions
                ]);
            });
            table.draw();
        }).fail(function() { alert('Failed to load groups'); });
    }

    $('#groups-refresh').on('click', load);
    load();

    // Re-render once the current user is known so an admin sees the Edit button
    // (and the header "New group" button is revealed by deployment_rings.js).
    window.addEventListener('userReady', function() {
        isAdmin = !!(window.currentUser && window.currentUser.role === 'admin');
        load();
    });
});
