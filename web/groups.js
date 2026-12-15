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
    var network = null;

    function renderMap(groups) {
        var el = document.getElementById('groups-map');
        var empty = document.getElementById('groups-map-empty');
        if (!groups || groups.length === 0) {
            if (network) { network.destroy(); network = null; }
            empty.style.display = '';
            el.style.display = 'none';
            return;
        }
        empty.style.display = 'none';
        el.style.display = '';

        // Sort by position (deployment order) so the flow reads left -> right.
        var sorted = (groups || []).slice().sort(function(a, b) {
            return (a.position || 0) - (b.position || 0) || a.id - b.id;
        });

        var nodes = [];
        var edges = [];
        var flow = sorted.filter(function(g) { return !g.orphaned; });
        flow.forEach(function(g, i) {
            nodes.push({
                id: g.id,
                label: g.name + (g.member_count ? '\n(' + g.member_count + ' nodes)' : ''),
                title: g.description || g.name,
                level: i
            });
            if (i < flow.length - 1) {
                edges.push({ from: g.id, to: flow[i + 1].id, arrows: 'to' });
            }
        });
        // Built-in "Orphaned" group: standalone grey node(s), not part of the
        // deployment flow chain.
        sorted.filter(function(g) { return g.orphaned; }).forEach(function(g) {
            nodes.push({
                id: g.id,
                label: g.name + (g.member_count ? '\n(' + g.member_count + ' nodes)' : ''),
                title: 'Nodes not in any group (non-deletable, default group)',
                level: flow.length,
                color: { background: '#e9ecef', border: '#868e96' },
                font: { color: '#40474f' }
            });
        });

        var data = {
            nodes: new vis.DataSet(nodes),
            edges: new vis.DataSet(edges)
        };
        var options = {
            layout: {
                hierarchical: {
                    enabled: true,
                    direction: 'LR',
                    sortMethod: 'directed',
                    levelSeparation: 180,
                    nodeSpacing: 120,
                    treeSpacing: 40
                }
            },
            interaction: { hover: true, tooltipDelay: 150, dragView: true, zoomView: true },
            nodes: {
                shape: 'box',
                margin: 10,
                widthConstraint: { maximum: 220 },
                font: { size: 14, face: 'Segoe UI, sans-serif' }
            },
            edges: {
                smooth: { enabled: true, type: 'cubicBezier', forceDirection: 'horizontal' },
                color: { color: '#6c757d', highlight: '#0d6efd', hover: '#0d6efd' },
                arrows: { to: { enabled: true, scaleFactor: 0.6 } }
            },
            physics: false
        };

        if (network) { network.destroy(); }
        network = new vis.Network(el, data, options);
    }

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
                        esc('Nodes not assigned to any group (built-in, non-deletable)'),
                        '<a href="/web/nodes?group=orphaned" class="btn btn-outline-secondary btn-xs">View</a>'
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
            renderMap(groups);
        }).fail(function() { alert('Failed to load groups'); });
    }

    $('#groups-refresh').on('click', load);
    $('#map-refresh').on('click', load);
    load();
});