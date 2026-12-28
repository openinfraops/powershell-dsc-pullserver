// web/deployment.js
// Shared rendering of a node's deployment status (computed by the server, see
// store.DeploymentStatuses). Loaded on every page via head.tmpl.
(function () {
    'use strict';
    // status -> [label, Bootstrap colour, chart colour]
    var STATUSES = {
        up_to_date: ['Up to date', 'success', '#28a745'],
        pending: ['Update pending', 'warning', '#ffc107'],
        failed: ['Failed', 'danger', '#dc3545'],
        drift: ['Drift', 'info', '#17a2b8'],
        quarantined: ['Quarantined', 'dark', '#343a40'],
        maintenance: ['Maintenance', 'secondary', '#adb5bd'],
        not_enrolled: ['Not enrolled', 'secondary', '#6c757d'],
        unknown: ['No configuration', 'light', '#dee2e6']
    };

    function esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }
    function badge(text, colour) {
        var dark = colour === 'warning' || colour === 'light' ? ' text-dark' : '';
        return '<span class="badge bg-' + colour + ' badge-' + colour + dark + '">' + esc(text) + '</span>';
    }
    function status(d) {
        if (!d || !d.status) { return ''; }
        var s = STATUSES[d.status] || [d.status, 'light'];
        return badge(s[0], s[1]) + (d.reason ? '<div class="small text-muted">' + esc(d.reason) + '</div>' : '');
    }
    // Result of the last report, never "pending".
    function lastReport(d) {
        if (!d || !d.last_report_status) { return badge('No report', 'light'); }
        var ok = String(d.last_report_status).toLowerCase() === 'success';
        return badge(ok ? 'Success' : d.last_report_status, ok ? 'success' : 'danger') +
            (d.last_report_at ? '<div class="small text-muted">' + esc(d.last_report_at) + ' UTC</div>' : '');
    }
    // The commit is only known for a MOF compiled from the repository.
    function version(checksum, date, commit) {
        if (!checksum) { return '<span class="text-muted">none</span>'; }
        return '<code title="' + esc(checksum) + '">' + esc(String(checksum).slice(0, 8)) + '</code>' +
            (commit ? ' <span class="small">commit <code title="' + esc(commit) + '">' + esc(String(commit).slice(0, 7)) + '</code></span>' : '') +
            (date ? ' <span class="small text-muted">' + esc(date) + ' UTC</span>' : '');
    }
    // Block of the node page: status, then target / served / applied versions.
    function details(d) {
        if (!d || !d.status) { return ''; }
        return '<div><strong>Deployment:</strong> ' + status(d) + '</div>' +
            '<div><strong>Last report:</strong> ' + lastReport(d) + '</div>' +
            '<table class="table table-sm mb-0"><tbody>' +
            '<tr><th>Target</th><td>' + version(d.target_checksum, d.target_date, d.target_commit) + '</td></tr>' +
            '<tr><th>Served</th><td>' + version(d.served_checksum, d.served_at, d.served_commit) + '</td></tr>' +
            '<tr><th>Applied</th><td>' + version(d.applied_checksum, d.applied_at, d.applied_commit) + '</td></tr>' +
            '</tbody></table>';
    }
    window.Deployment = { STATUSES: STATUSES, status: status, lastReport: lastReport, details: details };
})();
