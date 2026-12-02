// notifications_page.js — page /web/admin/notifications.
// Consumes GET/PUT /api/v1/notifications (JWT via HttpOnly cookie).

(function() {
    'use strict';

    var state = { items: [], total: 0, offset: 0, limit: 20 };

    function esc(s) {
        if (s === null || s === undefined) return '';
        return String(s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function fmtDate(val) {
        if (!val) return '—';
        var d = new Date(val);
        if (isNaN(d.getTime())) return esc(val);
        var p = function(n) { return String(n).padStart(2, '0'); };
        return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
            ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
    }

    function sevBadge(sev) {
        var cls = sev === 'high' ? 'badge-danger' : (sev === 'medium' ? 'badge-warning' : 'badge-secondary');
        return '<span class="badge ' + cls + '">' + esc(sev || '—') + '</span>';
    }

    function statusBadge(status) {
        if (status === 'open') return '<span class="badge badge-danger">Open</span>';
        if (status === 'acknowledged') return '<span class="badge badge-success">Acknowl.</span>';
        return '<span class="badge badge-secondary">' + esc(status || '—') + '</span>';
    }

    function buildQuery(offset) {
        var q = [];
        var status = $('#sn-filter-status').val();
        var severity = $('#sn-filter-severity').val();
        if (status) q.push('status=' + encodeURIComponent(status));
        if (severity) q.push('severity=' + encodeURIComponent(severity));
        q.push('offset=' + offset);
        q.push('limit=' + state.limit);
        return q.join('&');
    }

    function load(offset) {
        if (typeof offset === 'number') state.offset = offset;
        $('#sn-count').html('<span class="spinner-border spinner-border-sm"></span> Loading…');
        $.ajax({
            url: '/api/v1/notifications?' + buildQuery(state.offset),
            method: 'GET',
            dataType: 'json',
            success: function(resp) {
                state.items = resp.notifications || [];
                state.total = resp.total || 0;
                state.offset = resp.offset || 0;
                render();
            },
            error: function(xhr) {
                $('#sn-count').html('<span class="text-danger">Load error: ' + esc(xhr.responseText || xhr.status) + '</span>');
            }
        });
    }

    function render() {
        var $tbody = $('#sn-tbody').empty();
        if (!state.items.length) {
            $tbody.html('<tr><td colspan="8" class="text-center text-muted">No security notifications.</td></tr>');
            $('#sn-count').text(state.total + ' notification(s).');
            renderPagination();
            return;
        }
        state.items.forEach(function(n) {
            var ackBtn = n.status === 'open'
                ? '<button class="btn btn-success btn-sm sn-ack" data-id="' + n.id + '">Acknowledge</button>'
                : '<button class="btn btn-outline-warning btn-sm sn-reopen" data-id="' + n.id + '">Reopen</button>';
            var $tr = $('<tr>');
            $tr.append($('<td>').html(sevBadge(n.severity)));
            $tr.append($('<td>').text(n.action || '—'));
            $tr.append($('<td>').text(n.actor || '—'));
            $tr.append($('<td>').text(n.details || '—'));
            $tr.append($('<td>').text(n.occurrence_count));
            $tr.append($('<td>').text(fmtDate(n.last_seen)));
            $tr.append($('<td>').html(statusBadge(n.status)));
            $tr.append($('<td>').html(ackBtn));
            $tbody.append($tr);
        });
        $('#sn-count').text(state.total + ' notification(s).');
        renderPagination();
    }

    function renderPagination() {
        var $p = $('#sn-pagination').empty();
        if (state.total <= state.limit) return;
        var prev = state.offset > 0;
        var next = (state.offset + state.limit) < state.total;
        var html = '<div class="d-flex justify-content-between align-items-center">';
        html += '<span class="text-muted">' + (state.offset + 1) + ' – ' + Math.min(state.offset + state.limit, state.total) + ' / ' + state.total + '</span>';
        html += '<div>';
        if (prev) html += '<button id="sn-prev" class="btn btn-outline-secondary btn-sm mr-1">Previous</button>';
        if (next) html += '<button id="sn-next" class="btn btn-outline-secondary btn-sm">Next</button>';
        html += '</div></div>';
        $p.html(html);
        $('#sn-prev').on('click', function() { load(Math.max(0, state.offset - state.limit)); });
        $('#sn-next').on('click', function() { load(state.offset + state.limit); });
    }

    function changeStatus(id, status) {
        $.ajax({
            url: '/api/v1/notifications/' + id,
            method: 'PUT',
            contentType: 'application/json',
            data: JSON.stringify({ status: status }),
            success: function() { load(state.offset); },
            error: function(xhr) {
                alert('Error: ' + (xhr.responseText || xhr.status));
            }
        });
    }

    $(document).ready(function() {
        if (window.location.pathname !== '/web/admin/notifications') return;
        $(document).on('click', '.sn-ack', function() { changeStatus($(this).attr('data-id'), 'acknowledged'); });
        $(document).on('click', '.sn-reopen', function() { changeStatus($(this).attr('data-id'), 'open'); });
        $('#sn-filter-apply').on('click', function() { state.offset = 0; load(0); });
        $('#sn-filter-reset').on('click', function() {
            $('#sn-filter-status').val('');
            $('#sn-filter-severity').val('');
            state.offset = 0;
            load(0);
        });
        $('#sn-refresh').on('click', function() { load(state.offset); });
        load(0);
    });
})();
