// notifications.js — top-right notification tray.
// Consumes GET /api/v1/notifications/summary (JWT via HttpOnly cookie) and
// acknowledges security notifications via PUT /api/v1/notifications/{id}.
// The dropdown lists the open error groups (for every authenticated user) and
// the open security notifications (admins only, with an inline Acknowledge
// action). The "Open errors" / "Security review" section headers are links to
// their pages, like the Nutanix-style notification tray. Each item carries a
// type icon (error triangle vs shield) before its badge.

(function() {
    'use strict';

    var POLL_MS = 30000;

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

    function severityBadge(sev) {
        var cls = sev === 'high' ? 'badge-danger' : (sev === 'medium' ? 'badge-warning' : 'badge-secondary');
        return '<span class="badge ' + cls + '">' + esc(sev || '') + '</span>';
    }

    // Per-type icon placed before the badge so an error group and a security
    // event are visually distinguishable at a glance.
    function typeIcon(type) {
        if (type === 'error') {
            return '<i class="fas fa-exclamation-triangle text-warning mr-1"></i>';
        }
        return '<i class="fas fa-shield-alt text-danger mr-1"></i>';
    }

    function setBadge(total) {
        var badge = document.getElementById('notifBadge');
        if (!badge) return;
        if (total > 0) {
            badge.textContent = total > 99 ? '99+' : String(total);
            badge.style.display = '';
        } else {
            badge.style.display = 'none';
        }
    }

    function renderDropdown(data) {
        var menu = document.getElementById('notifMenu');
        if (!menu) return;

        var openErrors = data.open_errors || 0;
        var openSecurity = data.open_security || 0;
        var errors = Array.isArray(data.errors) ? data.errors : [];
        var security = Array.isArray(data.security) ? data.security : [];

        var html = '';
        html += '<div class="notif-header">Notifications</div>';

        // Errors section (all users): header links to /web/errors.
        html += '<a class="notif-row" href="/web/errors">' +
            '<span><i class="fas fa-exclamation-triangle text-warning mr-2"></i>Open errors</span>' +
            '<span class="badge badge-warning">' + openErrors + '</span></a>';
        if (errors.length === 0) {
            html += '<div class="notif-empty">No open errors.</div>';
        } else {
            errors.forEach(function(g) {
                html += '<div class="notif-item">' +
                    '<div class="notif-item-title">' + typeIcon('error') +
                    '<span class="badge badge-warning">' + esc(g.category || 'error') + '</span> ' +
                    '<span class="notif-action">' + esc(g.resource_type || '') + '</span></div>' +
                    '<div class="notif-item-sub">' + esc(g.sample_message) + '</div>' +
                    '<div class="d-flex justify-content-between align-items-center mt-1">' +
                    '<span class="text-muted small">' + fmtDate(g.last_seen) + '</span>' +
                    '<span class="text-muted small">' + g.node_count + ' node(s)</span>' +
                    '</div></div>';
            });
        }

        // Security section (admins only): header links to /web/admin/notifications.
        if (data.security) {
            html += '<a class="notif-row" href="/web/admin/notifications">' +
                '<span><i class="fas fa-shield-alt text-danger mr-2"></i>Security review</span>' +
                '<span class="badge badge-danger">' + openSecurity + '</span></a>';

            if (security.length === 0) {
                html += '<div class="notif-empty">No security events needing review.</div>';
            } else {
                security.forEach(function(n) {
                    html += '<div class="notif-item" data-id="' + n.id + '">' +
                        '<div class="notif-item-title">' + typeIcon('security') +
                        severityBadge(n.severity) + ' <span class="notif-action">' + esc(n.action) + '</span>' +
                        (n.occurrence_count > 1 ? ' <span class="text-muted">(x' + n.occurrence_count + ')</span>' : '') + '</div>' +
                        '<div class="notif-item-sub">' + esc(n.details) + '</div>' +
                        '<div class="d-flex justify-content-between align-items-center mt-1">' +
                        '<span class="text-muted small">' + fmtDate(n.last_seen) + '</span>' +
                        '<button class="btn btn-outline-secondary btn-sm notif-ack">Acknowledge</button>' +
                        '</div></div>';
                });
            }
        }

        menu.innerHTML = html;
    }

    function loadSummary() {
        fetch('/api/v1/notifications/summary', { credentials: 'same-origin' })
            .then(function(resp) {
                if (!resp.ok) throw new Error('summary failed');
                return resp.json();
            })
            .then(function(data) {
                var total = (data.open_errors || 0) + (data.open_security || 0);
                setBadge(total);
                renderDropdown(data);
            })
            .catch(function() {
                // Auth error or transient failure: keep the tray hidden.
                setBadge(0);
            });
    }

    // Acknowledge handling (delegated: buttons are re-rendered on each poll).
    document.addEventListener('click', function(ev) {
        var btn = ev.target.closest ? ev.target.closest('.notif-ack') : null;
        if (!btn) return;
        ev.preventDefault();
        ev.stopPropagation();
        var item = btn.closest('.notif-item');
        if (!item) return;
        var id = item.getAttribute('data-id');
        var btnEl = btn;
        btnEl.disabled = true;
        btnEl.textContent = '…';
        fetch('/api/v1/notifications/' + id, {
            method: 'PUT',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ status: 'acknowledged' })
        })
            .then(function(resp) {
                if (!resp.ok) throw new Error('ack failed');
                return loadSummary();
            })
            .catch(function() {
                btnEl.disabled = false;
                btnEl.textContent = 'Acknowledge';
            });
    });

    document.addEventListener('DOMContentLoaded', function() {
        // user_session.js dispatches 'userReady' on window after loading the
        // current user (role available for the admin security section).
        window.addEventListener('userReady', function() {
            var tray = document.getElementById('notifTray');
            if (tray) tray.style.display = '';
            loadSummary();
            setInterval(loadSummary, POLL_MS);
        });
    });
})();
