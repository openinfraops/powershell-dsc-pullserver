function renderNodeActionBlock() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId || !state.agent) return '';
    const isAdmin = window.currentUser && window.currentUser.role === 'admin';
    const isDeleted = !!state.agent.deleted_at;
    let html = '';
    if (isDeleted) {
        // Node in the trash: it can only be restored (admin), or permanently
        // purged now, bypassing the configured retention period (admin).
        if (isAdmin) {
            html += '<button id="restore-node-btn" class="btn btn-success btn-sm mr-1">Restore this node</button>';
            html += '<button id="purge-node-btn" class="btn btn-danger btn-sm">Purge now (permanent)</button>';
        }
        return html;
    }
    // Recompute the configuration: admin only, visible when the config is stale.
    if (isAdmin && state.agent.needs_recompile) {
        html += '<button id="recompile-node-btn" class="btn btn-warning btn-sm mr-1">Recompute configuration</button>';
    }
    // Certificate renewal: admin only, requests "ASAP" (the node
    // is asked to present a new certificate at its next cycle).
    if (isAdmin) {
        if (state.agent.force_cert_rotation) {
            html += '<button id="cancel-rotate-cert-btn" class="btn btn-outline-info btn-sm mr-1">Rotation requested (cancel)</button>';
        } else {
            html += '<button id="rotate-cert-btn" class="btn btn-info btn-sm mr-1">Renew certificate</button>';
        }
    }
    // Persistence policy (#87): mark/unmark a persistent node, and
    // (for a persistent node) open a re-registration window or
    // approve a pending attempt. Admin only.
    if (isAdmin) {
        if (state.agent.persistent) {
            html += '<button id="unmark-persistent-btn" class="btn btn-outline-secondary btn-sm mr-1">Make non-persistent</button>';
            // The re-registration window is only honored in "window" mode
            // (dsc_settings.reregistration_mode). In any other mode opening a
            // window has no effect, so the action is hidden to avoid misleading
            // the operator.
            const reregMode = (state.dscSettings && state.dscSettings.reregistration_mode || 'deny').toLowerCase();
            if (reregMode === 'window') {
                html += '<button id="open-rereg-window-btn" class="btn btn-outline-warning btn-sm mr-1">Open re-registration window</button>';
            }
        } else {
            html += '<button id="mark-persistent-btn" class="btn btn-outline-secondary btn-sm mr-1">Make persistent</button>';
        }
        if (awaitsReregApproval(state.agent)) {
            html += '<button id="approve-rereg-btn" class="btn btn-success btn-sm mr-1">Approve re-registration</button>';
        }
        if (state.agent.pending_reregistration) {
            html += '<button id="reject-rereg-btn" class="btn btn-outline-danger btn-sm mr-1">Reject re-registration</button>';
        }
    }
    // Maintenance (#: freeze the node): enter/exit maintenance. Admin only.
    // A node in maintenance keeps its current config but is never assigned a
    // new one (GetDscAction answers OK while in maintenance).
    if (isAdmin) {
        if (state.agent.maintenance) {
            html += '<button id="exit-maintenance-btn" class="btn btn-outline-warning btn-sm mr-1">Exit maintenance</button>';
        } else {
            html += '<button id="enter-maintenance-btn" class="btn btn-warning btn-sm mr-1">Enter maintenance</button>';
        }
    }
    // Deletion: admin only.
    if (isAdmin) {
        html += '<button id="delete-node-btn" class="btn btn-danger btn-sm">Delete this node</button>';
    }
    return html;
}

// Info block about the maintenance freeze state: shows the reason and the
// timestamp the node entered maintenance, so the operator sees why a node is
// frozen (and for how long).
function renderMaintenanceBlock() {
    if (!state.agent) return '';
    const a = state.agent;
    if (!a.maintenance) return '';
    const reason = a.maintenance_reason || '';
    let html = '<div class="alert alert-warning py-2 px-3 mt-2" style="max-width:520px;">' +
        '<strong>🛠 In maintenance</strong>' +
        '<div class="small">The node keeps its current configuration but is not assigned any new/updated configuration while it is in maintenance.</div>';
    if (reason) html += '<div class="small mt-1"><strong>Reason:</strong> ' + escapeHtml(reason) + '</div>';
    if (a.maintenance_since) html += '<div class="small"><strong>Since:</strong> ' + escapeHtml(formatDateTime(a.maintenance_since)) + '</div>';
    html += '</div>';
    return html;
}

// Enter maintenance: requires a reason (recorded + audited).
$(document).on('click', '#enter-maintenance-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    const reason = window.prompt('Enter maintenance for this node?\n\nIt will keep its current configuration but will not be assigned any new one.\n\nReason (required):', '');
    if (reason === null) return;
    if (!reason.trim()) { showNodeMessage('A reason is required to enter maintenance.', 'error'); return; }
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/maintenance',
        type: 'PUT',
        contentType: 'application/json',
        data: JSON.stringify({ maintenance: true, reason: reason.trim() }),
        success: function() {
            showNodeMessage('Node entered maintenance.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Update error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Exit maintenance: the node becomes eligible again for new configurations.
$(document).on('click', '#exit-maintenance-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Exit maintenance for this node?\n\nIt will become eligible again for new configurations.')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/maintenance',
        type: 'PUT',
        contentType: 'application/json',
        data: JSON.stringify({ maintenance: false }),
        success: function() {
            showNodeMessage('Node exited maintenance.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Update error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// A re-registration awaits approval, either as a recorded request or, for a node
// put on hold by an earlier version, through its state.
function awaitsReregApproval(agent) {
    return !!agent.pending_reregistration || String(agent.state || '').toLowerCase() === 'pending_reregistration';
}

// Info block about the persistence / re-registration policy (#87):
// "pending approval" state and open re-registration window.
function renderReregBlock() {
    if (!state.agent) return '';
    const a = state.agent;
    let html = '';
    const pending = a.pending_reregistration;
    if (pending) {
        html += '<div class="alert alert-warning py-2 px-3 mt-2" style="max-width:520px;">' +
            '<strong>⏳ Pending re-registration approval</strong>' +
            '<div class="small">A machine asks to take the identity of this node. The node keeps working with its current certificate. Approve only if you recognise the request:</div>' +
            '<div class="small">Certificate: <code>' + escapeHtml(pending.certificate_thumbprint) + '</code> ' + escapeHtml(pending.certificate_subject) + '</div>' +
            '<div class="small">Agent id: <code>' + escapeHtml(pending.new_agent_id) + '</code></div>' +
            '<div class="small">IP: ' + escapeHtml(pending.ip_address) + ' · ' + escapeHtml(formatDateTime(pending.requested_at)) + '</div>' +
            '</div>';
    } else if (awaitsReregApproval(a)) {
        html += '<div class="alert alert-warning py-2 px-3 mt-2" style="max-width:520px;">' +
            '<strong>⏳ Pending re-registration approval</strong>' +
            '<div class="small">This node re-registered with another certificate; its configuration is not served until an admin approves it.</div>' +
            '</div>';
    }
    const reregMode = (state.dscSettings && state.dscSettings.reregistration_mode || 'deny').toLowerCase();
    if (reregMode === 'window' && a.reregistration_window_until) {
        html += '<div class="alert alert-info py-2 px-3 mt-2" style="max-width:520px;">' +
            '<strong>🪟 Re-registration window open until:</strong> ' + escapeHtml(formatDateTime(a.reregistration_window_until)) +
            '</div>';
    }
    return html;
}

function showNodeMessage(msg, type) {
    // type: 'success' | 'error' | 'info'
    let color = type === 'success' ? '#d4edda' : (type === 'error' ? '#f8d7da' : '#e2e3e5');
    let txtColor = type === 'success' ? '#155724' : (type === 'error' ? '#721c24' : '#383d41');
    $('#node-message-block').html('<div style="background:'+color+';color:'+txtColor+';padding:8px 12px;border-radius:4px;margin-bottom:8px;">'+escapeHtml(msg)+'</div>');
}

// Delete: opens a modal asking to retype the host name.
$(document).on('click', '#delete-node-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId || !state.agent) return;
    const requiredName = (state.agent.node_name || '').trim();
    $('#delete-required-name').text(requiredName);
    $('#delete-confirm-input').val('');
    $('#delete-node-confirm-btn').prop('disabled', true);
    $('#delete-node-modal').modal('show');
});

// Enables the "Delete permanently" button only if the host name has been retyped
// (case- and whitespace-insensitive comparison).
$(document).on('input', '#delete-confirm-input', function() {
    const requiredName = (state.agent && state.agent.node_name || '').trim();
    const typed = $(this).val().trim();
    if (requiredName && typed.toLowerCase() === requiredName.toLowerCase()) {
        $('#delete-node-confirm-btn').prop('disabled', false);
    } else {
        $('#delete-node-confirm-btn').prop('disabled', true);
    }
});

$(document).on('click', '#delete-node-confirm-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    const requiredName = (state.agent && state.agent.node_name || '').trim();
    const typed = $('#delete-confirm-input').val().trim();
    if (!requiredName || typed.toLowerCase() !== requiredName.toLowerCase()) {
        $('#delete-node-confirm-btn').prop('disabled', true);
        return;
    }
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId),
        type: 'DELETE',
        success: function() {
            $('#delete-node-modal').modal('hide');
            showNodeMessage('Node moved to trash.', 'success');
            setTimeout(function(){ window.location.href = '/web'; }, 1200);
        },
        error: function(xhr) {
            $('#delete-node-modal').modal('hide');
            showNodeMessage('Error deleting node: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Restore a node from the trash.
$(document).on('click', '#restore-node-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Restore this node from trash?')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/restore',
        type: 'POST',
        success: function() {
            showNodeMessage('Node restored.', 'success');
            setTimeout(function(){ window.location.reload(); }, 1000);
        },
        error: function(xhr) {
            showNodeMessage('Restore error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Permanently delete a node from the trash, bypassing the retention period.
$(document).on('click', '#purge-node-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Permanently delete this node now, bypassing the retention period? This cannot be undone.')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/purge',
        type: 'POST',
        success: function() {
            showNodeMessage('Node permanently deleted.', 'success');
            setTimeout(function(){ window.location.href = '/web/nodes'; }, 1000);
        },
        error: function(xhr) {
            showNodeMessage('Purge error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

$(document).on('click', '#recompile-node-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Recompute this node\'s configuration from the current tags?')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/recompile',
        type: 'POST',
        success: function() {
            showNodeMessage('Configuration recompute started.', 'success');
            let tries = 0;
            const poll = setInterval(function() {
                tries++;
                $.ajax({
                    url: '/api/v1/agents/' + encodeURIComponent(nodeId),
                    method: 'GET',
                    dataType: 'json',
                    success: function(agent) {
                        state.agent = agent;
                        renderAll();
                        if (!state.agent.needs_recompile || tries > 30) {
                            clearInterval(poll);
                            showNodeMessage(state.agent.needs_recompile ? 'Recompute still pending…' : 'Configuration recomputed.', state.agent.needs_recompile ? 'info' : 'success');
                        }
                    }
                });
            }, 5000);
        },
        error: function(xhr) {
            showNodeMessage('Recompute error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// "ASAP" certificate renewal request: raises force_cert_rotation.
$(document).on('click', '#rotate-cert-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Request certificate renewal for this node at its next cycle?')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/rotate-certificate',
        type: 'POST',
        success: function() {
            showNodeMessage('Certificate renewal request sent to the node.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Request error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Cancels the forced renewal request.
$(document).on('click', '#cancel-rotate-cert-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Cancel the certificate renewal request?')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/rotate-certificate',
        type: 'DELETE',
        success: function() {
            showNodeMessage('Renewal request cancelled.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Cancellation error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Marks the node as persistent (#87): its identity will be protected by the
// re-registration policy.
$(document).on('click', '#mark-persistent-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Mark this node as persistent?\n\nIts identity will be protected by the re-registration policy (its second registration with a different certificate thumbprint may be rejected).')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/persistent',
        type: 'PUT',
        contentType: 'application/json',
        data: JSON.stringify({ persistent: true }),
        success: function() {
            showNodeMessage('Node marked as persistent.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Update error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Unmarks the node (non-persistent): it becomes free to re-register
// without policy control.
$(document).on('click', '#unmark-persistent-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Remove persistent protection from this node?\n\nIt will no longer be gated by the re-registration policy.')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/persistent',
        type: 'PUT',
        contentType: 'application/json',
        data: JSON.stringify({ persistent: false }),
        success: function() {
            showNodeMessage('Persistent protection removed.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Update error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Opens a re-registration window (window mode): the persistent node
// can re-register within the next 4 hours.
$(document).on('click', '#open-rereg-window-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    const hours = window.prompt('Open a re-registration window for this persistent node.\n\nDuration in hours (default 4):', '4');
    if (hours === null) return;
    const h = parseInt(hours, 10);
    if (!h || h <= 0) { showNodeMessage('Invalid duration.', 'error'); return; }
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/reregistration-window',
        type: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({ hours: h }),
        success: function() {
            showNodeMessage('Re-registration window opened.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Update error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Approves a pending re-registration attempt of a persistent node:
// the configuration is served again.
$(document).on('click', '#approve-rereg-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Approve the pending re-registration of this node?')) return;
    const pending = state.agent && state.agent.pending_reregistration;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/approve-reregistration',
        type: 'POST',
        contentType: 'application/json',
        data: JSON.stringify({ certificate_thumbprint: pending ? pending.certificate_thumbprint : '' }),
        success: function(res) {
            // The node may have come back under another agent id.
            if (res && res.agent_id && res.agent_id !== nodeId) {
                window.location.href = window.location.href.replace(encodeURIComponent(nodeId), encodeURIComponent(res.agent_id));
                return;
            }
            showNodeMessage('Re-registration approved; configuration will be served again.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Approve error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Discards a pending re-registration: the node keeps its current identity.
$(document).on('click', '#reject-rereg-btn', function() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    if (!confirm('Reject the pending re-registration? The node keeps its current identity.')) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId) + '/reject-reregistration',
        type: 'POST',
        success: function() {
            showNodeMessage('Re-registration rejected.', 'success');
            refreshAgent();
        },
        error: function(xhr) {
            showNodeMessage('Reject error: ' + (xhr.responseText || xhr.status), 'error');
        }
    });
});

// Reloads the current agent and re-renders the page.
function refreshAgent() {
    const nodeId = getNodeIdFromUrl();
    if (!nodeId) return;
    $.ajax({
        url: '/api/v1/agents/' + encodeURIComponent(nodeId),
        method: 'GET',
        dataType: 'json',
        success: function(agent) {
            state.agent = agent;
            renderAll();
        },
        error: function() { /* the agent may have been deleted meanwhile */ }
    });
}
// node.js (frontend) for page /web/node/{id}

function getNodeIdFromUrl() {
    // Extracts the ID from the URL /web/node/{id}
    const match = window.location.pathname.match(/\/node\/([^\/]+)/);
    return match ? match[1] : null;
}


// --- React-like state and render functions ---
const state = {
    agent: null,
    lastReport: null,
    reports: [],
    error: null,
    tags: {},
    agentHistory: null,
    // Global DSC settings (GET /api/v1/dsc/settings, admin only). Used to gate
    // the "Open re-registration window" action on reregistration_mode=window
    // (a window is otherwise silently ignored by the policy -> misleading 403).
    dscSettings: null,
};

function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    const s = String(text);
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function renderAgentTags() {
    const isAdmin = window.currentUser && window.currentUser.role === 'admin';
    let html = '';
    if (!state.tags || Object.keys(state.tags).length === 0) {
        html = '<em>No tags</em>';
    } else {
        html = '<ul class="list-group mb-2" style="max-width:480px;">';
        for (const [k, values] of Object.entries(state.tags)) {
            if (Array.isArray(values)) {
                for (const v of values) {
                    html += `<li class="list-group-item py-1 px-2 d-flex justify-content-between align-items-center" style="font-size:0.97em;">
                        <span><span class="badge badge-secondary mr-2" style="font-size:0.93em;">${escapeHtml(k)}</span> <span>${escapeHtml(v)}</span></span>` + (isAdmin ? `<button class="btn btn-outline-danger btn-xs delete-tag-btn" data-key="${escapeHtml(k)}" data-value="${escapeHtml(v)}" style="padding:2px 8px;font-size:0.92em;">✕</button>` : '') + `
                    </li>`;
                }
            } else {
                html += `<li class="list-group-item py-1 px-2 d-flex justify-content-between align-items-center" style="font-size:0.97em;">
                    <span><span class="badge badge-secondary mr-2" style="font-size:0.93em;">${escapeHtml(k)}</span> <span>${escapeHtml(values)}</span></span>` + (isAdmin ? `<button class="btn btn-outline-danger btn-xs delete-tag-btn" data-key="${escapeHtml(k)}" data-value="${escapeHtml(values)}" style="padding:2px 8px;font-size:0.92em;">✕</button>` : '') + `
                </li>`;
            }
        }
        html += '</ul>';
    }
    return html;
}

function formatDateTime(ts) {
    if (!ts) return '';
    let d = new Date(ts);
    if (isNaN(d.getTime())) return String(ts);
    let y = d.getFullYear();
    let m = (d.getMonth()+1).toString().padStart(2,'0');
    let day = d.getDate().toString().padStart(2,'0');
    let h = d.getHours().toString().padStart(2,'0');
    let min = d.getMinutes().toString().padStart(2,'0');
    let s = d.getSeconds().toString().padStart(2,'0');
    return `${y}-${m}-${day} ${h}:${min}:${s}`;
}

function renderRebootInfo() {
    if (!state.agent) return '';
    const a = state.agent;
    if (!a.reboot_pending) return '';
    const since = formatDateTime(a.reboot_pending_since);
    const by = a.reboot_requested_by || '';
    const count = (a.reboot_request_count || 0);
    const loop = !!a.reboot_loop;
    let html = '<div class="alert ' + (loop ? 'alert-danger' : 'alert-warning') + ' py-2 px-3" style="max-width:520px;">';
    html += '<strong>' + (loop ? '⚠️ Reboot loop' : '🔄 Reboot requested') + '</strong>';
    html += '<ul class="mb-0 pl-3 mt-1" style="font-size:0.95em;">';
    if (since) html += '<li>Requested since: ' + escapeHtml(since) + '</li>';
    if (by) html += '<li>By: ' + escapeHtml(by) + '</li>';
    html += '<li>Consecutive reports: ' + count + '</li>';
    if (loop) html += '<li>The node does not seem to reboot despite repeated requests.</li>';
    html += '</ul></div>';
    return html;
}

function fillAgentInfo() {
    if (!state.agent) {
        $('#agent-name').text('Error loading');
        $('#agent-thumbprint').text('');
        $('#agent-lastcomm').text('');
        $('#agent-persistent').text('');
        $('#agent-persistent-badge').html('');
        $('#agent-rereg-block').html('');
        $('#agent-config-block').html('');
        $('#agent-reboot-block').html('');
        return;
    }
    let certExpRaw = state.agent.certificate_notafter || '';
    let certExp = certExpRaw;
    let daysLeft = '';
    if (certExpRaw) {
        let expDate = new Date(String(certExpRaw).replace(/\.(\d{3})\d+/, '.$1'));
        if (!isNaN(expDate.getTime())) {
            let y = expDate.getFullYear();
            let m = (expDate.getMonth()+1).toString().padStart(2,'0');
            let d = expDate.getDate().toString().padStart(2,'0');
            let h = expDate.getHours().toString().padStart(2,'0');
            let min = expDate.getMinutes().toString().padStart(2,'0');
            let s = expDate.getSeconds().toString().padStart(2,'0');
            certExp = `${y}-${m}-${d} ${h}:${min}:${s}`;
            let now = new Date();
            let diffMs = expDate - now;
            let diffDays = Math.ceil(diffMs / (1000 * 60 * 60 * 24));
            daysLeft = ` (${diffDays} day${diffDays === 1 ? '' : 's'} remaining)`;
        }
    }
    let lastCommRaw = state.agent.last_communication || '';
    let lastComm = lastCommRaw;
    if (lastCommRaw) {
        let dt = new Date(lastCommRaw);
        if (!isNaN(dt.getTime())) {
            let y = dt.getFullYear();
            let m = (dt.getMonth()+1).toString().padStart(2,'0');
            let d = dt.getDate().toString().padStart(2,'0');
            let h = dt.getHours().toString().padStart(2,'0');
            let min = dt.getMinutes().toString().padStart(2,'0');
            let s = dt.getSeconds().toString().padStart(2,'0');
            lastComm = `${y}-${m}-${d} ${h}:${min}:${s}`;
        }
    }
    $('#agent-name').text(state.agent.node_name || '');
    if (state.agent.deleted_at) {
        $('#agent-name').append(' <span class="badge bg-dark">Trash</span>');
    }
    $('#agent-thumbprint').text(certExp + daysLeft);
    $('#agent-lastcomm').text(lastComm);
    // Persistence status (#87): "persistent" = the node's identity is
    // protected by the re-registration policy.
    if (state.agent.persistent) {
        $('#agent-persistent').text('Yes');
        $('#agent-persistent-badge').html('<span class="badge badge-success">protected</span>');
    } else {
        $('#agent-persistent').text('No');
        $('#agent-persistent-badge').html('<span class="badge badge-secondary">not protected</span>');
    }
    $('#agent-rereg-block').html(renderReregBlock());
    $('#agent-maintenance-block').html(renderMaintenanceBlock());
    $('#agent-deployment').html(window.Deployment.details(state.agent.deployment));
    if (Array.isArray(state.agent.configurations) && state.agent.configurations.length > 0) {
        let html = `<strong>Associated configuration${state.agent.configurations.length > 1 ? 's' : ''}:</strong> ` +
            state.agent.configurations.map(c => `<span class="badge badge-info mr-1">${escapeHtml(c)}</span>`).join(' ');
        $('#agent-config-block').html(html);
    } else {
        $('#agent-config-block').html('');
    }
    $('#agent-reboot-block').html(renderRebootInfo());
}

function renderSelectedReport() {
    const report = state.selectedReport;
    if (!report) {
        return `<p><strong>Status:</strong> <span id="report-status">No report</span></p>
                <div><strong>Start Time:</strong> <span id="report-starttime"></span></div>
                <div><strong>Operation Type:</strong> <span id="report-operationtype"></span></div>
                <p><strong>Errors:</strong> <span id="report-errors"></span></p>
                <pre id="report-json" style="background:#eee; padding:10px;"></pre>`;
    }
    // Extract in/desired state resources from StatusData
    let resourcesInDesired = [];
    let resourcesNotInDesired = [];
    if (Array.isArray(report.StatusData) && report.StatusData.length > 0) {
        for (const sd of report.StatusData) {
            try {
                const obj = typeof sd === 'string' ? JSON.parse(sd) : sd;
                if (Array.isArray(obj.ResourcesInDesiredState)) {
                    resourcesInDesired = resourcesInDesired.concat(obj.ResourcesInDesiredState);
                }
                if (Array.isArray(obj.ResourcesNotInDesiredState)) {
                    resourcesNotInDesired = resourcesNotInDesired.concat(obj.ResourcesNotInDesiredState);
                }
            } catch(e) {}
        }
    }
    function renderResourceTable(resources, title) {
        if (!Array.isArray(resources) || resources.length === 0) return '';
        let cols = Object.keys(resources[0] || {});
        // Removes the StartDate, ModuleVersion, ResourceId and SourceInfo columns if present
        cols = cols.filter(c => c !== 'StartDate' && c !== 'ModuleVersion' && c !== 'ResourceId' && c !== 'SourceInfo');
        let html = `<p><strong>${title}</strong></p><table style="width:100%" class="table table-bordered table-sm"><thead><tr>`;
        html += cols.map(c => `<th>${escapeHtml(c)}</th>`).join('');
        html += '</tr></thead><tbody>';
        const isNotDesired = title.toLowerCase().includes('not in desired');
        for(const [rowIdx, res] of resources.entries()) {
            html += '<tr>' + cols.map(c => {
                if (c === 'ModuleName') {
                    let mod = res[c] || '';
                    let version = res['ModuleVersion'] || '';
                    if (mod) {
                        return `<td>${escapeHtml(mod)}${version ? '<span class="badge badge-info" style="font-size:90%; margin-left:6px;">' + escapeHtml(version) + '</span>' : ''}</td>`;
                    } else {
                        return `<td></td>`;
                    }
                } else if (c.toLowerCase() === 'error' && isNotDesired) {
                    let err = res[c] || '';
                    let shortErr = err.length > 60 ? err.substring(0, 60) + '…' : err;
                    let btn = err ? `<a href="#" class="show-error-modal" data-error="${encodeURIComponent(err)}" data-row="${rowIdx}">${escapeHtml(shortErr)}</a>` : '';
                    return `<td>${btn}</td>`;
                } else {
                    return `<td>${escapeHtml(res[c] || '')}</td>`;
                }
            }).join('') + '</tr>';
        }
        html += '</tbody></table>';
        return html;
    }
    // Status and generic info. A report without a status is not "unknown": the
    // agent regularly sends consistency checks (mof_applied=0) that legitimately
    // carry no status. Label them by their operation type rather than "Unknown".
    let operationType = report.OperationType || report.operationType || '';
    let statusValue = report.Status || report.status || '';
    let statusText = statusValue ? statusValue : (operationType || 'No status');
    let statusClass = '';
    if (statusValue.toLowerCase() === 'success') {
        statusClass = 'alert alert-success';
    } else if (statusValue) {
        statusClass = 'alert alert-danger';
    } else {
        statusClass = 'alert alert-secondary';
    }
    // Robust extraction of StartTime/EndTime
    let startTime = report.StartTime || report.startTime || '';
    let endTime = report.EndTime || report.endTime || '';
    if (!startTime && Array.isArray(report.StatusData) && report.StatusData.length > 0) {
        try {
            const statusObj = JSON.parse(report.StatusData[0]);
            startTime = statusObj.StartDate || '';
        } catch(e) {}
    }
    if (!startTime && typeof state.selectedReportIdx === 'number' && state.reports[state.selectedReportIdx]) {
        startTime = state.reports[state.selectedReportIdx].created_at || '';
    }

    // Restart flag requested by this report; the detail endpoint returns
    // "RebootRequested" (bool, DscReport), the summary returns "reboot_requested".
    let rebootRequested = false;
    if (typeof report.RebootRequested === 'boolean') {
        rebootRequested = report.RebootRequested;
    } else if (typeof report.reboot_requested === 'boolean') {
        rebootRequested = report.reboot_requested;
    } else if ('RebootRequested' in report) {
        rebootRequested = !!report.RebootRequested;
    }

    // Details/errors section
    let hasErrors = Array.isArray(report.Errors) && report.Errors.length > 0;
    let errorsHtml = '';
    if (hasErrors) {
        let table = '<table class="table table-bordered table-sm"><thead><tr>';
        let cols = [];
        try {
            const first = JSON.parse(report.Errors[0]);
            cols = Object.keys(first);
            table += cols.map(c => `<th>${escapeHtml(c)}</th>`).join('');
            table += '</tr></thead><tbody>';
            for(const errStr of report.Errors) {
                try {
                    const err = JSON.parse(errStr);
                    table += '<tr>' + cols.map(c => `<td>${escapeHtml(err[c] || '')}</td>`).join('') + '</tr>';
                } catch(e) {
                    table += `<tr><td colspan="${cols.length}">${escapeHtml(errStr)}</td></tr>`;
                }
            }
            table += '</tbody></table>';
        } catch(e) {
            table = report.Errors.map(x => escapeHtml(x)).join('<br>');
        }
        errorsHtml = `<p><strong>Errors:</strong></p>${table}`;
    }

    return `
        <div class="${statusClass}" style="padding:8px 12px;"><strong>Status:</strong> <span id="report-status">${escapeHtml(statusText)}</span></div>
        <div><strong>Start Time:</strong> <span id="report-starttime">${escapeHtml(startTime)}</span></div>
        <div><strong>End Time:</strong> <span id="report-endtime">${escapeHtml(endTime)}</span></div>
        <div><strong>Operation Type:</strong> <span id="report-operationtype">${escapeHtml(operationType)}</span></div>
        <div><strong>Reboot Requested:</strong> <span id="report-rebootreq">${rebootRequested ? 'Yes' : 'No'}</span></div>
        <hr>
        ${renderResourceTable(resourcesNotInDesired, 'Resources Not In Desired State (After apply)')}
        ${renderResourceTable(resourcesInDesired, 'Resources In Desired State (After apply)')}
        ${errorsHtml}
        <div style="margin-top:1em;">
            <button id="toggle-raw-json" class="btn btn-outline-secondary btn-sm" type="button" style="margin-bottom:5px;">Show raw data</button>
            <div id="raw-json-block" style="display:none; max-width:100%; overflow-x:auto;">
                <pre id="report-json" style="background:#eee; padding:10px;">${escapeHtml(JSON.stringify(report, null, 2))}</pre>
            </div>
        </div>
                <script>
                        $(function(){
                                $('#toggle-raw-json').off('click').on('click', function() {
                                        const block = $('#raw-json-block');
                                        if(block.is(':visible')) {
                                                block.slideUp(150);
                                                $(this).text('Show raw data');
                                        } else {
                                                block.slideDown(150);
                                                $(this).text('Hide raw data');
                                        }
                                });
                                // Detailed error modal handling
                                $(document).off('click', '.show-error-modal').on('click', '.show-error-modal', function(e) {
                                        e.preventDefault();
                                        var err = decodeURIComponent($(this).data('error'));
                                        if($('#errorDetailModal').length === 0) {
                                                var modalHtml = '<div class="modal fade" id="errorDetailModal" tabindex="-1" role="dialog" aria-labelledby="errorDetailModalLabel" aria-hidden="true">'+
                                                    '<div class="modal-dialog modal-lg" role="document">'+
                                                        '<div class="modal-content">'+
                                                            '<div class="modal-header bg-danger text-white">'+
                                                                '<h5 class="modal-title" id="errorDetailModalLabel">Full error</h5>'+ 
                                                                '<button type="button" class="close text-white" data-dismiss="modal" aria-label="Close">'+
                                                                    '<span aria-hidden="true">&times;</span>'+ 
                                                                '</button>'+ 
                                                            '</div>'+ 
                                                            '<div class="modal-body" id="errorDetailModalBody" style="background:#222;color:#fff;white-space:pre-wrap;font-family:monospace;font-size:1em;max-height:70vh;overflow:auto;border-radius:6px;padding:18px 16px;"></div>'+ 
                                                        '</div>'+ 
                                                    '</div>'+ 
                                                '</div>';
                                                $('body').append(modalHtml);
                                        }
                                        // Format JSON if possible
                                        let formatted = err;
                                        try {
                                                let obj = JSON.parse(err);
                                                formatted = JSON.stringify(obj, null, 2);
                                        } catch(e) {}
                                        $('#errorDetailModalBody').text(formatted);
                                        $('#errorDetailModal').modal('show');
                                });
                        });
                </script>
    `;
}

function renderReportsDropdown() {
    if (!Array.isArray(state.reports) || state.reports.length === 0) {
        return '<em>No report available.</em>';
    }
    let html = '<label for="report-select">Select a report:</label> ';
    html += '<select id="report-select" class="form-control form-control-sm" style="width:auto; display:inline-block; margin-left:10px;">';
    state.reports.forEach((rep, idx) => {
        const label = rep.created_at || '';
        let status = (rep.Status || rep.status || '').toLowerCase();
        let bgColor = '';
        if (status === 'success') {
            bgColor = 'background-color:#d4edda; color:#155724;'; // pale green
        } else if (status) {
            bgColor = 'background-color:#f8d7da; color:#721c24;'; // pale red
        } else {
            bgColor = 'background-color:#e9ecef; color:#495057;'; // light gray
        }
        html += `<option value="${idx}"${state.selectedReportIdx === idx ? ' selected' : ''} style="${bgColor}">${escapeHtml(label)}</option>`;
    });
    html += '</select>';
    return html;
}

function renderStatusHistory() {
    var canvas = document.getElementById('status-history-chart');
    if (!canvas) return;
    if (!Array.isArray(state.reports) || state.reports.length === 0) {
        if (window.statusHistoryChart) { window.statusHistoryChart.destroy(); window.statusHistoryChart = null; }
        $(canvas).hide();
        $('#status-history-empty').show();
        return;
    }
    $('#status-history-empty').hide();
    $(canvas).show();

    // Reports are sorted by created_at DESC: we put them back in chronological order.
    var reps = state.reports.slice().reverse();
    var labels = [];
    var colors = [];
    var tooltips = [];
    reps.forEach(function(rep) {
        var ts = rep.created_at || '';
        var rawStatus = (rep.Status || rep.status || '');
        var status = rawStatus.toLowerCase();
        labels.push(ts ? formatStatusDate(ts) : '');
        if (status === 'success') {
            colors.push('#28a745');
        } else if (status) {
            colors.push('#dc3545');
        } else {
            // Report without a status (e.g. a consistency check / mof_applied=0):
            // render neutral instead of marking it as a failure.
            colors.push('#adb5bd');
        }
        tooltips.push((rawStatus || 'No status') + '  ' + ts);
    });

    var ctx = canvas.getContext('2d');
    if (window.statusHistoryChart) { window.statusHistoryChart.destroy(); }
    window.statusHistoryChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                data: reps.map(function() { return 1; }),
                backgroundColor: colors,
                borderColor: colors,
                borderWidth: 1,
                borderRadius: 3,
                barPercentage: 0.75
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: {
                    callbacks: {
                        title: function(ctx) { return tooltips[ctx[0].dataIndex] || ''; },
                        label: function() { return ''; }
                    }
                }
            },
            scales: {
                y: { display: false, max: 1 },
                x: {
                    ticks: { maxRotation: 45, minRotation: 0, autoSkip: true, maxTicksLimit: 12 },
                    grid: { display: false }
                }
            }
        }
    });
}

function formatStatusDate(ts) {
    var t = String(ts).replace('T', ' ').replace('Z', '');
    if (/^\d{4}-\d{2}-\d{2}/.test(t)) {
        var d = new Date(t.replace(' ', 'T') + 'Z');
        if (!isNaN(d.getTime())) {
            return d.toLocaleDateString() + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        }
    }
    return ts;
}

function renderAgentHistory() {
    const isAdmin = window.currentUser && window.currentUser.role === 'admin';
    if (!isAdmin) {
        $('#agent-history-card').hide();
        return;
    }
    $('#agent-history-card').show();
    const entries = state.agentHistory;
    if (!Array.isArray(entries) || entries.length === 0) {
        $('#agent-history-block').html('<em>No modification history recorded for this node.</em>');
        return;
    }
    let html = '<table class="table table-sm table-bordered mb-0" style="font-size:0.92em;">' +
        '<thead><tr>' +
        '<th style="width:150px;">Date</th>' +
        '<th style="width:180px;">Actor</th>' +
        '<th style="width:120px;">Action</th>' +
        '<th>Details</th>' +
        '<th style="width:140px;">Source IP</th>' +
        '</tr></thead><tbody>';
    for (const e of entries) {
        html += '<tr>';
        html += '<td>' + escapeHtml(formatDateTime(e.created_at)) + '</td>';
        html += '<td>' + escapeHtml(e.user_email || '') + '</td>';
        html += '<td><span class="badge badge-secondary">' + escapeHtml(e.action || '') + '</span></td>';
        html += '<td>' + escapeHtml(e.details || '') + '</td>';
        html += '<td>' + escapeHtml(e.ip_address || '') + '</td>';
        html += '</tr>';
    }
    html += '</tbody></table>';
    $('#agent-history-block').html(html);
}

// Loads the global DSC settings (GET /api/v1/dsc/settings, admin only). They
// gate the re-registration-window action on reregistration_mode=window; the
// settings are not present in the per-agent payload, so we fetch them once and
// re-render when they arrive.
function loadDscSettings() {
    // The settings only drive an admin-only action. Non-admins must not call the
    // admin-only endpoint (it would be denied); the window button simply stays
    // hidden, which is the safe default.
    if (!window.currentUser || window.currentUser.role !== 'admin') {
        state.dscSettings = null;
        renderAll();
        return;
    }
    $.get('/api/v1/dsc/settings')
        .done(function(s) {
            state.dscSettings = s || {};
            renderAll();
        })
        .fail(function() {
            // Not admin (403) or endpoint unavailable: the window button is
            // hidden, which is the safe default.
            state.dscSettings = null;
            renderAll();
        });
}

// Reloads the node's change history (admin only). The block
// is only visible to an admin; we re-evaluate the visibility at each render and
// at the userReady signal (currentUser is populated asynchronously).
function loadAgentHistory() {
    const agentId = getNodeIdFromUrl();
    if (!agentId || !window.currentUser || window.currentUser.role !== 'admin') {
        return;
    }
    $.ajax({
        url: `/api/v1/agents/${encodeURIComponent(agentId)}/audit`,
        method: 'GET',
        dataType: 'json',
        success: function(entries) {
            state.agentHistory = entries || [];
            renderAgentHistory();
        },
        error: function() {
            state.agentHistory = [];
            renderAgentHistory();
        }
    });
}

function applyHistoryVisibility() {
    const isAdmin = window.currentUser && window.currentUser.role === 'admin';
    if (isAdmin) {
        $('#agent-history-card').show();
        if (state.agentHistory === null) {
            loadAgentHistory();
        }
    } else {
        $('#agent-history-card').hide();
    }
}

function renderAll() {
    fillAgentInfo();
    $('#agent-tags-block').html(renderAgentTags());
    $('#reports-dropdown-block').html(renderReportsDropdown());
    $('#last-report-block').html(renderSelectedReport());
    $('#node-action-block').html(renderNodeActionBlock());
    renderStatusHistory();
    applyTagFormVisibility();
    renderAgentHistory();
}

// Adding/removing tags is reserved for admins. window.currentUser is populated
// asynchronously (fetch /api/v1/my): we therefore re-evaluate the visibility at
// each render and especially at the userReady signal, otherwise the form stays hidden
// for an admin (race condition).
function applyTagFormVisibility() {
    if (window.currentUser && window.currentUser.role === 'admin') {
        $('#add-tag-form').show();
    } else {
        $('#add-tag-form').hide();
    }
}

$(document).ready(function() {
    const agentId = getNodeIdFromUrl();
    applyTagFormVisibility();
    applyHistoryVisibility();
    window.addEventListener('userReady', applyTagFormVisibility);
    window.addEventListener('userReady', applyHistoryVisibility);
    window.addEventListener('userReady', loadDscSettings);
    // Don't rewrite the HTML, just fill in the values
    renderAll();
    loadDscSettings();
    if (!agentId) {
        state.error = 'Agent ID not found in URL';
        renderAll();
        return;
    }
    // Load agent info (uses $.ajax to benefit from the global JWT config)
    $.ajax({
        url: `/api/v1/agents/${agentId}`,
        method: 'GET',
        dataType: 'json',
        success: function(agent) {
            state.agent = agent;
            renderAll();
        },
        error: function() {
            state.agent = null;
            renderAll();
        }
    });
    // Load tags
    $.ajax({
        url: `/api/v1/agents/${agentId}/tags`,
        method: 'GET',
        dataType: 'json',
        success: function(tags) {
            state.tags = tags || {};
            renderAll();
        },
        error: function() {
            state.tags = {};
            renderAll();
        }
    });
        // Add a tag
        $(document).on('submit', '#add-tag-form', function(e) {
            e.preventDefault();
            const key = $('#tag-key').val().trim();
            const value = $('#tag-value').val().trim();
            if (!key || !value) return;
            $.ajax({
                url: `/api/v1/agents/${agentId}/tags`,
                method: 'PUT',
                contentType: 'application/json',
                data: JSON.stringify({ key, value }),
                success: function() {
                    $('#tag-key').val('');
                    $('#tag-value').val('');
                    // Reload tags
                    $.ajax({
                        url: `/api/v1/agents/${agentId}/tags`,
                        method: 'GET',
                        dataType: 'json',
                        success: function(tags) {
                            state.tags = tags || {};
                            renderAll();
                        }
                    });
                    // Adding a tag marks the agent needs_recompile=1, which reveals
                    // the "Recompute configuration" button. Re-fetch the agent so the
                    // button appears immediately instead of after a manual reload.
                    refreshAgent();
                }
            });
        });
        // Delete a tag value
        $(document).on('click', '.delete-tag-btn', function() {
            const key = $(this).data('key');
            const value = $(this).data('value');
            if (!key || !value) return;
            if (!window.confirm(`Delete the tag "${key}: ${value}"?`)) return;
            $.ajax({
                url: `/api/v1/agents/${agentId}/tags?key=` + encodeURIComponent(key) + `&value=` + encodeURIComponent(value),
                method: 'DELETE',
                success: function() {
                    // Reload tags
                    $.ajax({
                        url: `/api/v1/agents/${agentId}/tags`,
                        method: 'GET',
                        dataType: 'json',
                        success: function(tags) {
                            state.tags = tags || {};
                            renderAll();
                        }
                    });
                    // Removing a tag marks the agent needs_recompile=1, which reveals
                    // the "Recompute configuration" button. Re-fetch the agent so the
                    // button appears immediately instead of after a manual reload.
                    refreshAgent();
                }
            });
        });
    // Load the list of reports. We intentionally do NOT pass mofapplied=1 so the
    // selector and status chart include every report the node sent back — in
    // particular failures / errors, whose StatusData has no MetaData block and
    // would otherwise be filtered out (mof_applied = 0) even though they are
    // stored and counted. The status colours render success/failure/unknown.
    $.ajax({
        url: `/api/v1/agents/${agentId}/reports`,
        method: 'GET',
        dataType: 'json',
        success: function(reports) {
            state.reports = reports;
            state.selectedReportIdx = 0;
            renderAll();
            setTimeout(() => {
                $('#report-select').trigger('change');
            }, 0);
        },
        error: function() {
            state.reports = [];
            state.selectedReportIdx = null;
            state.selectedReport = null;
            renderAll();
        }
    });

    // Export the node's reports as CSV (authenticated blob).
    $(document).on('click', '#export-reports-csv-btn', function() {
        const url = `/api/v1/agents/${agentId}/reports/export`;
        const xhr = new XMLHttpRequest();
        xhr.open('GET', url, true);
        xhr.responseType = 'blob';
        xhr.onload = function() {
            if(xhr.status === 200) {
                const blob = xhr.response;
                const link = document.createElement('a');
                link.href = window.URL.createObjectURL(blob);
                link.download = 'agent_reports_export.csv';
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

    // Handle report selection change (delegation)
    $(document).on('change', '#report-select', function() {
        const idx = parseInt($(this).val(), 10);
        state.selectedReportIdx = idx;
        const rep = state.reports[idx];
        if (rep && rep.job_id) {
            // Fetch the detailed report
            $.ajax({
                url: `/api/v1/agents/${agentId}/reports/${rep.job_id}`,
                method: 'GET',
                dataType: 'json',
                success: function(report) {
                    state.selectedReport = report;
                    renderAll();
                },
                error: function() {
                    state.selectedReport = null;
                    renderAll();
                }
            });
        } else {
            state.selectedReport = rep || null;
            renderAll();
        }
    });

       // Node properties management button
       $(document).on('click', '#node-properties-link', function(e) {
           e.preventDefault();
           if(agentId) {
               window.location.href = '/web/node/' + encodeURIComponent(agentId) + '/properties';
           }
       });
});
