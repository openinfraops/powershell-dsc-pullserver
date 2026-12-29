$(function() {
    const $status = $('#scheduler-config-status');
    const $tasksBody = $('#scheduler-tasks-body');
    const $historyBody = $('#scheduler-history-body');
    const $historyPrev = $('#scheduler-history-prev');
    const $historyNext = $('#scheduler-history-next');
    const $historyPageInfo = $('#scheduler-history-page-info');
    let schedulerConfig = null;
    let historyTaskName = '';
    let historyOffset = 0;
    const historyLimit = 20;
    let historyHasMore = false;
    let tasksRefreshTimer = null;
    // Base of the full dsc_settings row fetched when the drift modal opens. The
    // PUT to /api/v1/dsc/settings replaces the whole row, so on save we merge the
    // drift fields into this snapshot instead of wiping unrelated settings.
    let driftSettingsBase = null;

    // The Scheduler page is read-only for non-admin users: they see the task
    // list and history, while configuration and manual run actions are hidden.
    // window.currentUser is populated asynchronously by user_session.js (which
    // dispatches the userReady event), so we init once it is available.
    const view = { isAdmin: false, initialized: false };

    const taskRunEndpoints = {
        report_cleanup: '/api/v1/scheduler/cleanup/run',
        release_check: '/api/v1/scheduler/release-check/run',
        log_cleanup: '/api/v1/scheduler/logs/cleanup/run',
        configuration_repo_sync: '/api/v1/scheduler/configuration-repo/run',
        agent_purge: '/api/v1/scheduler/agent-purge/run',
        configuration_version_cleanup: '/api/v1/scheduler/configuration-version-cleanup/run',
        ephemeral_node_cleanup: '/api/v1/scheduler/ephemeral-node-cleanup/run',
        index_maintenance: '/api/v1/scheduler/index-maintenance/run'
    };

    const taskStopEndpoints = {
        configuration_repo_sync: '/api/v1/scheduler/configuration-repo/stop'
    };

    function showStatus(text, color) {
        $status.text(text).css('color', color);
    }

    function normalizeConfig(cfg) {
        const c = cfg || {};
        return {
            enable_report_auto_cleanup: !!c.enable_report_auto_cleanup,
            report_retention_days: c.report_retention_days || 90,
            report_cleanup_interval_mins: c.report_cleanup_interval_mins || 1440,
            enable_release_check: !!c.enable_release_check,
            release_check_interval_mins: c.release_check_interval_mins || 1440,
            enable_log_rotation: c.enable_log_rotation !== false,
            log_rotate_max_size_mb: c.log_rotate_max_size_mb || 10,
            log_rotate_max_backups: c.log_rotate_max_backups || 5,
            log_rotate_max_age_days: c.log_rotate_max_age_days || 30,
            enable_configuration_repo_sync: !!c.enable_configuration_repo_sync,
            configuration_repo_sync_interval_mins: c.configuration_repo_sync_interval_mins || 60,
            configuration_repo_url: c.configuration_repo_url || '',
            configuration_repo_branch: c.configuration_repo_branch || 'main',
            configuration_repo_directory: c.configuration_repo_directory || 'data/configuration-repository',
            configuration_compiler_script: c.configuration_compiler_script || 'scripts/Compile-Configurations.ps1',
            configuration_powershell_executable: c.configuration_powershell_executable || 'pwsh',
            configuration_repo_username: c.configuration_repo_username || '',
            configuration_repo_password: c.configuration_repo_password || '',
            compile_configuration_on_node_registration: !!c.compile_configuration_on_node_registration,
            enable_agent_purge: !!c.enable_agent_purge,
            agent_purge_retention_days: c.agent_purge_retention_days || 30,
            agent_purge_interval_mins: c.agent_purge_interval_mins || 1440,
            enable_configuration_version_cleanup: !!c.enable_configuration_version_cleanup,
            configuration_version_max_keep: c.configuration_version_max_keep || 10,
            configuration_version_cleanup_interval_mins: c.configuration_version_cleanup_interval_mins || 1440,
            enable_ephemeral_node_cleanup: !!c.enable_ephemeral_node_cleanup,
            ephemeral_node_inactive_days: c.ephemeral_node_inactive_days || 30,
            ephemeral_node_cleanup_interval_mins: c.ephemeral_node_cleanup_interval_mins || 1440,
            enable_index_maintenance: !!c.enable_index_maintenance,
            index_maintenance_interval_mins: c.index_maintenance_interval_mins || 1440,
            index_maintenance_vacuum: !!c.index_maintenance_vacuum
        };
    }

    function buildPayload(overrides) {
        const base = normalizeConfig(schedulerConfig);
        return Object.assign(base, overrides || {});
    }

    function saveConfig(payload, onDone) {
        $.ajax({
            url: '/api/v1/scheduler/config',
            method: 'PUT',
            contentType: 'application/json',
            data: JSON.stringify(payload)
        })
            .done(function() {
                schedulerConfig = payload;
                showStatus('Configuration saved.', 'green');
                loadConfig();
                loadTasks();
                if (onDone) {
                    onDone();
                }
            })
            .fail(function(xhr) {
                const msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : 'Failed to save configuration.';
                showStatus(msg, 'red');
            });
    }

    function openReportConfigModal() {
        const cfg = normalizeConfig(schedulerConfig);
        $('#modal_enable_report_auto_cleanup').prop('checked', cfg.enable_report_auto_cleanup);
        $('#modal_report_retention_days').val(cfg.report_retention_days);
        $('#modal_report_cleanup_interval_mins').val(cfg.report_cleanup_interval_mins);
        $('#reportConfigModal').modal('show');
    }

    function openReleaseConfigModal() {
        const cfg = normalizeConfig(schedulerConfig);
        $('#modal_enable_release_check').prop('checked', cfg.enable_release_check);
        $('#modal_release_check_interval_mins').val(cfg.release_check_interval_mins);
        $('#releaseConfigModal').modal('show');
    }

    function openLogsConfigModal() {
        const cfg = normalizeConfig(schedulerConfig);
        $('#modal_enable_log_rotation').prop('checked', cfg.enable_log_rotation);
        $('#modal_log_rotate_max_size_mb').val(cfg.log_rotate_max_size_mb);
        $('#modal_log_rotate_max_backups').val(cfg.log_rotate_max_backups);
        $('#modal_log_rotate_max_age_days').val(cfg.log_rotate_max_age_days);
        $('#logsConfigModal').modal('show');
    }

    function openAgentPurgeConfigModal() {
        const cfg = normalizeConfig(schedulerConfig);
        $('#modal_enable_agent_purge').prop('checked', cfg.enable_agent_purge);
        $('#modal_agent_purge_retention_days').val(cfg.agent_purge_retention_days);
        $('#modal_agent_purge_interval_mins').val(cfg.agent_purge_interval_mins);
        $('#agentPurgeConfigModal').modal('show');
    }

    function openConfigurationVersionCleanupConfigModal() {
        const cfg = normalizeConfig(schedulerConfig);
        $('#modal_enable_configuration_version_cleanup').prop('checked', cfg.enable_configuration_version_cleanup);
        $('#modal_configuration_version_max_keep').val(cfg.configuration_version_max_keep);
        $('#modal_configuration_version_cleanup_interval_mins').val(cfg.configuration_version_cleanup_interval_mins);
        $('#configurationVersionCleanupModal').modal('show');
    }

    function openIndexMaintenanceConfigModal() {
        const cfg = normalizeConfig(schedulerConfig);
        $('#modal_enable_index_maintenance').prop('checked', cfg.enable_index_maintenance);
        $('#modal_index_maintenance_interval_mins').val(cfg.index_maintenance_interval_mins);
        $('#modal_index_maintenance_vacuum').prop('checked', cfg.index_maintenance_vacuum);
        $('#indexMaintenanceConfigModal').modal('show');
    }

    function openEphemeralNodeCleanupConfigModal() {
        const cfg = normalizeConfig(schedulerConfig);
        $('#modal_enable_ephemeral_node_cleanup').prop('checked', cfg.enable_ephemeral_node_cleanup);
        $('#modal_ephemeral_node_inactive_days').val(cfg.ephemeral_node_inactive_days);
        $('#modal_ephemeral_node_cleanup_interval_mins').val(cfg.ephemeral_node_cleanup_interval_mins);
        $('#ephemeralNodeCleanupConfigModal').modal('show');
    }

    function openDriftDetectionConfigModal() {
        // Drift detection is configured in the database (dsc_settings, shared
        // across nodes), not in config.json like the other scheduler tasks, so it
        // is read from its own API.
        $.get('/api/v1/dsc/settings')
            .done(function(s) {
                driftSettingsBase = s;
                const enabled = (s.drift_enabled === undefined || s.drift_enabled === null) ? '' : (s.drift_enabled ? 'true' : 'false');
                $('#modal_drift_enabled').val(enabled);
                $('#modal_drift_detection_interval_mins').val(s.drift_detection_interval_mins || '');
                $('#driftDetectionConfigModal').modal('show');
            })
            .fail(function(xhr) {
                const msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : 'Failed to load drift detection settings.';
                showStatus(msg, 'red');
            });
    }

    function statusBadge(status) {
        const value = (status || '').toLowerCase();
        if (value === 'success') {
            return '<span class="badge badge-success">Success</span>';
        }
        if (value === 'error') {
            return '<span class="badge badge-danger">Error</span>';
        }
        if (value === 'running') {
            return '<span class="badge badge-info">Running</span>';
        }
        if (value === 'cancelled') {
            return '<span class="badge badge-warning">Cancelled</span>';
        }
        return '<span class="badge badge-secondary">' + (status || 'Idle') + '</span>';
    }

    function enabledBadge(enabled) {
        if (enabled) {
            return '<span class="badge badge-success">Enabled</span>';
        }
        return '<span class="badge badge-secondary">Disabled</span>';
    }

    function safe(v) {
        if (v === null || v === undefined || v === '') {
            return '-';
        }
        return String(v)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;');
    }

    function safeAttr(v) {
        if (v === null || v === undefined || v === '') {
            return '-';
        }
        return String(v)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function formatDateWithTimezone(value) {
        if (!value) {
            return '-';
        }
        const raw = String(value).trim();
        if (!raw) {
            return '-';
        }

        // Backend timestamps are stored/rendered as UTC without offset.
        const utcCandidate = raw.includes('T') ? raw : raw.replace(' ', 'T');
        const dt = new Date(utcCandidate + 'Z');
        if (Number.isNaN(dt.getTime())) {
            return safe(raw);
        }

        return new Intl.DateTimeFormat(undefined, {
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
            hour12: false,
            timeZoneName: 'short'
        }).format(dt);
    }

    // Tasks whose launch was sent and not answered yet, and tasks launched from this
    // page whose outcome is still to be shown. launched holds the number of the last
    // request for the list at the launch: that answer may be older than the run.
    const launching = {};
    const launched = {};
    const stopSent = {}; // tasks whose stop was sent and not answered yet
    let tasksRequest = 0;
    let tasksLoading = false;

    // The table is drawn again every second. A click is lost when its button is replaced
    // between the press and the release: draw only what changed, and never while the
    // mouse button is down.
    let drawnRows = null;
    let waitingRows = null;
    let mouseDown = false;

    function drawTasks(html) {
        if (mouseDown) {
            waitingRows = html;
            return;
        }
        waitingRows = null;
        if (html !== drawnRows) {
            drawnRows = html;
            $tasksBody.html(html);
        }
    }

    $tasksBody.on('mousedown', function() {
        mouseDown = true;
    });
    $(document).on('mouseup dragend', releaseMouse);
    $(window).on('blur', releaseMouse);

    function releaseMouse() {
        if (!mouseDown) {
            return;
        }
        // The click comes right after the release: let it go first.
        setTimeout(function() {
            mouseDown = false;
            if (waitingRows !== null) {
                drawTasks(waitingRows);
            }
        }, 0);
    }

    function isBusy(task, request) {
        return !!(task.running || launching[task.task_name] || launched[task.task_name] >= request);
    }

    function showOutcomes(tasks, request) {
        tasks.forEach(function(task) {
            if (launched[task.task_name] === undefined || isBusy(task, request)) {
                return;
            }
            delete launched[task.task_name];
            const status = (task.last_status || '').toLowerCase();
            const failed = status === 'error';
            const outcome = failed ? 'Task failed: ' : (status === 'cancelled' ? 'Task stopped: ' : 'Task finished: ');
            showStatus(outcome + task.task_name, failed ? 'red' : 'green');
        });
    }

    function loadTasks() {
        // The page asks every second: do not add a request to one that is still waiting.
        if (tasksLoading) {
            return;
        }
        tasksLoading = true;
        const request = ++tasksRequest;
        // The timeout keeps a lost answer from stopping the refresh for good.
        $.get({ url: '/api/v1/scheduler/tasks', timeout: 30000 })
            .always(function() {
                tasksLoading = false;
            })
            .done(function(tasks) {
                if (!Array.isArray(tasks) || tasks.length === 0) {
                    drawTasks('<tr><td colspan="6" class="text-center text-muted">No tasks</td></tr>');
                    return;
                }
                showOutcomes(tasks, request);
                const rows = tasks.map(function(task) {
                    const busy = isBusy(task, request);
                    const runBtnDisabled = taskRunEndpoints[task.task_name] && !busy ? '' : 'disabled';
                    const note = task.last_message ? '<div class="small text-muted">' + safe(task.last_message) + '</div>' : '';
                    let actions = '<button type="button" class="btn btn-sm btn-outline-primary js-task-history" data-task="' + safeAttr(task.task_name) + '">History</button>';
                    if (view.isAdmin) {
                        actions += ' ' +
                            '<button type="button" class="btn btn-sm btn-outline-secondary js-task-configure" data-task="' + safeAttr(task.task_name) + '">Configure</button> ' +
                            (taskStopEndpoints[task.task_name] && task.running && (task.can_stop || task.stopping) ? stopButton(task) :
                            '<button type="button" class="btn btn-sm btn-outline-success js-task-run" data-task="' + safeAttr(task.task_name) + '" ' + runBtnDisabled + '>' + (busy ? 'Running...' : 'Run') + '</button>');
                    }
                    return '<tr>' +
                        '<td>' + safe(task.display_name || task.task_name) + '</td>' +
                        '<td>' + enabledBadge(task.enabled) + '</td>' +
                        '<td>' + formatDateWithTimezone(task.next_run_at) + '</td>' +
                        '<td>' + formatDateWithTimezone(task.last_run_at) + '</td>' +
                        '<td>' + statusBadge(task.last_status) + note + '</td>' +
                        '<td>' + actions + '</td>' +
                    '</tr>';
                }).join('');
                drawTasks(rows);
            })
            .fail(function() {
                drawTasks('<tr><td colspan="6" class="text-center text-danger">Failed to load tasks.</td></tr>');
            });
    }

    function updateHistoryPaginationControls() {
        const page = Math.floor(historyOffset / historyLimit) + 1;
        $historyPageInfo.text('Page ' + page + ' (' + historyLimit + ' per page)');
        $historyPrev.prop('disabled', historyOffset <= 0);
        $historyNext.prop('disabled', !historyHasMore);
    }

    function loadHistory(taskName, offset) {
        historyTaskName = taskName;
        historyOffset = Math.max(0, offset || 0);
        $('#schedulerHistoryModalLabel').text('Task history - ' + taskName);
        $historyBody.html('<tr><td colspan="5" class="text-center text-muted">Loading history...</td></tr>');
        historyHasMore = false;
        updateHistoryPaginationControls();
        $('#schedulerHistoryModal').modal('show');

        $.get('/api/v1/scheduler/tasks/' + encodeURIComponent(taskName) + '/history', {
            limit: historyLimit,
            offset: historyOffset
        })
            .done(function(resp) {
                const items = (resp && Array.isArray(resp.items)) ? resp.items : [];
                historyHasMore = !!(resp && resp.has_more);
                updateHistoryPaginationControls();
                if (items.length === 0) {
                    $historyBody.html('<tr><td colspan="5" class="text-center text-muted">No history</td></tr>');
                    return;
                }
                const rows = items.map(function(item) {
                    return '<tr>' +
                        '<td>' + formatDateWithTimezone(item.started_at) + '</td>' +
                        '<td>' + formatDateWithTimezone(item.finished_at) + '</td>' +
                        '<td>' + statusBadge(item.status) + '</td>' +
                        '<td>' + safe(item.trigger_source) + '</td>' +
                        '<td>' + safe(item.message) + '</td>' +
                    '</tr>';
                }).join('');
                $historyBody.html(rows);
            })
            .fail(function() {
                historyHasMore = false;
                updateHistoryPaginationControls();
                $historyBody.html('<tr><td colspan="5" class="text-center text-danger">Failed to load history.</td></tr>');
            });
    }

    // In place of "Run" while the run can be stopped.
    function stopButton(task) {
        const disabled = task.stopping || stopSent[task.task_name];
        return '<button type="button" class="btn btn-sm btn-outline-danger js-task-stop" data-task="' + safeAttr(task.task_name) + '" ' +
            (disabled ? 'disabled' : '') + '>' + (disabled ? 'Stopping...' : 'Stop') + '</button>';
    }

    function stopTask(taskName) {
        if (stopSent[taskName]) {
            return;
        }
        stopSent[taskName] = true;
        drawnRows = null; // the button changes below: the next answer draws it again
        waitingRows = null;
        $tasksBody.find('.js-task-stop').prop('disabled', true).text('Stopping...');
        $.ajax({
            url: taskStopEndpoints[taskName],
            method: 'POST'
        })
            .always(function() {
                delete stopSent[taskName];
            })
            .done(function() {
                // The run can be an automatic one: its outcome is announced here too.
                launched[taskName] = tasksRequest;
                showStatus('Stopping task: ' + taskName, 'green');
                loadTasks();
            })
            .fail(function(xhr) {
                showStatus(xhr.responseText || ('Failed to stop task: ' + taskName), 'red');
                loadTasks();
            });
    }

    function runTask(taskName) {
        const endpoint = taskRunEndpoints[taskName];
        if (!endpoint) {
            showStatus('No run endpoint for task: ' + taskName, 'red');
            return;
        }
        if (launching[taskName]) {
            return;
        }
        launching[taskName] = true;
        drawnRows = null; // the button changes below: the next answer draws it again
        waitingRows = null;
        $tasksBody.find('.js-task-run').filter(function() {
            return $(this).data('task') === taskName;
        }).prop('disabled', true);
        $.ajax({
            url: endpoint,
            method: 'POST'
        })
            .always(function() {
                delete launching[taskName];
            })
            .done(function() {
                launched[taskName] = tasksRequest;
                showStatus('Task started: ' + taskName, 'green');
                loadTasks();
            })
            .fail(function(xhr) {
                const msg = xhr.responseText || ('Failed to run task: ' + taskName);
                showStatus(msg, 'red');
                loadTasks();
            });
    }

    function loadConfig() {
        $.get('/api/v1/scheduler/config')
            .done(function(cfg) {
                schedulerConfig = normalizeConfig(cfg);
                loadTasks();
            })
            .fail(function() {
                showStatus('Unable to load configuration.', 'red');
                // The task list does not depend on the configuration (the
                // enabled state comes from the API), so still render it.
                loadTasks();
            });
    }

    $(document).on('click', '.js-task-history', function() {
        loadHistory($(this).data('task'), 0);
    });

    $historyPrev.on('click', function() {
        if (!historyTaskName || historyOffset <= 0) {
            return;
        }
        loadHistory(historyTaskName, Math.max(0, historyOffset - historyLimit));
    });

    $historyNext.on('click', function() {
        if (!historyTaskName || !historyHasMore) {
            return;
        }
        loadHistory(historyTaskName, historyOffset + historyLimit);
    });

    $(document).on('click', '.js-task-configure', function() {
        const task = $(this).data('task');
        if (task === 'report_cleanup') {
            openReportConfigModal();
            return;
        }
        if (task === 'release_check') {
            openReleaseConfigModal();
            return;
        }
        if (task === 'log_cleanup') {
            openLogsConfigModal();
            return;
        }
        if (task === 'configuration_repo_sync') {
            const cfg = normalizeConfig(schedulerConfig);
            $('#modal_enable_configuration_repo_sync').prop('checked', cfg.enable_configuration_repo_sync);
            $('#modal_configuration_repo_sync_interval_mins').val(cfg.configuration_repo_sync_interval_mins);
            $('#modal_configuration_repo_url').val(cfg.configuration_repo_url);
            $('#modal_configuration_repo_branch').val(cfg.configuration_repo_branch);
            $('#modal_configuration_repo_directory').val(cfg.configuration_repo_directory);
            $('#modal_configuration_compiler_script').val(cfg.configuration_compiler_script);
            $('#modal_configuration_powershell_executable').val(cfg.configuration_powershell_executable);
            $('#modal_configuration_repo_username').val(cfg.configuration_repo_username);
            $('#modal_configuration_repo_password').val(cfg.configuration_repo_password);
            $('#modal_compile_configuration_on_node_registration').prop('checked', cfg.compile_configuration_on_node_registration);
            $('#configurationRepoSyncModal').modal('show');
            return;
        }
        if (task === 'agent_purge') {
            openAgentPurgeConfigModal();
            return;
        }
        if (task === 'configuration_version_cleanup') {
            openConfigurationVersionCleanupConfigModal();
            return;
        }
        if (task === 'ephemeral_node_cleanup') {
            openEphemeralNodeCleanupConfigModal();
            return;
        }
        if (task === 'index_maintenance') {
            openIndexMaintenanceConfigModal();
            return;
        }
        if (task === 'drift_detection') {
            openDriftDetectionConfigModal();
            return;
        }
    });

    $('#save-report-config').on('click', function() {
        const payload = buildPayload({
            enable_report_auto_cleanup: $('#modal_enable_report_auto_cleanup').prop('checked'),
            report_retention_days: parseInt($('#modal_report_retention_days').val(), 10),
            report_cleanup_interval_mins: parseInt($('#modal_report_cleanup_interval_mins').val(), 10)
        });
        saveConfig(payload, function() {
            $('#reportConfigModal').modal('hide');
        });
    });

    $('#save-release-config').on('click', function() {
        const payload = buildPayload({
            enable_release_check: $('#modal_enable_release_check').prop('checked'),
            release_check_interval_mins: parseInt($('#modal_release_check_interval_mins').val(), 10)
        });
        saveConfig(payload, function() {
            $('#releaseConfigModal').modal('hide');
        });
    });

    $('#save-logs-config').on('click', function() {
        const payload = buildPayload({
            enable_log_rotation: $('#modal_enable_log_rotation').prop('checked'),
            log_rotate_max_size_mb: parseInt($('#modal_log_rotate_max_size_mb').val(), 10),
            log_rotate_max_backups: parseInt($('#modal_log_rotate_max_backups').val(), 10),
            log_rotate_max_age_days: parseInt($('#modal_log_rotate_max_age_days').val(), 10)
        });
        saveConfig(payload, function() {
            $('#logsConfigModal').modal('hide');
        });
    });

    $('#save-agent-purge-config').on('click', function() {
        const payload = buildPayload({
            enable_agent_purge: $('#modal_enable_agent_purge').prop('checked'),
            agent_purge_retention_days: parseInt($('#modal_agent_purge_retention_days').val(), 10),
            agent_purge_interval_mins: parseInt($('#modal_agent_purge_interval_mins').val(), 10)
        });
        saveConfig(payload, function() {
            $('#agentPurgeConfigModal').modal('hide');
        });
    });

    $('#save-configuration-version-cleanup-config').on('click', function() {
        const payload = buildPayload({
            enable_configuration_version_cleanup: $('#modal_enable_configuration_version_cleanup').prop('checked'),
            configuration_version_max_keep: parseInt($('#modal_configuration_version_max_keep').val(), 10),
            configuration_version_cleanup_interval_mins: parseInt($('#modal_configuration_version_cleanup_interval_mins').val(), 10)
        });
        saveConfig(payload, function() {
            $('#configurationVersionCleanupModal').modal('hide');
        });
    });

    $('#save-index-maintenance-config').on('click', function() {
        const payload = buildPayload({
            enable_index_maintenance: $('#modal_enable_index_maintenance').prop('checked'),
            index_maintenance_interval_mins: parseInt($('#modal_index_maintenance_interval_mins').val(), 10),
            index_maintenance_vacuum: $('#modal_index_maintenance_vacuum').prop('checked')
        });
        saveConfig(payload, function() {
            $('#indexMaintenanceConfigModal').modal('hide');
        });
    });

    $('#save-ephemeral-node-cleanup-config').on('click', function() {
        const payload = buildPayload({
            enable_ephemeral_node_cleanup: $('#modal_enable_ephemeral_node_cleanup').prop('checked'),
            ephemeral_node_inactive_days: parseInt($('#modal_ephemeral_node_inactive_days').val(), 10),
            ephemeral_node_cleanup_interval_mins: parseInt($('#modal_ephemeral_node_cleanup_interval_mins').val(), 10)
        });
        saveConfig(payload, function() {
            $('#ephemeralNodeCleanupConfigModal').modal('hide');
        });
    });

    $('#save-configuration-repo-config').on('click', function() {
        const payload = buildPayload({
            enable_configuration_repo_sync: $('#modal_enable_configuration_repo_sync').prop('checked'),
            configuration_repo_sync_interval_mins: parseInt($('#modal_configuration_repo_sync_interval_mins').val(), 10),
            configuration_repo_url: $('#modal_configuration_repo_url').val().trim(),
            configuration_repo_branch: $('#modal_configuration_repo_branch').val().trim(),
            configuration_repo_directory: $('#modal_configuration_repo_directory').val().trim(),
            configuration_compiler_script: $('#modal_configuration_compiler_script').val().trim(),
            configuration_powershell_executable: $('#modal_configuration_powershell_executable').val().trim(),
            configuration_repo_username: $('#modal_configuration_repo_username').val().trim(),
            configuration_repo_password: $('#modal_configuration_repo_password').val(),
            compile_configuration_on_node_registration: $('#modal_compile_configuration_on_node_registration').prop('checked')
        });
        saveConfig(payload, function() {
            $('#configurationRepoSyncModal').modal('hide');
        });
    });

    $('#save-drift-detection-config').on('click', function() {
        if (!driftSettingsBase) {
            showStatus('No drift detection settings loaded.', 'red');
            return;
        }
        // PUT replaces the whole dsc_settings row, so merge the drift fields into
        // the snapshot returned by the GET when the modal opened.
        const payload = Object.assign({}, driftSettingsBase);
        const sel = $('#modal_drift_enabled').val();
        if (sel === 'true') {
            payload.drift_enabled = true;
        } else if (sel === 'false') {
            payload.drift_enabled = false;
        } else {
            delete payload.drift_enabled;
        }
        const iv = $('#modal_drift_detection_interval_mins').val().trim();
        if (iv !== '') {
            payload.drift_detection_interval_mins = parseInt(iv, 10);
        } else {
            delete payload.drift_detection_interval_mins;
        }
        $.ajax({
            url: '/api/v1/dsc/settings',
            method: 'PUT',
            contentType: 'application/json',
            data: JSON.stringify(payload)
        })
            .done(function() {
                showStatus('Drift detection settings saved.', 'green');
                loadTasks();
                $('#driftDetectionConfigModal').modal('hide');
            })
            .fail(function(xhr) {
                const msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : 'Failed to save drift detection settings.';
                showStatus(msg, 'red');
            });
    });

    $(document).on('click', '.js-task-run', function() {
        runTask($(this).data('task'));
    });

    $(document).on('click', '.js-task-stop', function() {
        stopTask($(this).data('task'));
    });

    function init() {
        if (view.initialized) {
            return;
        }
        view.initialized = true;
        view.isAdmin = !!(window.currentUser && window.currentUser.role === 'admin');
        // The task list and history are read-only and available to all users;
        // only admins load the (secret-bearing) configuration and can run tasks.
        if (view.isAdmin) {
            loadConfig();
        } else {
            loadTasks();
        }
        // Auto-refresh the task table so a running task's status updates live
        // (launching a task also refreshes immediately via runTask's loadTasks).
        if (tasksRefreshTimer) {
            clearInterval(tasksRefreshTimer);
        }
        tasksRefreshTimer = setInterval(loadTasks, 1000);
    }

    // user_session.js dispatches userReady once window.currentUser is populated.
    window.addEventListener('userReady', init);
    if (window.currentUser) {
        init();
    }
});
