// web/dsc_settings.js
// Loads and saves global DSC settings via the admin API /api/v1/dsc/settings.
// The settings page is organized as tabs, but all fields live in a single form,
// so one Save persists the whole settings row (main fields + drift knobs).
//
// Pure decision helper for the quarantine-switch confirmation flow (item 2).
// When the switch is turned on on a fleet that has tagless nodes, the server
// answers 409 with `would_quarantine` (the number of nodes that would stop being
// served). Returns that count, or 0 when the failure is not a quarantine 409 (so
// no confirmation dialog is required — in particular N=0 means nothing would be
// quarantined and the enable proceeds cleanly).
function quarantineConfirmCount(status, body) {
    if (status === 409 && body && typeof body.would_quarantine === 'number') {
        return body.would_quarantine;
    }
    return 0;
}

// Expose the pure helper to the front-end test harness (see frontend-tests/).
// Guarded so it is a no-op in the real page.
if (window.__ENABLE_TEST_HOOKS__) {
    window.__test = window.__test || {};
    window.__test.quarantineConfirmCount = quarantineConfirmCount;
}

$(function() {
    const $status = $('#dsc-settings-status');
    // The quarantine switch (F2) needs the previously-saved value so the submit
    // flow can tell "enabling" (requires a 409 count confirmation) from
    // "disabling" (requires a consequence confirmation).
    let loadedQuarantine = false;

    function showStatus(text, color) {
        $status.text(text).css('color', color);
    }

    function normalizeSettings(s) {
        const c = s || {};
        return {
            certificate_rotation_enabled: !!c.certificate_rotation_enabled,
            certificate_renewal_days: c.certificate_renewal_days || 30,
            reregistration_mode: c.reregistration_mode || 'deny',
            ephemeral_reregistration_mode: c.ephemeral_reregistration_mode || 'approval',
            registration_validation_mode: c.registration_validation_mode || 'strict',
            group_deployment_enabled: !!c.group_deployment_enabled,
            quarantine_enabled: !!c.quarantine_enabled,
            rollout_console_only: !!c.rollout_console_only,
            reenroll_trashed_nodes: !!c.reenroll_trashed_nodes,
            default_persistent: !!c.default_persistent,
            persistent_name_regex: c.persistent_name_regex || '',
            non_persistent_name_regex: c.non_persistent_name_regex || '',
            drift_enabled: c.drift_enabled,
            drift_detection_interval_mins: c.drift_detection_interval_mins,
            drift_transition_threshold: c.drift_transition_threshold,
            drift_period_hours: c.drift_period_hours,
            drift_alert_repeat_minutes: c.drift_alert_repeat_minutes,
            drift_max_resources_per_report: c.drift_max_resources_per_report
        };
    }

    function loadSettings() {
        $.get('/api/v1/dsc/settings')
            .done(function(s) {
                const cfg = normalizeSettings(s);
                $('#reregistration_mode').val(cfg.reregistration_mode);
                $('#ephemeral_reregistration_mode').val(cfg.ephemeral_reregistration_mode);
                $('#registration_validation_mode').val(cfg.registration_validation_mode);
                $('#group_deployment_enabled').prop('checked', cfg.group_deployment_enabled);
                $('#quarantine_enabled').prop('checked', cfg.quarantine_enabled);
                loadedQuarantine = cfg.quarantine_enabled;
                $('#rollout_console_only').prop('checked', cfg.rollout_console_only);
                $('#reenroll_trashed_nodes').prop('checked', cfg.reenroll_trashed_nodes);
                $('#certificate_rotation_enabled').prop('checked', cfg.certificate_rotation_enabled);
                $('#certificate_renewal_days').val(cfg.certificate_renewal_days);
                $('#default_persistent').prop('checked', cfg.default_persistent);
                $('#persistent_name_regex').val(cfg.persistent_name_regex);
                $('#non_persistent_name_regex').val(cfg.non_persistent_name_regex);
                $('#drift_enabled').val(cfg.drift_enabled === undefined || cfg.drift_enabled === null ? '' : cfg.drift_enabled ? 'true' : 'false');
                $('#drift_detection_interval_mins').val(cfg.drift_detection_interval_mins || '');
                $('#drift_transition_threshold').val(cfg.drift_transition_threshold || '');
                $('#drift_period_hours').val(cfg.drift_period_hours || '');
                $('#drift_alert_repeat_minutes').val(cfg.drift_alert_repeat_minutes || '');
                $('#drift_max_resources_per_report').val(cfg.drift_max_resources_per_report || '');
            })
            .fail(function() {
                showStatus('Unable to load settings.', 'red');
            });
    }

    // Builds the full payload from the current form fields. Drift knobs are
    // omitted when left blank, so the server keeps them NULL (inherit from
    // config.json / the read-time default).
    function buildPayload() {
        const renewDays = parseInt($('#certificate_renewal_days').val(), 10);
        if (!renewDays || renewDays <= 0) {
            showStatus('Certificate renewal window must be > 0.', 'red');
            return null;
        }
        const payload = {
            certificate_rotation_enabled: $('#certificate_rotation_enabled').prop('checked'),
            certificate_renewal_days: renewDays,
            reregistration_mode: $('#reregistration_mode').val(),
            ephemeral_reregistration_mode: $('#ephemeral_reregistration_mode').val(),
            registration_validation_mode: $('#registration_validation_mode').val(),
            group_deployment_enabled: $('#group_deployment_enabled').prop('checked'),
            quarantine_enabled: $('#quarantine_enabled').prop('checked'),
            rollout_console_only: $('#rollout_console_only').prop('checked'),
            reenroll_trashed_nodes: $('#reenroll_trashed_nodes').prop('checked'),
            default_persistent: $('#default_persistent').prop('checked'),
            persistent_name_regex: $('#persistent_name_regex').val().trim(),
            non_persistent_name_regex: $('#non_persistent_name_regex').val().trim()
        };
        const sel = $('#drift_enabled').val();
        if (sel === 'true') payload.drift_enabled = true;
        else if (sel === 'false') payload.drift_enabled = false;
        ['drift_detection_interval_mins', 'drift_transition_threshold', 'drift_period_hours', 'drift_alert_repeat_minutes', 'drift_max_resources_per_report'].forEach(function(id) {
            const v = $('#' + id).val().trim();
            if (v !== '') payload[id] = parseInt(v, 10);
        });
        return payload;
    }

    // Sends the settings PUT. On a 409 with `would_quarantine` (F2), the
    // quarantine switch is being enabled on a fleet with tagless nodes: confirm
    // the count and resend with `quarantine_confirm_count` (item 2). N=0 would
    // mean nothing is quarantined, so the dialog is skipped.
    function putSettings(payload, confirmed) {
        $.ajax({
            url: '/api/v1/dsc/settings',
            method: 'PUT',
            contentType: 'application/json',
            data: JSON.stringify(payload)
        })
            .done(function() {
                showStatus('Settings saved.', 'green');
                loadSettings();
            })
            .fail(function(xhr) {
                const body = xhr.responseJSON || {};
                if (!confirmed) {
                    const n = quarantineConfirmCount(xhr.status, body);
                    if (n > 0) {
                        if (confirm(
                            'Enable quarantine?\n\n' + n + ' node(s) with no ring tag will be quarantined and stop being served. Confirm to proceed.')) {
                            payload.quarantine_confirm_count = n;
                            putSettings(payload, true);
                        }
                        return;
                    }
                }
                const msg = body.error || 'Failed to save settings.';
                showStatus(msg, 'red');
            });
    }

    $('#dsc-settings-form').on('submit', function(e) {
        e.preventDefault();
        const payload = buildPayload();
        if (!payload) {
            return;
        }
        // Disabling quarantine: tagless nodes are served again once their
        // membership is recomputed (the handler audits quarantine.disable; the
        // membership cache is refreshed by the monitor / next refresh).
        if (!payload.quarantine_enabled && loadedQuarantine) {
            if (!confirm('Turn quarantine off?\n\nNodes with no ring tag will be served again once their membership is recomputed.')) {
                return;
            }
        }
        putSettings(payload, false);
    });

    // Preview (no write): how many NON-persistent nodes match the
    // entered rule. The form's regex is sent, not the stored one.
    $('#persistent-rule-preview-btn').on('click', function() {
        const regex = $('#persistent_name_regex').val().trim();
        if (!regex) { showStatus('Enter a name rule first.', 'red'); return; }
        $.ajax({
            url: '/api/v1/dsc/settings/persistent-rule/apply',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({ dry_run: true, regex: regex })
        })
            .done(function(res) {
                showStatus('Matched: ' + res.matched + ' non-persistent node(s).', 'blue');
            })
            .fail(function(xhr) {
                showStatus('Error: ' + (xhr.responseText || xhr.status), 'red');
            });
    });

    // Real application: marks as persistent the NON-persistent nodes whose
    // name matches the rule. The rule only hardens (never unmarks).
    $('#persistent-rule-apply-btn').on('click', function() {
        const regex = $('#persistent_name_regex').val().trim();
        if (!regex) { showStatus('Enter a name rule first.', 'red'); return; }
        if (!confirm("Mark ALL currently non-persistent nodes whose name matches this rule as persistent?\n\nRule: " + regex + "\n\nThe rule only tightens; it never un-marks a node.")) return;
        $.ajax({
            url: '/api/v1/dsc/settings/persistent-rule/apply',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({ dry_run: false, regex: regex })
        })
            .done(function(res) {
                showStatus('Applied rule: matched ' + res.matched + ', marked ' + res.applied + ' persistent.', 'green');
                loadSettings();
            })
            .fail(function(xhr) {
                showStatus('Error: ' + (xhr.responseText || xhr.status), 'red');
            });
    });

    // Preview (no write): how many PERSISTENT nodes match the entered
    // non-persistent rule. The form's regex is sent, not the stored one.
    $('#non-persistent-rule-preview-btn').on('click', function() {
        const regex = $('#non_persistent_name_regex').val().trim();
        if (!regex) { showStatus('Enter a name rule first.', 'red'); return; }
        $.ajax({
            url: '/api/v1/dsc/settings/non-persistent-rule/apply',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({ dry_run: true, regex: regex })
        })
            .done(function(res) {
                showStatus('Matched: ' + res.matched + ' persistent node(s).', 'blue');
            })
            .fail(function(xhr) {
                showStatus('Error: ' + (xhr.responseText || xhr.status), 'red');
            });
    });

    // Real application: marks as NON-persistent the PERSISTENT nodes whose
    // name matches the rule. The rule only loosens (never marks persistent).
    $('#non-persistent-rule-apply-btn').on('click', function() {
        const regex = $('#non_persistent_name_regex').val().trim();
        if (!regex) { showStatus('Enter a name rule first.', 'red'); return; }
        if (!confirm("Mark ALL currently persistent nodes whose name matches this rule as NON-persistent?\n\nRule: " + regex + "\n\nThe rule only loosens; it never marks a node persistent.")) return;
        $.ajax({
            url: '/api/v1/dsc/settings/non-persistent-rule/apply',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({ dry_run: false, regex: regex })
        })
            .done(function(res) {
                showStatus('Applied rule: matched ' + res.matched + ', marked ' + res.applied + ' non-persistent.', 'green');
                loadSettings();
            })
            .fail(function(xhr) {
                showStatus('Error: ' + (xhr.responseText || xhr.status), 'red');
            });
    });

    loadSettings();

    // Signal to the front-end test harness that the ready callback ran and the
    // form handlers are bound (see frontend-tests/dsc_settings.test.js). No-op in
    // production because __ENABLE_TEST_HOOKS__ is never set there.
    if (window.__ENABLE_TEST_HOOKS__) {
        window.__test.ready = true;
    }
});
