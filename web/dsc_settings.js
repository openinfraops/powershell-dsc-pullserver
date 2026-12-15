// web/dsc_settings.js
// Loads and saves global DSC settings via the admin API /api/v1/dsc/settings.
$(function() {
    const $status = $('#dsc-settings-status');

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

    $('#dsc-settings-form').on('submit', function(e) {
        e.preventDefault();
        const renewDays = parseInt($('#certificate_renewal_days').val(), 10);
        if (!renewDays || renewDays <= 0) {
            showStatus('Certificate renewal window must be > 0.', 'red');
            return;
        }
        const payload = {
            certificate_rotation_enabled: $('#certificate_rotation_enabled').prop('checked'),
            certificate_renewal_days: renewDays,
            reregistration_mode: $('#reregistration_mode').val(),
            ephemeral_reregistration_mode: $('#ephemeral_reregistration_mode').val(),
            registration_validation_mode: $('#registration_validation_mode').val(),
            default_persistent: $('#default_persistent').prop('checked'),
            persistent_name_regex: $('#persistent_name_regex').val().trim(),
            non_persistent_name_regex: $('#non_persistent_name_regex').val().trim()
        };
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
                const msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : 'Failed to save settings.';
                showStatus(msg, 'red');
            });
    });

    $('#dsc-settings-drift-form').on('submit', function(e) {
        e.preventDefault();
        const $statusDrift = $('#dsc-settings-status-drift');
        function showDriftStatus(text, color) { $statusDrift.text(text).css('color', color); }
        // PUT replaces the whole settings row, so merge the drift values with the
        // current non-drift values of the main form.
        const renewDays = parseInt($('#certificate_renewal_days').val(), 10);
        if (!renewDays || renewDays <= 0) {
            showDriftStatus('Certificate renewal window must be > 0.', 'red');
            return;
        }
        const payload = {
            certificate_rotation_enabled: $('#certificate_rotation_enabled').prop('checked'),
            certificate_renewal_days: renewDays,
            reregistration_mode: $('#reregistration_mode').val(),
            ephemeral_reregistration_mode: $('#ephemeral_reregistration_mode').val(),
            registration_validation_mode: $('#registration_validation_mode').val(),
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
        $.ajax({
            url: '/api/v1/dsc/settings',
            method: 'PUT',
            contentType: 'application/json',
            data: JSON.stringify(payload)
        })
            .done(function() {
                showDriftStatus('Drift settings saved.', 'green');
                loadSettings();
            })
            .fail(function(xhr) {
                const msg = (xhr.responseJSON && xhr.responseJSON.error) ? xhr.responseJSON.error : 'Failed to save drift settings.';
                showDriftStatus(msg, 'red');
            });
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
});
