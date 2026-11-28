// web/dsc_settings.js
// Charge et sauvegarde les réglages DSC globaux via l'API admin /api/v1/dsc/settings.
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
            ephemeral_reregistration_mode: c.ephemeral_reregistration_mode || 'allow',
            default_persistent: !!c.default_persistent,
            persistent_name_regex: c.persistent_name_regex || ''
        };
    }

    function loadSettings() {
        $.get('/api/v1/dsc/settings')
            .done(function(s) {
                const cfg = normalizeSettings(s);
                $('#reregistration_mode').val(cfg.reregistration_mode);
                $('#ephemeral_reregistration_mode').val(cfg.ephemeral_reregistration_mode);
                $('#certificate_rotation_enabled').prop('checked', cfg.certificate_rotation_enabled);
                $('#certificate_renewal_days').val(cfg.certificate_renewal_days);
                $('#default_persistent').prop('checked', cfg.default_persistent);
                $('#persistent_name_regex').val(cfg.persistent_name_regex);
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
            default_persistent: $('#default_persistent').prop('checked'),
            persistent_name_regex: $('#persistent_name_regex').val().trim()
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

    // Aperçu (aucune écriture) : combien de nœuds NON persistants matchent la
    // règle saisie. La regex du formulaire est envoyée, pas celle stockée.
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

    // Application réelle : marque persistant les nœuds NON persistants dont le
    // nom matche la règle. La règle ne fait que durcir (jamais démarquer).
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

    loadSettings();
});
