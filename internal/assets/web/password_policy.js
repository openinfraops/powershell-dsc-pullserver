// The rules for the passwords of the local accounts, on the page "Authentication" (#74).
$(function() {
    const url = '/api/v1/authentication/settings';
    const $form = $('#password-policy-form');
    const $status = $('#password-policy-status');
    const switches = ['password_require_upper', 'password_require_lower', 'password_require_digit', 'password_require_special', 'password_refuse_personal', 'password_change_at_first_sign_in'];
    const numbers = ['password_min_length', 'password_history', 'password_max_age_days', 'login_max_attempts', 'login_max_attempts_per_address', 'login_window_minutes', 'api_token_max_days'];

    function show(text, ok) {
        $status.text(text).toggleClass('text-success', ok).toggleClass('text-danger', !ok);
    }

    function fill(settings) {
        numbers.forEach((name) => $('#' + name).val(settings[name]));
        switches.forEach((name) => $('#' + name).prop('checked', !!settings[name]));
    }

    // Save stays disabled until the current rules are shown: an empty form must not replace them.
    $.get(url)
        .done(function(settings) {
            fill(settings);
            $('#password-policy-save').prop('disabled', false);
        })
        .fail(function() { show('The rules could not be read.', false); });

    $form.on('submit', function(e) {
        e.preventDefault();
        const settings = {};
        numbers.forEach((name) => { settings[name] = parseInt($('#' + name).val(), 10); });
        switches.forEach((name) => { settings[name] = $('#' + name).prop('checked'); });
        $.ajax({ url: url, method: 'PUT', contentType: 'application/json', data: JSON.stringify(settings) })
            .done(function(saved) {
                fill(saved);
                show('Rules saved.', true);
            })
            .fail(function(xhr) { show(xhr.responseText || 'The rules could not be saved.', false); });
    });
});
