// The form of the profile page to change one's own password (#74). An account that signs in
// with SAML does not see it: its password belongs to the identity provider. The page
// /web/password uses the same form, and goes on to the console after the change.
$(function() {
    const $msg = $('#ownPasswordMsg');

    function show(text, ok) {
        $msg.text(text).toggleClass('text-success', ok).toggleClass('text-danger', !ok);
    }

    $.get('/api/v1/my', function(user) {
        if (!user || String(user.source).toLowerCase() === 'saml') return;
        if (user.password_rules) {
            $('#ownPasswordRules').text('It needs: ' + user.password_rules.join('; ') + '.');
        }
        $('#ownPasswordCard').show();
    });

    $('#passwordSignOut').on('click', function() {
        $.ajax({ url: '/api/v1/logout', method: 'POST' }).always(function() { window.location.assign('/web/login'); });
    });

    $('#ownPasswordForm').on('submit', function(e) {
        e.preventDefault();
        const password = $('#ownNewPassword').val();
        if (password !== $('#ownConfirmPassword').val()) {
            show('The two new passwords are different.', false);
            return;
        }
        $.ajax({
            url: '/api/v1/my/password',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({ current_password: $('#currentPassword').val(), new_password: password })
        }).done(function() {
            $('#ownPasswordForm')[0].reset();
            const next = $('#ownPasswordForm').data('next');
            if (next) {
                window.location.assign(next);
                return;
            }
            show('Password changed. Your other sessions are closed.', true);
        }).fail(function(xhr) {
            show(xhr.responseText || 'The password could not be changed.', false);
        });
    });
});
