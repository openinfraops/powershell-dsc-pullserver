// The form of the profile page to change one's own password (#74). An account that signs in
// with SAML does not see it: its password belongs to the identity provider.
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

    $('#ownPasswordForm').on('submit', function(e) {
        e.preventDefault();
        const next = $('#ownNewPassword').val();
        if (next !== $('#ownConfirmPassword').val()) {
            show('The two new passwords are different.', false);
            return;
        }
        $.ajax({
            url: '/api/v1/my/password',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({ current_password: $('#currentPassword').val(), new_password: next })
        }).done(function() {
            $('#ownPasswordForm')[0].reset();
            show('Password changed. Your other sessions are closed.', true);
        }).fail(function(xhr) {
            show(xhr.responseText || 'The password could not be changed.', false);
        });
    });
});
