$(function() {
    const urlParams = new URLSearchParams(window.location.search);
    const userId = urlParams.get('id');
    if (!userId) {
        window.location.href = '/web/users';
        return;
    }
    $('#userId').val(userId);
    $.get('/api/v1/my', function(me) {
        // One's own password needs the current one: it is changed on the profile page.
        if (me && String(me.id) === userId) {
            $('#passwordForm').hide();
            $('#ownAccount').show();
        }
        if (me && me.password_rules) $('#passwordRules').text('It needs: ' + me.password_rules.join('; ') + '.');
    });
    $('#passwordForm').on('submit', function(e) {
        e.preventDefault();
        var pwd = $('#newPassword').val();
        var confirm = $('#confirmPassword').val();
        if (pwd !== confirm) {
            $('#passwordMsg').text('Passwords do not match.').addClass('text-danger').removeClass('text-success');
            return false;
        }
        if (!pwd) return;
        $.ajax({
            url: '/api/v1/users/' + userId + '/password',
            type: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({ new_password: pwd }),
            success: function() {
                $('#passwordMsg').text('Password changed successfully.').addClass('text-success').removeClass('text-danger');
                $('#newPassword').val('');
                $('#confirmPassword').val('');
            },
            error: function(xhr) {
                $('#passwordMsg').text(xhr.responseText || 'Error changing password.').addClass('text-danger').removeClass('text-success');
            }
        });
    });
});
