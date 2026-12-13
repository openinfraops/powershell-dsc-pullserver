// Displays the error message based on the error URL parameter.
$(function() {
    function getUrlParam(name) {
        const results = new RegExp('[?&]' + name + '=([^&#]*)').exec(window.location.search);
        return results ? decodeURIComponent(results[1].replace(/\+/g, ' ')) : null;
    }
    var error = getUrlParam('error');
    if (error) {
        var msg = '';
        if (error === 'deny') {
            msg = 'Access denied: your account is not part of any group authorized to access the console. Please contact an administrator.';
        } else if (error === 'blocked') {
            msg = 'Your account is disabled. Please contact an administrator to reactivate it.';
        } else {
            msg = 'An error occurred during login. Please try again or contact an administrator.';
        }
        $('#loginError').text(msg).show();
    }
    $('#loginForm').on('submit', function(e) {
        e.preventDefault();
        $('#loginError').hide();
        $.ajax({
            url: '/api/v1/login',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify({
                username: $('#username').val(),
                password: $('#password').val()
            }),
            success: function(resp) {
                window.location.href = '/web';
            },
            error: function(xhr) {
                $('#loginError').text('Invalid credentials').show();
            }
        });
    });
});
