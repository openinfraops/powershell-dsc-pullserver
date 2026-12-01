// If the JWT token is invalid (401 on an AJAX request), redirect to /web/login
$(document).ajaxError(function(event, jqxhr, settings, thrownError) {
    if (jqxhr.status === 401) {
        window.location.href = '/web/login';
    }
});
