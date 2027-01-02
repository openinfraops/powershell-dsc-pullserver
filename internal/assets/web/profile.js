// Global variable to store the user ID
var currentUserId = null;

// HTML-escapes a value for safe insertion into a DataTable cell. The API-token
// label is user-controlled stored text shown in the tokens table; without
// escaping, a crafted label can inject markup that executes when the user
// opens their profile page.
function esc(text) {
    if (text === null || text === undefined) return '';
    return String(text)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

async function copyTextToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return;
    }

    const tempInput = document.createElement('textarea');
    tempInput.value = text;
    tempInput.setAttribute('readonly', '');
    tempInput.style.position = 'absolute';
    tempInput.style.left = '-9999px';
    document.body.appendChild(tempInput);
    tempInput.select();
    document.execCommand('copy');
    document.body.removeChild(tempInput);
}

$(function() {
    // Retrieves the user ID from the JWT
    // The user's email is retrieved via the /api/v1/my API endpoint, which returns the current user's information based on the JWT token sent in the request headers. This allows us to get the user's ID without needing to decode the JWT on the client side.

    // Retrieve the user ID via /api/v1/users?email=...
    $.get('/api/v1/my', function(user) {
        if (!user) return;
        console.log(user);
        $('#profileEmail').text(user.email || '');
        $('#profileName').text(user.first_name + ' ' + user.last_name);
        userId = user.id;
        currentUserId = user.id; // Store the user ID in the global variable
        loadTokens(user.id);
        // Create token
        const maxDays = user.api_token_max_days;
        if (maxDays) {
            $('#tokenDays').attr('max', maxDays).val(maxDays);
            $('#tokenDaysHelp').text('From 1 to ' + maxDays + '. The token is refused after this time.');
        }
        $('#addTokenBtn').click(function() {
            $('#createTokenError').text('');
            $('#createTokenModal').modal('show');
        });
        $('#createTokenForm').on('submit', function(e) {
            e.preventDefault();
            $.ajax({
                url: '/api/v1/users/' + user.id + '/tokens',
                method: 'POST',
                contentType: 'application/json',
                data: JSON.stringify({ label: $('#tokenLabel').val(), expires_in_days: parseInt($('#tokenDays').val(), 10) }),
                success: function(resp) {
                    $('#tokenPlainCode').text(resp.token);
                    $('#copyTokenFeedback').text('Copy this token now. It will not be shown again. It works until ' + apiTokenDates.day(resp.expires_at) + '.');
                    $('#tokenPlainDiv').show();
                    $('#createTokenModal').modal('hide');
                    $('#tokenLabel').val('');
                    loadTokens(user.id);
                },
                error: function(xhr) {
                    $('#createTokenError').text(((xhr.status === 400 || xhr.status === 409) && xhr.responseText) || 'The token could not be created.');
                }
            });
        });
    });
    function loadTokens(userId) {
        $.get('/api/v1/users/' + userId + '/tokens', function(tokens) {
            $('#tokensToReplace').toggle(tokens.some(function(t) {
                const s = apiTokenDates.state(t);
                return t.is_active && (s.expired ? s.stillUsed : s.warn);
            }));
            // Use DataTables to display tokens
            if ($.fn.DataTable.isDataTable('#apiTokensTable')) {
                $('#apiTokensTable').DataTable().clear().rows.add(tokens).draw();
            } else {
                $('#apiTokensTable').DataTable({
                    data: tokens,
                    destroy: true,
                    columns: [
                        { data: 'label', defaultContent: '', render: function(data) { return esc(data); } },
                        { data: 'is_active', render: function(data) { return data ? 'Yes' : 'No'; } },
                        { data: 'created_at', defaultContent: '', render: function(data) { return esc(data); } },
                        { data: 'expires_at', defaultContent: '', render: function(data, type, row) {
                            return type === 'display' && row.is_active ? apiTokenDates.cell(row) : esc(apiTokenDates.day(data));
                        } },
                        { data: 'last_used_at', defaultContent: '', render: function(data) { return esc(apiTokenDates.minute(data)); } },
                        { data: 'revoked_at', defaultContent: '', render: function(data) { return esc(data); } },
                        { data: 'legacy', orderable: false, defaultContent: false, render: function(data, type, row) {
                            // A legacy token (no token_sha256 digest) was
                            // invalidated by the upgrade and must be recreated.
                            return (data || row.legacy) ? '<span class="badge badge-warning" title="This token predates the SHA-256 verification and was invalidated on upgrade; create a new token.">Needs renewal</span>' : '';
                        }},
                        { data: null, orderable: false, render: function(data, type, row) {
                            return (row.is_active ? '<button class="btn btn-sm btn-warning revoke-token" data-id="' + row.id + '">Revoke</button> ' : '') +
                                   '<button class="btn btn-sm btn-danger delete-token" data-id="' + row.id + '">Delete</button>';
                        }}
                    ]
                });
            }
        });
    }
    // Actions revoke/delete
    $('#apiTokensTable').on('click', '.revoke-token', function() {
        const id = $(this).data('id');
        if (!window.confirm('Revoke this API token? It will stop working immediately.')) {
            return;
        }
        $.post('/api/v1/users/' + currentUserId + '/tokens/' + id + '/revoke', function() {
            loadTokens(currentUserId);
        }).fail(function(xhr) {
            alert(xhr.responseText || 'Error revoking token');
        });
    });
    $('#apiTokensTable').on('click', '.delete-token', function() {
        const id = $(this).data('id');
        if (!window.confirm('Delete this API token permanently?')) {
            return;
        }
        $.ajax({
            url: '/api/v1/users/' + currentUserId + '/tokens/' + id,
            type: 'DELETE',
            success: function() { loadTokens(currentUserId); },
            error: function(xhr) {
                alert(xhr.responseText || 'Error deleting token');
            }
        });
    });

    $('#copyTokenBtn').on('click', async function() {
        const token = $('#tokenPlainCode').text();
        if (!token) {
            return;
        }

        try {
            await copyTextToClipboard(token);
            $('#copyTokenFeedback').text('Token copied to clipboard.');
        } catch (error) {
            $('#copyTokenFeedback').text('Copy failed. Select and copy the token manually.');
        }
    });
});
