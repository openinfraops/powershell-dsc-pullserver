// HTML-escapes a value for safe insertion into a DataTables cell. The profile
// fields (first_name, last_name, email) are populated from SAML-mapped claims that
// an ordinary provisioned user can control, and DataTables' default string-cell
// writer assigns the value directly as cell HTML. Without escaping, attacker
// markup such as <img src=x onerror=alert(1)> executes when an administrator opens
// /web/users.
function esc(text) {
    if (text === null || text === undefined) return '';
    return String(text)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Shows why the server refused a change (for example: the last administrator).
function showError(xhr) {
    alert((xhr && xhr.status === 409 && xhr.responseText) || 'The change could not be saved.');
}

$(function() {
    let usersTable = $('#users-table').DataTable({
        ajax: {
            url: '/api/v1/users',
            dataSrc: ''
        },
        columns: [
            { data: 'first_name', defaultContent: '', render: function(data) { return esc(data); } },
            { data: 'last_name', defaultContent: '', render: function(data) { return esc(data); } },
            { data: 'email', defaultContent: '', render: function(data) { return esc(data); } },
            { data: 'is_active', render: function(data) { return `<span class="badge badge-${data ? 'success' : 'danger'}">${data ? 'Yes' : 'No'}</span>`; } },
            { data: 'created_at', defaultContent: '', render: function(data) { return esc(data); } },
            { data: 'last_logon_date', defaultContent: '', render: function(data) { return esc(data); } },
            { data: null, orderable: false, render: function(data, type, row) {
                let html = `
                    <button class="btn btn-sm btn-info edit-user" data-id="${row.id}"><i class="fas fa-edit"></i></button>
                `;
                if (!row.source || row.source.toLowerCase() === 'local') {
                    html += `<button class="btn btn-sm btn-warning password-user" data-id="${row.id}"><i class="fas fa-key"></i></button>`;
                }
                html += `
                    <button class="btn btn-sm btn-danger delete-user" data-id="${row.id}"><i class="fas fa-trash"></i></button>
                    <button class="btn btn-sm btn-${row.is_active ? 'warning' : 'success'} toggle-active" data-id="${row.id}" data-active="${row.is_active}">
                        <i class="fas fa-${row.is_active ? 'ban' : 'check'}"></i>
                    </button>
                `;
                return html;
            }}
        ]
    });

    // Actions
    $('#users-table').on('click', '.delete-user', function() {
        if(confirm('Delete this user ?')) {
            $.ajax({
                url: '/api/v1/users/' + $(this).data('id'),
                type: 'DELETE',
                success: function() {
                    usersTable.ajax.reload(null, false);
                },
                error: showError
            });
        }
    });
    $('#users-table').on('click', '.toggle-active', function() {
        const id = $(this).data('id');
        const active = !$(this).data('active');
        $.post('/api/v1/users/' + id + '/active?active=' + (active ? '1' : '0'), function() {
            usersTable.ajax.reload(null, false);
        }).fail(showError);
    });
    $('#users-table').on('click', '.edit-user', function() {
        window.location.href = '/web/user_edit?id=' + $(this).data('id');
    });
    $('#users-table').on('click', '.password-user', function() {
        window.location.href = '/web/user_password?id=' + $(this).data('id');
    });

    // Dynamically fills the role list.
    $.get('/api/v1/user_roles', function(roles) {
        var $role = $('#role');
        $role.empty();
        $.each(roles, function(i, r) {
            $role.append($('<option>', { value: r, text: r }));
        });
    });
    // Create user.
    $('#createUserForm').on('submit', function(e) {
        e.preventDefault();
        $('#createUserError').hide();
        var data = {
            first_name: $('#firstName').val(),
            last_name: $('#lastName').val(),
            email: $('#email').val(),
            password: $('#password').val(),
            is_active: $('#isActive').val(),
            role: $('#role').val()
        };
        $.ajax({
            url: '/api/v1/users',
            method: 'POST',
            contentType: 'application/json',
            data: JSON.stringify(data),
            success: function() {
                $('#createUserModal').modal('hide');
                $('#createUserForm')[0].reset();
                usersTable.ajax.reload(null, false);
            },
            error: function(xhr) {
                let msg = 'Error during creation.';
                if (xhr.status === 400 && xhr.responseText) msg = xhr.responseText; // for example the password rules
                $('#createUserError').text(msg).show();
            }
        });
    });
    // Resets the form on each open.
    $('#createUserModal').on('show.bs.modal', function() {
        $('#createUserForm')[0].reset();
        $('#createUserError').hide();
    });
});
