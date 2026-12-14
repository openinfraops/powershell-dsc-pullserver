// HTML-escapes a value for safe insertion into a DataTable cell. Module
// name/version/checksum are stored metadata shown in an admin table; without
// escaping, a crafted module name can inject markup that executes for a user
// who opens the modules page.
function esc(text) {
    if (text === null || text === undefined) return '';
    return String(text)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

window.addEventListener('userReady', function() {
    // Modules table
    var table = $('#modules-table').DataTable({
        ajax: {
            url: '/api/v1/modules',
            dataSrc: ''
        },
        columns: [
            { data: 'name', render: function(data) { return esc(data); } },
            { data: 'version', render: function(data) { return esc(data); } },
            { data: 'checksum', render: function(data) { return esc(data); } },
            { data: 'uploaded_at', render: function(data) { return esc(data); } },
            {
                data: 'id',
                render: function(id, type, row) {
                    if(window.currentUser && window.currentUser.role === 'admin'){
                        return `<button class="btn btn-danger btn-sm btn-delete-module" data-id="${id}"><i class="fas fa-trash"></i></button>`;
                    } else {
                        return '';
                    }
                },
                orderable: false,
                searchable: false
            }
        ]
    });
    // The + button opens the modal
    $('#btn-upload-module').on('click', function() {
        $('#modal-upload-module').modal('show');
    });

    if(window.currentUser && window.currentUser.role === 'admin'){
        $('#btn-upload-module').show();
    }

    // Upload form
    $('#form-upload-module').on('submit', function(e) {
        e.preventDefault();
        var formData = new FormData(this);
        $.ajax({
            url: '/api/v1/modules/upload',
            type: 'POST',
            data: formData,
            processData: false,
            contentType: false,
            success: function(resp) {
                $('#modal-upload-module').modal('hide');
                table.ajax.reload();
                alert('Module uploaded successfully!');
            },
            error: function(xhr) {
                alert('Error uploading module: ' + xhr.responseText);
            }
        });
    });
    // Delete module with confirmation
    $('#modules-table').on('click', '.btn-delete-module', function() {
        var id = $(this).data('id');
        if (confirm('Do you really want to delete this module?')) {
            $.ajax({
                url: '/api/v1/modules/delete?id=' + id,
                type: 'DELETE',
                success: function(resp) {
                    table.ajax.reload();
                    alert('Module deleted!');
                },
                error: function(xhr) {
                    alert('Error deleting module: ' + xhr.responseText);
                }
            });
        }
    });
});
