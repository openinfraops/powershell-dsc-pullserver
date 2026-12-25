$(document).ready(function() {
    // HTML-escapes a value for safe insertion into the properties table. The
    // name and description are admin-controlled and persisted unchanged, and
    // DataTables/this renderer writes them directly as cell HTML. Without
    // escaping, a payload such as <img src=x onerror=alert(1)> executes when any
    // authenticated user opens the properties page.
    function esc(text) {
        if (text === null || text === undefined) return '';
        return String(text)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function loadProperties() {
        $.getJSON('/api/v1/properties', function(data) {
            var tbody = '';
            data.forEach(function(prop) {
                tbody += '<tr>' +
                    '<td>' + esc(prop.id) + '</td>' +
                    '<td>' + esc(prop.name) + '</td>' +
                    '<td>' + esc(prop.description || '') + '</td>' +
                    '<td>' + esc(prop.priority) + '</td>' +
                    '<td>' +
                        '<button class="btn btn-sm btn-info edit-btn" data-id="' + esc(prop.id) + '"><i class="fas fa-edit"></i></button> ' +
                        '<button class="btn btn-sm btn-danger delete-btn" data-id="' + esc(prop.id) + '"><i class="fas fa-trash"></i></button>' +
                    '</td>' +
                '</tr>';
            });
            $('#propertiesTable tbody').html(tbody);
        });
    }

    $(function() {
        loadProperties();

        $('#btnAddProperty').click(function() {
            $('#propertyId').val('');
            $('#propertyName').val('');
            $('#propertyDescription').val('');
            $('#propertyPriority').val('0');
            $('#propertyModal').modal('show');
        });

        $(document).on('click', '.edit-btn', function() {
            var id = $(this).data('id');
            $.getJSON('/api/v1/properties/' + id, function(prop) {
                $('#propertyId').val(prop.id);
                $('#propertyName').val(prop.name);
                $('#propertyDescription').val(prop.description);
                $('#propertyPriority').val(prop.priority);
                $('#propertyModal').modal('show');
            });
        });

        $(document).on('click', '.delete-btn', function() {
            if(confirm('Delete this property?')) {
                var id = $(this).data('id');
                $.ajax({
                    url: '/api/v1/properties/' + id,
                    type: 'DELETE',
                    success: function() { loadProperties(); }
                });
            }
        });

        $('#savePropertyBtn').click(function(e) {
            e.preventDefault();
            var id = $('#propertyId').val();
            var prop = {
                name: $('#propertyName').val(),
                description: $('#propertyDescription').val(),
                priority: parseInt($('#propertyPriority').val())
            };
            if(id) {
                $.ajax({
                    url: '/api/v1/properties/' + id,
                    type: 'PUT',
                    contentType: 'application/json',
                    data: JSON.stringify(prop),
                    success: function() {
                        $('#propertyModal').modal('hide');
                        loadProperties();
                    }
                });
            } else {
                $.ajax({
                    url: '/api/v1/properties',
                    type: 'POST',
                    contentType: 'application/json',
                    data: JSON.stringify(prop),
                    success: function() {
                        $('#propertyModal').modal('hide');
                        loadProperties();
                    }
                });
            }
        });
    });
});