// The API tokens of every account, the first to end first (#75). For the administrators, on the
// page "Users".
$(function() {
    // The labels and the e-mails are typed by users.
    const text = (data) => $('<i>').text(data || '').html();

    const table = $('#all-tokens-table').DataTable({
        ajax: { url: '/api/v1/tokens', dataSrc: '' },
        order: [[2, 'asc']],
        columns: [
            { data: 'owner', render: text },
            { data: 'label', render: text },
            { data: 'expires_at', render: (data, type, row) => (type === 'display' ? apiTokenDates.cell(row) : data) },
            { data: 'last_used_at', defaultContent: '', render: (data) => text(apiTokenDates.minute(data)) },
            { data: 'id', orderable: false, render: (id) => '<button class="btn btn-sm btn-warning revoke-token" data-id="' + Number(id) + '">Revoke</button>' }
        ]
    });

    $('#all-tokens-table').on('click', '.revoke-token', function() {
        const row = table.row($(this).closest('tr')).data();
        if (!window.confirm('Revoke the token "' + row.label + '" of ' + row.owner + '? It will stop working immediately.')) return;
        $.ajax({ url: '/api/v1/users/' + row.user_id + '/tokens/' + row.id + '/revoke', method: 'POST' })
            .done(() => table.ajax.reload(null, false))
            .fail(() => alert('The token could not be revoked.'));
    });
});
