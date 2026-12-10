$(document).ready(function() {
function getNodeName() {
    var match = window.location.pathname.match(/node\/([^/]+)\/properties/);
    return match ? decodeURIComponent(match[1]) : '';
}
function loadNodeProperties() {
    var node = getNodeName();
    $('#nodeName').text(node);
    $.getJSON('/api/v1/agents/' + node + '/properties', function(data) {
        // Build the rows with jQuery DOM methods so untrusted values (a node
        // property value) are rendered as text and never interpreted as HTML.
        var $tbody = $('#nodePropertiesTable tbody').empty();
        data.forEach(function(np) {
            var $tr = $('<tr>');
            $tr.append($('<td>').attr('data-prop-id', np.property_id));
            $tr.append($('<td>').text(np.value || ''));
            $tr.append($('<td>')
                .append($('<button>').addClass('btn btn-sm btn-info edit-btn').attr('data-id', np.property_id)
                    .append($('<i>').addClass('fas fa-edit')))
                .append(' ')
                .append($('<button>').addClass('btn btn-sm btn-danger delete-btn').attr('data-id', np.property_id)
                    .append($('<i>').addClass('fas fa-trash'))));
            $tbody.append($tr);
        });
        // Fill in the property names
        $.getJSON('/api/v1/properties', function(props) {
            $('#nodePropertiesTable tbody tr').each(function() {
                var propId = $(this).find('td[data-prop-id]').data('prop-id');
                var prop = props.find(function(p) { return p.id === propId; });
                $(this).find('td[data-prop-id]').text(prop ? prop.name : propId);
            });
        });
    });
}
function loadPropertyOptions() {
    $.getJSON('/api/v1/properties', function(props) {
        var $select = $('#modalPropertySelect').empty();
        props.forEach(function(p) {
            $select.append($('<option>').val(p.id).text(p.name));
        });
    });
}
$(function() {
    loadNodeProperties();
    $('#btnAddNodeProperty').click(function() {
        loadPropertyOptions();
        $('#modalPropertyId').val('');
        $('#modalPropertySelect').prop('disabled', false);
        $('#modalPropertyValue').val('');
        $('#nodePropertyModal').modal('show');
    });
    $(document).on('click', '.edit-btn', function() {
        var propId = $(this).data('id');
        var node = getNodeName();
        $.getJSON('/api/v1/agents/' + node + '/properties/' + propId, function(np) {
            loadPropertyOptions();
            $('#modalPropertyId').val(np.property_id);
            $('#modalPropertySelect').val(np.property_id).prop('disabled', true);
            $('#modalPropertyValue').val(np.value);
            $('#nodePropertyModal').modal('show');
        });
    });
    $(document).on('click', '.delete-btn', function() {
        if(confirm('Delete this association?')) {
            var propId = $(this).data('id');
            var node = getNodeName();
            $.ajax({
                url: '/api/v1/agents/' + node + '/properties/' + propId,
                type: 'DELETE',
                success: function() { loadNodeProperties(); }
            });
        }
    });
    $('#saveNodePropertyBtn').click(function(e) {
        e.preventDefault();
        var node = getNodeName();
        var propId = $('#modalPropertyId').val() || $('#modalPropertySelect').val();
        var value = $('#modalPropertyValue').val();
        var method = $('#modalPropertyId').val() ? 'PUT' : 'POST';
        var url = method === 'POST' ? '/api/v1/agents/' + node + '/properties' : '/api/v1/agents/' + node + '/properties/' + propId;
        var data = { property_id: parseInt(propId), value: value };
        $.ajax({
            url: url,
            type: method,
            contentType: 'application/json',
            data: JSON.stringify(data),
            success: function() {
                $('#nodePropertyModal').modal('hide');
                loadNodeProperties();
            }
        });
    });
});
});