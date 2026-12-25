$(document).ready(function() {
    // Displays the total number of configurations
    $.getJSON('/api/v1/configuration_models?count=1', function(data) {
        if (data && typeof data.count !== 'undefined') {
            $('#total-configurations').text(data.count);
        }
    });

    // Displays the total number of agents
    $.getJSON('/api/v1/agents?count=1', function(data) {
        if (data && typeof data.count !== 'undefined') {
            $('#total-agents').text(data.count);
        }
    });

    // Displays the total number of modules
    $.getJSON('/api/v1/modules?count=1', function(data) {
        if (data && typeof data.count !== 'undefined') {
            $('#total-modules').text(data.count);
        }
    });

    // Pie chart: breakdown of agent status (Configuration Status Overview)
    $.getJSON('/api/v1/agents?stats', function(stats) {
        // One status per node, decided by the server: the slices always add up to
        // the number of nodes.
        const deployment = {};
        Object.keys(window.Deployment.STATUSES).forEach(function (k) { deployment[k] = (stats && stats['deployment_' + k]) || 0; });
        const keys = Object.keys(window.Deployment.STATUSES).filter(function (k) { return deployment[k] > 0; });
        const hidden = {};

        // "At-risk certificates" badge (expired + expiring within 30 days)
        let certsExpired = (stats && typeof stats.certs_expired !== 'undefined') ? stats.certs_expired : 0;
        let certsExpiring = (stats && typeof stats.certs_expiring !== 'undefined') ? stats.certs_expiring : 0;
        let totalAtRisk = certsExpired + certsExpiring;
        if ($('#total-certs-at-risk').length) {
            $('#total-certs-at-risk').text(totalAtRisk > 0 ? totalAtRisk : '0');
        }

        // "Quarantined nodes" badge (no tag, never served a configuration - R3)
        let quarantined = (stats && typeof stats.quarantined !== 'undefined') ? stats.quarantined : 0;
        if ($('#total-quarantined').length) {
            $('#total-quarantined').text(quarantined > 0 ? quarantined : '0');
        }

        const ctx = document.getElementById('agents-pie').getContext('2d');
        const chart = new Chart(ctx, {
            type: 'pie',
            data: {
                labels: keys.map(function (k) { return window.Deployment.STATUSES[k][0]; }),
                datasets: [{
                    data: keys.map(function (k) { return deployment[k]; }),
                    backgroundColor: keys.map(function (k) { return window.Deployment.STATUSES[k][2]; }),
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    legend: { display: false }
                }
            }
        });

        // Clickable legend: one entry per status present.
        const $legend = $('#agents-pie-legend').empty();
        keys.forEach(function (k) {
            const def = window.Deployment.STATUSES[k];
            $('<span class="legend-selectable active" style="cursor:pointer;display:inline-flex;align-items:center;"></span>')
                .append($('<span style="display:inline-block;width:18px;height:12px;margin-right:5px;"></span>').css('background', def[2]))
                .append(document.createTextNode(def[0] + ' (' + deployment[k] + ')'))
                .on('click', function () {
                    hidden[k] = !hidden[k];
                    $(this).toggleClass('active', !hidden[k]);
                    chart.data.datasets[0].data = keys.map(function (x) { return hidden[x] ? 0 : deployment[x]; });
                    chart.update();
                })
                .appendTo($legend);
        });
        // Visual style for .active
        $('<style>.legend-selectable{opacity:0.6;} .legend-selectable.active{font-weight:bold;opacity:1;text-decoration:underline;}</style>').appendTo('head');
    });
});
