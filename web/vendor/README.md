# Vendored web dependencies

The web console (`templates/head.tmpl`, `templates/login.tmpl`) used to load its
client-side libraries from public CDNs. To allow the console to run fully
offline (air-gapped or restricted environments), the shared libraries are now
vendored locally under `web/vendor/` and referenced through `/web/vendor/...`.

Each library is pinned to an exact version and stored as shipped by its
upstream distribution, with no modification. The Font Awesome stylesheet keeps
its `../webfonts/` references, so the `webfonts/` directory is included next to
it to keep the icons working.

| Library | Version | Scope | License | Upstream |
|---|---|---|---|---|
| jQuery | 3.6.0 | JS | MIT | https://jquery.com |
| DataTables | 1.13.7 | CSS + JS | MIT | https://datatables.net |
| Bootstrap | 4.6.2 | CSS + JS | MIT | https://getbootstrap.com |
| AdminLTE | 3.2 | CSS + JS | MIT | https://adminlte.io |
| Font Awesome Free | 5.15.4 | CSS + webfonts | Fonts: SIL OFL 1.1 · Icons: CC BY 4.0 · Code: MIT | https://fontawesome.com |
| Chart.js | 4.6.3 | JS (UMD) | MIT | https://www.chartjs.org |
| vis-network | 9.1.9 | JS | Dual: Apache 2.0 / MIT | https://visjs.github.io/vis-network/ |
| D3.js | 7.9.2 | JS | ISC | https://d3js.org |
| select2 | 4.0.13 | CSS + JS | MIT | https://select2.org |

> Chart.js is loaded as the UMD global build (`chart.umd.js`), which exposes the
> `Chart` global expected by `web/node.js` (`new Chart(...)`). It is pinned to
> `4.6.3` because the console uses the v3/v4 dataset/scale configuration
> (`scales: { y, x }`, `plugins.legend`, `plugins.tooltip.callbacks`), not the
> legacy v2 `yAxes`/`xAxes` form.

> `vis-network` now powers the **rollout dependency map** on the deployment
> rollout overview page (`templates/rollout.tmpl`, loaded via
> `/web/vendor/vis/vis-network.min.js`). `D3.js` previously powered the
> dependency-graph view on the **deployment groups** page
> (`templates/groups.tmpl`); that view was removed, so `D3.js` is no longer
> referenced by any page and is kept here only as a vendored copy (it is not
> loaded).

> `vis-network` is vendored from the upstream `standalone/umd` build of the
> `vis-network@9.1.9` npm distribution: the shipped
> `web/vendor/vis/vis-network.min.js` is **byte-for-byte identical** to
> `https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js`
> (688911 bytes), it is not modified in any way.
> - **Version**: `9.1.9`
> - **Scope**: JS (single `standalone/umd` UMD build)
> - **License**: Dual — Apache License 2.0 / MIT (same as upstream)
> - **Source**: `https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js`
>   (upstream project: `https://visjs.github.io/vis-network/`)
> - **SHA-256**: `f53f833ddb9bf97efe856bb0637d4fe88f39e39999c7e94a4b8afc8de8a1a2e5`

> `select2` powers the searchable dropdown on the **rollout ring detail** page
> (`templates/rollout_ring.tmpl`, `#rollout-deps-select`). It is vendored from
> the upstream npm distribution (`select2@4.0.13`); the shipped files are
> **byte-for-byte identical** to the `jsdelivr` CDN copies and unmodified:
> - **Version**: `4.0.13`
> - **Scope**: CSS + JS (single `dist` UMD build + stylesheet)
> - **License**: MIT (same as upstream)
> - **Sources**: `https://cdn.jsdelivr.net/npm/select2@4.0.13/dist/js/select2.full.min.js`
>   and `https://cdn.jsdelivr.net/npm/select2@4.0.13/dist/css/select2.min.css`
>   (upstream project: `https://select2.org`)
> - **SHA-256**: JS `BE3167962058F03CD7F63B2053FCF5FE63AE43193B7AB8623F4230DF97D58535` ·
>   CSS `15D6AD4DFDB43D0AFFAD683E70029F97A8F8FC8637A28845009EE0542DCCDF81`

The static `/web/` handler serves these files from disk
(`internal/routes/web_routes.go`), so they are packaged into the release zip
via the `xcopy web release\web /E /I` step in `.github/workflows/release.yml`.
