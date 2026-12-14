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

> Chart.js is loaded as the UMD global build (`chart.umd.js`), which exposes the
> `Chart` global expected by `web/node.js` (`new Chart(...)`). It is pinned to
> `4.6.3` because the console uses the v3/v4 dataset/scale configuration
> (`scales: { y, x }`, `plugins.legend`, `plugins.tooltip.callbacks`), not the
> legacy v2 `yAxes`/`xAxes` form.

The static `/web/` handler serves these files from disk
(`internal/routes/web_routes.go`), so they are packaged into the release zip
via the `xcopy web release\web /E /I` step in `.github/workflows/release.yml`.
