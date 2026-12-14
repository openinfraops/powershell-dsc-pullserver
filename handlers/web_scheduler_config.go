package handlers

import "net/http"

// WebSchedulerConfigHandler displays the scheduler configuration page.
func WebSchedulerConfigHandler(w http.ResponseWriter, r *http.Request) {
	RenderPage(w, r, "scheduler_config.tmpl", "Scheduler")
}
