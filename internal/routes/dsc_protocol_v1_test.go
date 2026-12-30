package routes

import (
	"net/http"
	"testing"
)

// The operations of the versions 1.0 and 1.1 of MS-DSCPM are not implemented. An old node must
// get a refusal, never a configuration or a module. The refusal matters more than its code: a
// 404 would be right too, a 200 would be a bug.
//
// The two 403 come from the handler of GetReports: its route takes every GET in two parts that
// no other route takes. It does not know the node, and refuses it.

const v1ConfigurationID = "40000000-0000-0000-0000-000000000001"

func checkV1Refused(t *testing.T, method, path string, want int) {
	t.Helper()
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		rec := s.do(t, method, path, nodeWithModule(t, s), []byte(`{}`))
		assertStatus(t, rec, want)
		assertNotLeaked(t, rec, webMOF)
		assertNotLeaked(t, rec, webModule)
		assertReports(t, s, 0)
	})
}

func TestDSCProtocol_V1_GetAction(t *testing.T) {
	checkV1Refused(t, http.MethodPost, "Action(ConfigurationId='"+v1ConfigurationID+"')/GetAction", http.StatusMethodNotAllowed)
}

func TestDSCProtocol_V1_GetConfiguration(t *testing.T) {
	checkV1Refused(t, http.MethodGet, "Action(ConfigurationId='"+v1ConfigurationID+"')/ConfigurationContent", http.StatusForbidden)
}

func TestDSCProtocol_V1_GetModule(t *testing.T) {
	checkV1Refused(t, http.MethodGet, "Module(ConfigurationId='"+v1ConfigurationID+"',ModuleName='xWebSite',ModuleVersion='2.6.0.0')/ModuleContent", http.StatusBadRequest)
}

func TestDSCProtocol_V1_SendStatusReport(t *testing.T) {
	checkV1Refused(t, http.MethodPost, "Node(ConfigurationId='"+v1ConfigurationID+"')/SendStatusReport", http.StatusMethodNotAllowed)
}

func TestDSCProtocol_V1_GetStatusReport(t *testing.T) {
	checkV1Refused(t, http.MethodGet, "Node(ConfigurationId='"+v1ConfigurationID+"')/StatusReports", http.StatusForbidden)
}
