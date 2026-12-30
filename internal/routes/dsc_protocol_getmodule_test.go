package routes

import (
	"crypto/x509"
	"net/http"
	"strings"
	"testing"
)

// GetModule, MS-DSCPM §3.7:
// GET Modules(ModuleName='<name>',ModuleVersion='<version>')/ModuleContent.

// webModule is the content of the module xWebSite 2.6.0.0 in the tests of the protocol.
var webModule = []byte("PK\x03\x04 zip of xWebSite\x00\r\n")

const webModulePath = "Modules(ModuleName='xWebSite',ModuleVersion='2.6.0.0')/ModuleContent"

// nodeWithModule is registeredNode, with the module xWebSite published.
func nodeWithModule(t *testing.T, s *dscServer) *x509.Certificate {
	t.Helper()
	s.publishModule(t, "xWebSite", "2.6.0.0", webModule)
	return registeredNode(t, s)
}

func TestDSCProtocol_GetModule_OK(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		assertFile(t, s.do(t, http.MethodGet, webModulePath, nodeWithModule(t, s), nil), webModule)
	})
}

func TestDSCProtocol_GetModule_SpaceAfterComma(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		path := strings.Replace(webModulePath, ",", ",%20", 1)
		assertFile(t, s.do(t, http.MethodGet, path, nodeWithModule(t, s), nil), webModule)
	})
}

// Checksum in the address is an option of this server, not a part of the specification.
func TestDSCProtocol_GetModule_Checksum(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := nodeWithModule(t, s)
		assertFile(t, s.do(t, http.MethodGet, webModulePath+"?Checksum="+sha256Hex(webModule), cert, nil), webModule)
		rec := s.do(t, http.MethodGet, webModulePath+"?Checksum="+sha256Hex([]byte("another zip")), cert, nil)
		assertStatus(t, rec, http.StatusBadRequest)
		assertNotLeaked(t, rec, webModule)
	})
}

func TestDSCProtocol_GetModule_Unknown(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := nodeWithModule(t, s)
		for _, path := range []string{
			"Modules(ModuleName='xNothing',ModuleVersion='2.6.0.0')/ModuleContent",
			"Modules(ModuleName='xWebSite',ModuleVersion='9.9.9.9')/ModuleContent",
		} {
			assertStatus(t, s.do(t, http.MethodGet, path, cert, nil), http.StatusNotFound)
		}
	})
}

func TestDSCProtocol_GetModule_MissingVersion(t *testing.T) {
	forEachEngine(t, func(t *testing.T, s *dscServer) {
		cert := nodeWithModule(t, s)
		assertStatus(t, s.do(t, http.MethodGet, "Modules(ModuleName='xWebSite')/ModuleContent", cert, nil), http.StatusBadRequest)
	})
}
