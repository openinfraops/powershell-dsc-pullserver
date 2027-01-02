package dsc

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	store "github.com/openinfraops/powershell-dsc-pullserver/v2/internal/store"
)

// A new node whose pre-enrolment could not be read must try again. If it was accepted, it
// would have no tag, and its pre-enrolment would be ignored from then on: its name is active.
func TestNewNodeWithAnUnreadablePreEnrolment(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"found", nil, true},
		{"none", sql.ErrNoRows, true},
		{"ignored", store.ErrPreEnrolmentIgnored, true},
		{"database error", errors.New("the database is locked"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			f := &registerFlow{w: rec, agentId: "aaaaaaaa-0000-0000-0000-00000000000a", isNewNode: true}
			if got := f.findTrashedPreEnrolment("", tc.err); got != tc.want {
				t.Errorf("continue = %v, want %v", got, tc.want)
			}
			if !tc.want && rec.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", rec.Code)
			}
		})
	}
}
