package logx

import "testing"

// TestIntegrityEventIs1700EvenWhenMessageMentionsApplied: an explicit ID does not depend
// on the wording, and the event leaves whatever the level of the file is.
func TestIntegrityEventIs1700EvenWhenMessageMentionsApplied(t *testing.T) {
	sink := &recordingSink{}
	l := New(nil, LevelError, sink)
	l.Event(EventIntegrity, LevelWarn, "integrity", "stored MOF was applied, then drift, then reboot; server unreachable", nil)
	if len(sink.events) != 1 || sink.events[0].eventID != 1700 {
		t.Fatalf("events = %+v, want one 1700", sink.events)
	}
}

// TestCertificateErrorIs1501: same for the certificate.
func TestCertificateErrorIs1501(t *testing.T) {
	sink := &recordingSink{}
	l := New(nil, LevelInfo, sink)
	l.Event(EventCertProblem, LevelError, "cert", "no signer for the applied configurations", nil)
	if len(sink.events) != 1 || sink.events[0].eventID != 1501 || sink.events[0].level != LevelError {
		t.Fatalf("events = %+v, want one 1501 at error level", sink.events)
	}
}

func TestEventIDsAreUnique(t *testing.T) {
	seen := map[EventID]bool{}
	for _, id := range EventIDs() {
		if seen[id] {
			t.Errorf("event ID %d is used twice", id)
		}
		seen[id] = true
	}
	for _, id := range []EventID{1000, 1001, 1100, 1101, 1200, 1201, 1202, 1300, 1301, 1400, 1500, 1501, 1600, 1700, 1900} {
		if !seen[id] {
			t.Errorf("event ID %d is missing", id)
		}
	}
}

// TestUnknownMessageIsNotCertificateRotated: 1500 is only for a rotated certificate.
func TestUnknownMessageIsNotCertificateRotated(t *testing.T) {
	sink := &recordingSink{}
	l := New(nil, LevelInfo, sink)
	l.Warn("svc", "policy reload failed; using previous policy", nil)
	l.Warn("lcm", "cannot read the LCM", nil)
	for _, e := range sink.events {
		if e.eventID != 1900 {
			t.Errorf("%q has event ID %d, want 1900", e.message, e.eventID)
		}
	}
}
