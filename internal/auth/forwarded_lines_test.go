package auth

import (
	"net/http/httptest"
	"testing"
)

func TestClientIP_SeveralForwardedLines(t *testing.T) {
	proxies := []string{"192.0.2.10", "192.0.2.11"}
	for _, c := range []struct {
		lines []string
		want  string
	}{
		{[]string{"1.2.3.4", "198.51.100.7"}, "198.51.100.7"},
		{[]string{"1.2.3.4, 5.6.7.8", "198.51.100.7, 192.0.2.11"}, "198.51.100.7"},
		{[]string{"1.2.3.4", "198.51.100.7", "192.0.2.11"}, "198.51.100.7"},
		{[]string{"1.2.3.4", ""}, "1.2.3.4"},
		{[]string{"1.2.3.4", "text"}, "192.0.2.10"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "192.0.2.10:443"
		for _, line := range c.lines {
			r.Header.Add("X-Forwarded-For", line)
		}
		if got := ClientIP(r, proxies); got != c.want {
			t.Errorf("%q: %s, want %s", c.lines, got, c.want)
		}
	}
}
