package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExpositionFormat(t *testing.T) {
	r := New()
	ev := r.NewCounterVec("pnp_events_total", "Events read.", "type")
	ev.With("exec").Add(3)
	ev.With("exit").Add(1)
	ev.Set("fork", 7)
	g := r.NewGauge("pnp_queue_depth", "Queue depth.")
	g.Set(12.5)

	var sb strings.Builder
	if err := r.Write(&sb); err != nil {
		t.Fatal(err)
	}
	got := sb.String()
	want := "# HELP pnp_events_total Events read.\n# TYPE pnp_events_total counter\n" +
		"pnp_events_total{type=\"exec\"} 3\npnp_events_total{type=\"exit\"} 1\npnp_events_total{type=\"fork\"} 7\n" +
		"# HELP pnp_queue_depth Queue depth.\n# TYPE pnp_queue_depth gauge\npnp_queue_depth 12.5\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestReregisterReturnsSame(t *testing.T) {
	r := New()
	a := r.NewCounterVec("x", "h", "l")
	b := r.NewCounterVec("x", "h", "l")
	if a != b {
		t.Fatal("re-registration made a new counter")
	}
	if r.NewGauge("g", "h") != r.NewGauge("g", "h") {
		t.Fatal("re-registration made a new gauge")
	}
}

func TestServeHTTP(t *testing.T) {
	r := New()
	r.NewGauge("pnp_up", "1 when running.").Set(1)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("content type %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "pnp_up 1\n") {
		t.Fatalf("body: %s", rec.Body.String())
	}
}
