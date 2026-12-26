//go:build linux && integration

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
)

// Runs the trace command as a user would, with metrics on and events going to
// a file, and checks both against a process and a connection made here.
func TestTraceCommandWritesEventsAndMetrics(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	out := filepath.Join(t.TempDir(), "events.jsonl")
	done := make(chan error, 1)
	go func() {
		done <- cmdTrace([]string{"--strict", "--duration", "5s", "--metrics", addr, "--out", out})
	}()

	scrape := func() string {
		resp, err := http.Get("http://" + addr + "/metrics")
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	for deadline := time.Now().Add(4 * time.Second); scrape() == ""; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("metrics endpoint did not come up")
		}
	}
	id := fmt.Sprintf("trace-%d", time.Now().UnixNano())
	_ = exec.Command("/bin/sh", "-c", "exit 3", id).Run()
	time.Sleep(1500 * time.Millisecond) // counters refresh every second
	metrics := scrape()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{`pnp_kernel_submitted_total{type="exec"}`, `pnp_events_written_total{type="exec"}`, `pnp_events_read_total{type="tcp_connect"}`} {
		m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + ` (\d+)$`).FindStringSubmatch(metrics)
		if m == nil {
			t.Errorf("no %s in metrics:\n%s", name, metrics)
			continue
		}
		if n, _ := strconv.Atoi(m[1]); n < 1 {
			t.Errorf("%s is %d", name, n)
		}
	}

	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var pid uint32
	var exited, connected bool
	for sc := bufio.NewScanner(f); sc.Scan(); {
		var e event.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("bad line %q: %v", sc.Text(), err)
		}
		switch {
		case e.Type == event.TypeExec && slices.Contains(e.Argv, id):
			pid = e.PID
			t.Log(sc.Text())
		case e.Type == event.TypeExit && pid != 0 && e.PID == pid:
			exited = *e.ExitCode == 3
			t.Log(sc.Text())
		case e.Type == event.TypeTCPConnect && int(e.DPort) == port && !connected:
			connected = true
			t.Log(sc.Text())
		}
	}
	if pid == 0 || !exited || !connected {
		t.Errorf("exec %v, exit with code 3 %v, connect %v", pid != 0, exited, connected)
	}
}
