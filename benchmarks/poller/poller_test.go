package poller

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
)

func TestParseStat(t *testing.T) {
	stat := []byte("1234 (my prog (x)) S 1 1234 1234 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 98765 1000 200 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0")
	comm, ppid, start, ok := parseStat(stat)
	if !ok || comm != "my prog (x)" || ppid != 1 || start != 98765 {
		t.Fatalf("got %q %d %d %v", comm, ppid, start, ok)
	}
	if _, _, _, ok := parseStat([]byte("garbage")); ok {
		t.Fatal("garbage accepted")
	}
}

func TestParseProcNetLine(t *testing.T) {
	line := "   0: 0100007F:1F90 0201A8C0:C350 01 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"
	s, ok := parseProcNetLine(line, false)
	if !ok {
		t.Fatal("not parsed")
	}
	if s.local != "127.0.0.1" || s.lport != 8080 || s.remote != "192.168.1.2" || s.rport != 50000 || s.state != tcpEstablished || s.inode != 12345 || s.family != "inet" {
		t.Fatalf("%+v", s)
	}
	line6 := "   0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 777 1 0000000000000000 100 0 0 10 0"
	s6, ok := parseProcNetLine(line6, true)
	if !ok || s6.local != "::1" || s6.lport != 53 || s6.state != tcpListen || s6.family != "inet6" {
		t.Fatalf("%+v %v", s6, ok)
	}
}

// writeProc builds a fake /proc with the given pids and a tcp table.
func writeProc(t *testing.T, root string, pids map[int]string, tcp string) {
	t.Helper()
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	for pid, comm := range pids {
		d := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := strconv.Itoa(pid) + " (" + comm + ") S 1 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 " + strconv.Itoa(pid*10) + " 0 0 0"
		if err := os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "status"), []byte("Name:\t"+comm+"\nUid:\t1000\t1000\t1000\t1000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "cmdline"), []byte(comm+"\x00--x\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	if err := os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(hdr+tcp), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScanDiffEmitsExecExitConnectAccept(t *testing.T) {
	root := filepath.Join(t.TempDir(), "proc")
	listen := "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 100 1 0 100 0 0 10 0\n"
	writeProc(t, root, map[int]string{100: "init", 200: "old"}, listen)
	p := New(Config{ProcRoot: root, Interval: time.Hour})
	if err := p.Scan(nil); err != nil {
		t.Fatal(err)
	}

	// Next state: 200 gone, 300 new, one established client connection and
	// one accepted server-side connection.
	tcp := listen +
		"   1: 0100007F:C001 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000 0 201 1 0 100 0 0 10 0\n" +
		"   2: 0100007F:1F90 0100007F:C001 01 00000000:00000000 00:00000000 00000000  1000 0 202 1 0 100 0 0 10 0\n"
	writeProc(t, root, map[int]string{100: "init", 300: "newproc"}, tcp)
	var got []event.Event
	if err := p.Scan(func(e event.Event) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	counts := map[event.Type]int{}
	for _, e := range got {
		counts[e.Type]++
		if e.Source != "poll" {
			t.Fatalf("source %q", e.Source)
		}
		switch e.Type {
		case event.TypeExec:
			if e.PID != 300 || e.Comm != "newproc" || e.UID != 1000 || len(e.Argv) != 2 || e.Argv[1] != "--x" {
				t.Fatalf("exec event wrong: %+v", e)
			}
		case event.TypeExit:
			if e.PID != 200 || e.Comm != "old" {
				t.Fatalf("exit event wrong: %+v", e)
			}
		case event.TypeTCPConnect:
			if e.SPort != 0xC001 || e.DPort != 8080 {
				t.Fatalf("connect wrong: %+v", e)
			}
		case event.TypeTCPAccept:
			if e.SPort != 8080 || e.DPort != 0xC001 {
				t.Fatalf("accept wrong: %+v", e)
			}
		}
	}
	if counts[event.TypeExec] != 1 || counts[event.TypeExit] != 1 || counts[event.TypeTCPConnect] != 1 || counts[event.TypeTCPAccept] != 1 {
		t.Fatalf("counts %v", counts)
	}

	// A third identical scan emits nothing.
	got = nil
	if err := p.Scan(func(e event.Event) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("unchanged state produced %d events", len(got))
	}
	if p.Scans() != 3 {
		t.Fatalf("scans %d", p.Scans())
	}
}

func TestRunScansUntilCancelled(t *testing.T) {
	root := filepath.Join(t.TempDir(), "proc")
	writeProc(t, root, map[int]string{1: "init"}, "")
	p := New(Config{ProcRoot: root, Interval: time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx, func(event.Event) {}) }()
	for deadline := time.Now().Add(10 * time.Second); p.Scans() < 3; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("only %d scans in 10s", p.Scans())
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestScanReportsExecOfKnownProcess(t *testing.T) {
	root := filepath.Join(t.TempDir(), "proc")
	writeProc(t, root, map[int]string{7: "shell"}, "")
	p := New(Config{ProcRoot: root})
	if err := p.Scan(nil); err != nil {
		t.Fatal(err)
	}
	writeProc(t, root, map[int]string{7: "newprog"}, "")
	var got []event.Event
	if err := p.Scan(func(e event.Event) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Type != event.TypeExec || got[0].Comm != "newprog" {
		t.Fatalf("got %+v", got)
	}
}
