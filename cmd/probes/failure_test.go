//go:build linux && integration

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/pipeline"
)

// The test binary doubles as the probes command, so tests can stop, kill and
// starve a real process.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "trace" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type tracer struct {
	*exec.Cmd
	stderr bytes.Buffer
	done   chan error
}

// startTrace runs "probes trace" and returns once the probes are attached.
func startTrace(t *testing.T, stdout io.Writer, args ...string) *tracer {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p := &tracer{Cmd: exec.Command(self, append([]string{"trace", "--strict"}, args...)...), done: make(chan error, 1)}
	p.Stdout = stdout
	pipe, err := p.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Process.Kill() })
	ready := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(pipe)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			fmt.Fprintln(&p.stderr, sc.Text())
			if strings.HasPrefix(sc.Text(), "ring buffer:") {
				close(ready)
			}
		}
		p.done <- p.Wait()
	}()
	select {
	case <-ready:
	case err := <-p.done:
		t.Fatalf("trace ended early: %v\n%s", err, p.stderr.String())
	case <-time.After(20 * time.Second):
		t.Fatal("trace did not start")
	}
	return p
}

// wait returns the exit error and the summary line.
func (p *tracer) wait(t *testing.T, limit time.Duration) (map[string]any, error) {
	t.Helper()
	select {
	case err := <-p.done:
		_, line, _ := strings.Cut(p.stderr.String(), "summary: ")
		line, _, _ = strings.Cut(line, "\n")
		var m map[string]any
		if line != "" {
			if jerr := json.Unmarshal([]byte(line), &m); jerr != nil {
				t.Fatalf("summary %q: %v", line, jerr)
			}
		}
		return m, err
	case <-time.After(limit):
		t.Fatalf("trace did not end within %s", limit)
		return nil, nil
	}
}

func total(m map[string]any, key string) (n float64) {
	for _, v := range m[key].(map[string]any) {
		n += v.(float64)
	}
	return n
}

func udpFlood(t *testing.T, n int) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	c, err := net.Dial("udp4", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range n {
		_, _ = c.Write([]byte("x"))
	}
}

// A process that is stopped reads nothing. The kernel side must keep the
// high-value events, count the rest, and hand everything over on resume.
func TestStoppedProcessKeepsHighValueEvents(t *testing.T) {
	const wanted = 50
	out := filepath.Join(t.TempDir(), "events.jsonl")
	p := startTrace(t, nil, "--ringbuf-bytes", "256KiB", "--out", out)
	if err := p.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	udpFlood(t, 50000)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	id := fmt.Sprintf("stopped-%d", time.Now().UnixNano())
	for range wanted {
		if err := exec.Command("/bin/true", id).Run(); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	_ = p.Process.Signal(syscall.SIGCONT)
	_ = p.Process.Signal(syscall.SIGINT)
	sum, err := p.wait(t, 20*time.Second)
	if err != nil {
		t.Fatalf("%v\n%s", err, p.stderr.String())
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	execs, connects, lines := 0, 0, 0
	for line := range bytes.Lines(b) {
		var e event.Event
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		lines++
		if e.Type == event.TypeExec && slices.Contains(e.Argv, id) {
			execs++
		}
		if e.Type == event.TypeTCPConnect && int(e.DPort) == ln.Addr().(*net.TCPAddr).Port {
			connects++
		}
	}
	lost := total(sum, "kernel_dropped") + total(sum, "kernel_shed")
	t.Logf("while stopped: %d of %d execs, %d of %d connects kept; %.0f events lost and counted", execs, wanted, connects, wanted, lost)
	if execs != wanted || connects != wanted {
		t.Error("high-value events were lost")
	}
	if lost < 40000 {
		t.Error("the flood was not counted as lost")
	}
	if total(sum, "kernel_submitted") != total(sum, "read") || int(sum["written"].(float64)) != lines {
		t.Errorf("counts do not add up: %v, %d lines", sum, lines)
	}
}

// Nothing may stay attached to the kernel after the process is killed.
func TestKilledProcessLeavesNoProbes(t *testing.T) {
	loaded := func() (n int) {
		for id := ebpf.ProgramID(0); ; {
			next, err := ebpf.ProgramGetNextID(id)
			if errors.Is(err, os.ErrNotExist) {
				return n
			}
			if err != nil {
				t.Fatal(err)
			}
			id = next
			prog, err := ebpf.NewProgramFromID(id)
			if err != nil {
				continue // unloaded meanwhile
			}
			if info, err := prog.Info(); err == nil && strings.HasPrefix(info.Name, "handle_") {
				n++
			}
			prog.Close()
		}
	}
	p := startTrace(t, nil, "--out", "none")
	if n := loaded(); n < 6 {
		t.Fatalf("%d programs loaded while running, want 6", n)
	}
	_ = p.Process.Kill()
	_, _ = p.wait(t, 10*time.Second)
	for deadline := time.Now().Add(10 * time.Second); loaded() != 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d programs still loaded 10s after SIGKILL", loaded())
		}
	}
}

// Nobody reads stdout while programs with long arguments run, so the queue
// fills with the largest events there are. Memory must stay under the bound,
// and an interrupt must still end the process, with an error.
func TestBlockedOutputStaysInMemoryBoundAndExits(t *testing.T) {
	const queue, ring = 4096, 1 << 20
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := startTrace(t, w, "--queue", strconv.Itoa(queue), "--ringbuf-bytes", "1MiB")
	w.Close()
	long := strings.Repeat("a ", event.ArgvFull/2)
	for range queue + queue/4 {
		if err := exec.Command("/bin/true", strings.Fields(long)...).Run(); err != nil {
			t.Fatal(err)
		}
	}
	udpFlood(t, 100000)
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", p.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := strconv.Atoi(regexp.MustCompile(`VmHWM:\s+(\d+) kB`).FindStringSubmatch(string(status))[1])
	bound := pipeline.MemoryBound(queue, ring)
	t.Logf("peak memory %d KiB, bound %d KiB", kb, bound>>10)
	if uint64(kb)<<10 > bound {
		t.Error("over the bound")
	}
	_ = p.Process.Signal(syscall.SIGINT)
	sum, err := p.wait(t, 20*time.Second)
	if err == nil || !strings.Contains(p.stderr.String(), pipeline.ErrOutputStalled.Error()) {
		t.Errorf("err %v\n%s", err, p.stderr.String())
	}
	if int(sum["queue_max_depth"].(float64)) != queue {
		t.Errorf("the queue did not fill: %v", sum["queue_max_depth"])
	}
}

func TestFullDiskEndsTheRun(t *testing.T) {
	p := startTrace(t, nil, "--out", "/dev/full")
	udpFlood(t, 2000) // more than the write buffer holds
	if _, err := p.wait(t, 10*time.Second); err == nil || !strings.Contains(p.stderr.String(), "no space left on device") {
		t.Errorf("err %v\n%s", err, p.stderr.String())
	}
}
