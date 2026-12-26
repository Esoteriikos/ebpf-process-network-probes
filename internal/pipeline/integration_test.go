//go:build linux && integration

package pipeline

import (
	"context"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/Esoteriikos/ebpf-process-network-probes/internal/event"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/probe"
	"github.com/Esoteriikos/ebpf-process-network-probes/internal/queue"
)

func TestMain(m *testing.M) {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	fmt.Printf("kernel %s", b)
	os.Exit(m.Run())
}

func open(t *testing.T, opts probe.Options) *probe.Tracer {
	t.Helper()
	opts.Strict = true
	tr, err := probe.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

// drain returns everything in the ring buffers.
func drain(t *testing.T, tr *probe.Tracer) []event.Event {
	t.Helper()
	var out []event.Event
	for _, r := range tr.Readers() {
		if err := r.Flush(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			e, err := r.Read()
			if probe.IsDone(err) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			e.SplitArgv()
			out = append(out, e)
		}
	}
	return out
}

func find(events []event.Event, match func(event.Event) bool) *event.Event {
	if i := slices.IndexFunc(events, match); i >= 0 {
		return &events[i]
	}
	return nil
}

func TestProcessEventFields(t *testing.T) {
	tr := open(t, probe.Options{})
	id := fmt.Sprintf("fields-%d", time.Now().UnixNano())
	long := id + string(slices.Repeat([]byte("x"), event.ArgvFull))
	_ = exec.Command("/bin/sh", "-c", "exit 3", id).Run()
	_ = exec.Command("/bin/sh", "-c", "kill -9 $$", id+"-killed").Run()
	_ = exec.Command("/bin/true", long).Run()
	events := drain(t, tr)

	execOf := func(arg string) *event.Event {
		e := find(events, func(e event.Event) bool { return e.Type == event.TypeExec && slices.Contains(e.Argv, arg) })
		if e == nil {
			t.Fatalf("no exec event with argument %q", arg)
		}
		return e
	}
	exitOf := func(pid uint32) *event.Event {
		e := find(events, func(e event.Event) bool { return e.Type == event.TypeExit && e.PID == pid })
		if e == nil {
			t.Fatalf("no exit event for pid %d", pid)
		}
		return e
	}

	ex := execOf(id)
	if want := []string{"/bin/sh", "-c", "exit 3", id}; !slices.Equal(ex.Argv, want) || ex.Comm != "sh" || ex.UID != uint32(os.Getuid()) || ex.ArgvTruncated {
		t.Errorf("exec event: %+v", ex)
	}
	if d := time.Since(ex.Time); d < 0 || d > time.Minute {
		t.Errorf("exec time is %s ago", d)
	}
	if x := exitOf(ex.PID); *x.ExitCode != 3 || x.Signal != 0 || x.PPID != ex.PPID {
		t.Errorf("exit event: %+v code %d", x, *x.ExitCode)
	}
	if f := find(events, func(e event.Event) bool { return e.Type == event.TypeFork && e.PID == ex.PID }); f == nil || f.PPID != ex.PPID {
		t.Errorf("fork event for pid %d: %+v", ex.PID, f)
	}
	if x := exitOf(execOf(id + "-killed").PID); x.Signal != 9 {
		t.Errorf("killed process: %+v", x)
	}
	if e := find(events, func(e event.Event) bool { return e.Type == event.TypeExec && e.ArgvTruncated && e.PPID == ex.PPID }); e == nil {
		t.Error("long argv was not marked truncated")
	}
}

func TestNetworkEventFields(t *testing.T) {
	tr := open(t, probe.Options{})
	for _, addr := range []string{"127.0.0.1", "::1"} {
		ln, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
		if err != nil {
			t.Logf("skipping %s: %v", addr, err)
			continue
		}
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		cli, srv := c.LocalAddr().(*net.TCPAddr), ln.Addr().(*net.TCPAddr)
		s.Close()
		c.Close()
		ln.Close()
		events := drain(t, tr)
		has := func(ty event.Type, sport, dport int) {
			e := find(events, func(e event.Event) bool {
				return e.Type == ty && int(e.SPort) == sport && int(e.DPort) == dport
			})
			if e == nil || e.SAddr != addr || e.DAddr != addr {
				t.Errorf("%s %s %d>%d: %+v", addr, ty, sport, dport, e)
			}
		}
		has(event.TypeTCPConnect, cli.Port, srv.Port)
		has(event.TypeTCPAccept, srv.Port, cli.Port)
	}

	// Unconnected send: the destination is in the message, not the socket.
	recv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	send, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer send.Close()
	if _, err := send.WriteTo([]byte("hello"), recv.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	port := recv.LocalAddr().(*net.UDPAddr).Port
	e := find(drain(t, tr), func(e event.Event) bool { return e.Type == event.TypeUDPSend && int(e.DPort) == port })
	if e == nil || e.DAddr != "127.0.0.1" || e.Bytes != 5 || int(e.SPort) != send.LocalAddr().(*net.UDPAddr).Port {
		t.Errorf("udp event: %+v", e)
	}
}

func sendUDP(t *testing.T, n int) (port int) {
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
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// With nobody reading a one-page ring buffer, a burst must overflow it, and
// every event must be accounted for as either readable or dropped.
func TestKernelCountsDropsWhenRingBufferIsFull(t *testing.T) {
	const sent = 500
	tr := open(t, probe.Options{RingBytes: uint32(os.Getpagesize()), Transport: probe.Single, Probes: map[probe.Name]bool{probe.UDPSend: true}})
	port := sendUDP(t, sent)
	before, err := tr.Counters()
	if err != nil {
		t.Fatal(err)
	}
	events := drain(t, tr)
	after, err := tr.Counters()
	if err != nil {
		t.Fatal(err)
	}
	u := event.TypeUDPSend
	if before.Dropped[u] == 0 || before.Submitted[u]+before.Dropped[u] < sent {
		t.Errorf("sent %d, submitted %d, dropped %d", sent, before.Submitted[u], before.Dropped[u])
	}
	if n := uint64(len(events)); n < before.Submitted[u] || n > after.Submitted[u] {
		t.Errorf("read %d, submitted %d to %d", n, before.Submitted[u], after.Submitted[u])
	}
	if find(events, func(e event.Event) bool { return int(e.DPort) == port }) == nil {
		t.Error("none of the sent datagrams were captured")
	}
}

// A slow writer behind a small queue must lose events in user space, not in
// the kernel, and the counts must add up.
func TestQueueDropsUnderSlowWriter(t *testing.T) {
	for _, pol := range []queue.Policy{queue.DropOldest, queue.DropNewest} {
		t.Run(pol.String(), func(t *testing.T) {
			tr := open(t, probe.Options{Probes: map[probe.Name]bool{probe.UDPSend: true}})
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan Stats)
			go func() {
				st, err := Run(ctx, TracerSource{T: tr}, Config{QueueSize: 16, Policy: pol,
					Observe: func(event.Event) { time.Sleep(time.Millisecond) }})
				if err != nil {
					t.Error(err)
				}
				done <- st
			}()
			sendUDP(t, 1000)
			cancel()
			st := <-done
			if st.QueueDropped == 0 || st.Kernel.TotalLost() != 0 {
				t.Errorf("queue drops %d, kernel drops %d", st.QueueDropped, st.Kernel.TotalLost())
			}
			if st.Read["udp_send"] < 1000 || st.Written+st.QueueDropped != st.Read["udp_send"] {
				t.Errorf("read %d, written %d, dropped %d", st.Read["udp_send"], st.Written, st.QueueDropped)
			}
		})
	}
}

// Cancelling must end a run even when no event ever arrives to wake the reader.
func TestCancelStopsAnIdleRun(t *testing.T) {
	tr := open(t, probe.Options{Probes: map[probe.Name]bool{probe.TCPAccept: true}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, TracerSource{T: tr}, Config{})
		done <- err
	}()
	time.Sleep(200 * time.Millisecond) // let Read block
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop within 5s of cancel")
	}
}

// Events keep coming while a run ends. Every one the kernel counted as sent
// must still be read.
func TestCountsMatchWhenStoppedUnderLoad(t *testing.T) {
	tr := open(t, probe.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	stop, sent := make(chan struct{}), make(chan struct{}, 2)
	for range cap(sent) {
		c, err := net.Dial("udp4", pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer func() { c.Close(); sent <- struct{}{} }()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = c.Write([]byte("x"))
				}
			}
		}()
	}
	time.AfterFunc(300*time.Millisecond, cancel)
	st, err := Run(ctx, TracerSource{T: tr}, Config{})
	close(stop)
	for range cap(sent) {
		<-sent
	}
	if err != nil {
		t.Fatal(err)
	}
	if st.Read["udp_send"] == 0 {
		t.Error("no UDP event was read")
	}
	if !maps.Equal(st.Read, st.KernelSubmit) {
		t.Errorf("read %v, but the kernel sent %v", st.Read, st.KernelSubmit)
	}
}

// Nobody reads while a flood of UDP sends arrives, then a few programs run and
// connect. Without priorities the flood has taken all the space. With them,
// every one of the later exec and connect events must survive.
func TestHighValueEventsSurviveAFlood(t *testing.T) {
	const wanted = 20
	for _, tc := range []struct {
		transport probe.Transport
		survive   bool
	}{{probe.Single, false}, {probe.Watermark, true}, {probe.Split, true}} {
		t.Run(tc.transport.String(), func(t *testing.T) {
			tr := open(t, probe.Options{RingBytes: 64 << 10, Transport: tc.transport})
			sendUDP(t, 5000)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			id := fmt.Sprintf("flood-%d", time.Now().UnixNano())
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
			kc, err := tr.Counters()
			if err != nil {
				t.Fatal(err)
			}
			execs, connects := 0, 0
			for _, e := range drain(t, tr) {
				switch {
				case e.Type == event.TypeExec && slices.Contains(e.Argv, id):
					execs++
				case e.Type == event.TypeTCPConnect && int(e.DPort) == ln.Addr().(*net.TCPAddr).Port:
					connects++
				}
			}
			t.Logf("captured %d of %d execs and %d of %d connects; lost %d UDP sends", execs, wanted, connects, wanted, kc.Lost(event.TypeUDPSend))
			if tc.survive && (execs != wanted || connects != wanted) {
				t.Error("high-value events were lost")
			}
			if !tc.survive && execs+connects > wanted/2 {
				t.Error("the flood did not fill the ring buffer, so this test proves nothing")
			}
			if kc.Lost(event.TypeUDPSend) == 0 {
				t.Error("no UDP event was lost")
			}
			if tc.transport == probe.Watermark && kc.Shed[event.TypeUDPSend] == 0 {
				t.Error("no UDP event was refused at the limit")
			}
		})
	}
}

// Shortening argv under pressure must keep execs that full argv would lose.
func TestShortArgvKeepsMoreExecs(t *testing.T) {
	const ran = 100
	captured := map[bool]int{}
	for _, fixed := range []bool{true, false} {
		tr := open(t, probe.Options{RingBytes: 64 << 10, FixedArgv: fixed, Probes: map[probe.Name]bool{probe.Exec: true}})
		id := fmt.Sprintf("argv-%d", time.Now().UnixNano())
		long := string(slices.Repeat([]byte("x"), 2*event.ArgvFull))
		for range ran {
			if err := exec.Command("/bin/true", id, long).Run(); err != nil {
				t.Fatal(err)
			}
		}
		full, short := 0, 0
		for _, e := range drain(t, tr) {
			if !slices.Contains(e.Argv, id) {
				continue
			}
			if !e.ArgvTruncated {
				t.Fatal("cut argv is not marked")
			}
			if n := len(e.Argv[len(e.Argv)-1]); n > event.ArgvShort {
				full++
			} else {
				short++
			}
		}
		captured[fixed] = full + short
		t.Logf("fixed argv %v: captured %d of %d, %d with full argv and %d with short", fixed, full+short, ran, full, short)
		if !fixed && (full == 0 || short == 0) {
			t.Error("expected both full and short argv")
		}
	}
	if captured[false] != ran || captured[true] > ran*2/3 {
		t.Errorf("captured %d with short argv allowed and %d without", captured[false], captured[true])
	}
}

// Leaving the argv block out of events that have no argv must fit about three
// times as many of them.
func TestCompactRecordsFitMoreEvents(t *testing.T) {
	fit := map[bool]uint64{}
	for _, fixed := range []bool{true, false} {
		tr := open(t, probe.Options{RingBytes: 64 << 10, Transport: probe.Single, FixedRecords: fixed, Probes: map[probe.Name]bool{probe.UDPSend: true}})
		sendUDP(t, 2000)
		kc, err := tr.Counters()
		if err != nil {
			t.Fatal(err)
		}
		fit[fixed] = kc.Submitted[event.TypeUDPSend]
	}
	t.Logf("64 KiB holds %d fixed-size and %d compact events", fit[true], fit[false])
	if fit[false] < 3*fit[true] {
		t.Error("compact records should fit at least three times as many")
	}
}
