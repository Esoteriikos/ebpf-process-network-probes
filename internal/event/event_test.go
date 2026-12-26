package event

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func rawEvent(t Type) []byte {
	b := make([]byte, HeaderSize+ArgvShort)
	le := binary.LittleEndian
	le.PutUint64(b[offTsNs:], 123456789)
	le.PutUint32(b[offType:], uint32(t))
	le.PutUint32(b[offPID:], 4242)
	le.PutUint32(b[offPPID:], 1)
	le.PutUint32(b[offUID:], 1000)
	copy(b[offComm:], "pnp-child\x00")
	return b
}

func TestParseExec(t *testing.T) {
	b := rawEvent(TypeExec)
	argv := "/tmp/pnp-child\x00--flag\x00value\x00"
	copy(b[HeaderSize:], argv)
	binary.LittleEndian.PutUint32(b[offArgvLen:], uint32(len(argv)))

	e, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	e.SplitArgv()
	if e.Type != TypeExec || e.PID != 4242 || e.PPID != 1 || e.UID != 1000 || e.Comm != "pnp-child" {
		t.Fatalf("header fields wrong: %+v", e)
	}
	if len(e.Argv) != 3 || e.Argv[0] != "/tmp/pnp-child" || e.Argv[2] != "value" {
		t.Fatalf("argv wrong: %q", e.Argv)
	}
	if e.ArgvTruncated {
		t.Fatal("argv should not be truncated")
	}
	if e.TsNs != 123456789 {
		t.Fatalf("ts wrong: %d", e.TsNs)
	}
}

func TestParseExecTruncatedArgv(t *testing.T) {
	b := rawEvent(TypeExec)
	for i := 0; i < ArgvShort; i++ {
		b[HeaderSize+i] = 'a'
	}
	binary.LittleEndian.PutUint32(b[offArgvLen:], ArgvShort+1)
	e, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	e.SplitArgv()
	if !e.ArgvTruncated || len(e.Argv) != 1 || len(e.Argv[0]) != ArgvShort {
		t.Fatalf("expected one truncated arg, got %d args truncated=%v", len(e.Argv), e.ArgvTruncated)
	}
}

func TestParseExit(t *testing.T) {
	b := rawEvent(TypeExit)
	binary.LittleEndian.PutUint32(b[offExitCode:], 3<<8)
	e, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	e.SplitArgv()
	if e.ExitCode == nil || *e.ExitCode != 3 {
		t.Fatalf("exit code wrong: %v", e.ExitCode)
	}
	if e.Argv != nil {
		t.Fatal("exit must not carry argv")
	}
}

func TestParseExitBySignal(t *testing.T) {
	b := rawEvent(TypeExit)
	binary.LittleEndian.PutUint32(b[offExitCode:], 9)
	e, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	e.SplitArgv()
	if *e.ExitCode != 0 || e.Signal != 9 {
		t.Fatalf("code %d signal %d, want 0 and 9", *e.ExitCode, e.Signal)
	}
}

func TestParseTCPConnectIPv4(t *testing.T) {
	b := rawEvent(TypeTCPConnect)
	le := binary.LittleEndian
	le.PutUint16(b[offFamily:], afInet)
	le.PutUint16(b[offSPort:], 51000)
	le.PutUint16(b[offDPort:], 8080)
	copy(b[offSAddr:], []byte{127, 0, 0, 1})
	copy(b[offDAddr:], []byte{10, 1, 2, 3})
	e, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	e.SplitArgv()
	if e.Family != "inet" || e.SAddr != "127.0.0.1" || e.DAddr != "10.1.2.3" || e.SPort != 51000 || e.DPort != 8080 {
		t.Fatalf("addresses wrong: %+v", e)
	}
}

func TestParseUDPIPv6(t *testing.T) {
	b := rawEvent(TypeUDPSend)
	le := binary.LittleEndian
	le.PutUint16(b[offFamily:], afInet6)
	le.PutUint16(b[offDPort:], 53)
	le.PutUint32(b[offBytes:], 64)
	b[offDAddr+15] = 1 // ::1
	e, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	e.SplitArgv()
	if e.Family != "inet6" || e.DAddr != "::1" || e.DPort != 53 || e.Bytes != 64 {
		t.Fatalf("udp fields wrong: %+v", e)
	}
}

func TestParseRejectsShortAndUnknown(t *testing.T) {
	if _, err := Parse(make([]byte, HeaderSize-1)); err == nil {
		t.Fatal("short record accepted")
	}
	b := rawEvent(Type(99))
	if _, err := Parse(b); err == nil {
		t.Fatal("unknown type accepted")
	}
	if _, err := Parse(rawEvent(TypeNone)); err == nil {
		t.Fatal("type none accepted")
	}
}

func TestTypeJSONRoundTrip(t *testing.T) {
	for _, ty := range Types {
		out, err := json.Marshal(ty)
		if err != nil {
			t.Fatal(err)
		}
		var back Type
		if err := json.Unmarshal(out, &back); err != nil {
			t.Fatal(err)
		}
		if back != ty {
			t.Fatalf("%v round-tripped to %v", ty, back)
		}
	}
	var bad Type
	if err := json.Unmarshal([]byte(`"nope"`), &bad); err == nil {
		t.Fatal("unknown type name accepted")
	}
}

func TestEventJSONOmitsEmpty(t *testing.T) {
	e, _ := Parse(rawEvent(TypeFork))
	out, _ := json.Marshal(e)
	s := string(out)
	for _, bad := range []string{"argv", "saddr", "exit_code", "bytes", "family"} {
		if strings.Contains(s, `"`+bad+`"`) {
			t.Fatalf("fork event should omit %s: %s", bad, s)
		}
	}
}
