# Worth sending upstream

## cilium/ebpf: say that `ringbuf.Reader.SetDeadline` waits for a blocked `Read`

**What happens.** `Read` and `ReadInto` hold the reader's lock while they wait for a sample. `SetDeadline` takes the same lock. Called from another goroutine while `Read` is blocked, it waits until the next sample arrives, which on a quiet system may be never. The documentation does not mention this. The name suggests `net.Conn.SetDeadline`, which does interrupt a blocked read.

**How it showed up here.** The first version of `probes trace` set a deadline when it was interrupted, to end the last read. It hung whenever no event was arriving. `Flush` does not take the lock and is the right call.

**To reproduce.** Open a reader on an empty ring buffer, call `Read` in one goroutine and `SetDeadline(time.Now())` in another. Neither returns. Checked against v0.22.0, and the lock is still taken on the main branch as of 2026-12-26.

**Suggested change.** Documentation only, on `SetDeadline` in `ringbuf/reader.go`:

```go
// SetDeadline controls how long Read and ReadInto will block waiting for samples.
//
// Passing a zero time.Time will remove the deadline.
//
// It does not affect a call to Read or ReadInto that is already blocked, and
// waits for that call to return. Use [Reader.Flush] or [Reader.Close] to
// interrupt it.
```

The regression test in this repository is `TestCancelStopsAnIdleRun`.
