package engine

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// deadUDPAddr returns a 127.0.0.1 UDP address with nothing listening on it.
func deadUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

// TestBootstrapFallbackOnUpstreamFailure proves that when every configured
// upstream fails, the engine falls back to the configured bootstrap DNS servers
// as plain DNS and logs the result with detail "fallback <server>".
func TestBootstrapFallbackOnUpstreamFailure(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	dead := deadUDPAddr(t)
	fbURL := startUDPServer(t, "203.0.113.9")
	fbAddr := strings.TrimPrefix(fbURL, "udp://")

	if err := SetQos(true, 2000, 0, 0, fbAddr, false); err != nil {
		t.Fatalf("SetQos: %v", err)
	}
	if err := SetUpstreams("udp://"+dead, "fastest", 250, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}

	resp := mustProcess(t, "fallback.test", dns.TypeA, 0xbbbb)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if got := firstA(t, resp); got != "203.0.113.9" {
		t.Fatalf("fallback answer = %s, want 203.0.113.9", got)
	}

	entries := parseLog(t)
	if len(entries) != 1 || entries[0].Result != "ok" {
		t.Fatalf("log = %+v, want one ok entry", entries)
	}
	if !strings.HasPrefix(entries[0].Detail, "fallback ") || !strings.Contains(entries[0].Detail, fbAddr) {
		t.Fatalf("log detail = %q, want prefix \"fallback \" with %s", entries[0].Detail, fbAddr)
	}
	st := parseStats(t)
	if st["allowed"] != 1 || st["errors"] != 0 {
		t.Fatalf("stats = %v, want allowed=1 errors=0", st)
	}
}

// TestBootstrapFallbackAllDeadGivesServfail proves that when both the
// configured upstreams and all fallback servers fail, the engine still returns
// SERVFAIL with the aggregated upstream error in the log.
func TestBootstrapFallbackAllDeadGivesServfail(t *testing.T) {
	resetStateForTest()
	t.Cleanup(resetStateForTest)

	deadUp := deadUDPAddr(t)
	deadFb := deadUDPAddr(t)
	if err := SetQos(true, 2000, 0, 0, deadFb, false); err != nil {
		t.Fatalf("SetQos: %v", err)
	}
	if err := SetUpstreams("udp://"+deadUp, "fastest", 250, false, false); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}

	resp := mustProcess(t, "all-dead.test", dns.TypeA, 0xcccc)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
	entries := parseLog(t)
	if len(entries) != 1 || entries[0].Result != "error" {
		t.Fatalf("log = %+v, want one error entry", entries)
	}
	if !strings.Contains(entries[0].Detail, "adthink: all upstreams failed") {
		t.Fatalf("log detail = %q, want aggregated upstream error", entries[0].Detail)
	}
	st := parseStats(t)
	if st["errors"] != 1 || st["allowed"] != 0 {
		t.Fatalf("stats = %v, want errors=1 allowed=0", st)
	}
}
