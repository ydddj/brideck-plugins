package checker

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brideck/brideck-plugins/plugins/dns-resolver-watch/internal/config"
)

type mockDNSResponse struct {
	rcode uint8
	a     []net.IP
	aaaa  []net.IP
	delay time.Duration
	drop  bool
}

type mockDNSServer struct {
	conn     net.PacketConn
	addr     string
	mu       sync.RWMutex
	handlers map[string]mockDNSResponse
	done     chan struct{}
}

func startMockDNSServer(t *testing.T, handlers map[string]mockDNSResponse) *mockDNSServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock UDP DNS: %v", err)
	}
	s := &mockDNSServer{
		conn:     pc,
		addr:     pc.LocalAddr().String(),
		handlers: handlers,
		done:     make(chan struct{}),
	}
	go s.serve()
	t.Cleanup(func() {
		_ = pc.Close()
		<-s.done
	})
	return s
}

func (s *mockDNSServer) serve() {
	defer close(s.done)
	buf := make([]byte, 1500)
	for {
		n, remote, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go s.handlePacket(pkt, remote)
	}
}

func (s *mockDNSServer) handlePacket(req []byte, remote net.Addr) {
	if len(req) < 12 {
		return
	}
	qname, qtype, qEnd, ok := parseDNSQuestion(req)
	if !ok {
		return
	}

	s.mu.RLock()
	respCfg, exists := s.handlers[strings.ToLower(strings.TrimSuffix(qname, "."))]
	s.mu.RUnlock()

	if !exists {
		respCfg = mockDNSResponse{rcode: 3} // NXDOMAIN
	}
	if respCfg.drop {
		return
	}
	if respCfg.delay > 0 {
		time.Sleep(respCfg.delay)
	}

	resp := buildDNSResponse(req, qEnd, qtype, respCfg)
	_, _ = s.conn.WriteTo(resp, remote)
}

func parseDNSQuestion(pkt []byte) (string, uint16, int, bool) {
	offset := 12
	var labels []string
	for offset < len(pkt) {
		l := int(pkt[offset])
		offset++
		if l == 0 {
			break
		}
		if offset+l > len(pkt) {
			return "", 0, 0, false
		}
		labels = append(labels, string(pkt[offset:offset+l]))
		offset += l
	}
	if offset+4 > len(pkt) {
		return "", 0, 0, false
	}
	qtype := binary.BigEndian.Uint16(pkt[offset : offset+2])
	qEnd := offset + 4
	return strings.Join(labels, "."), qtype, qEnd, true
}

func buildDNSResponse(req []byte, qEnd int, qtype uint16, cfg mockDNSResponse) []byte {
	var answers [][]byte
	if cfg.rcode == 0 {
		switch qtype {
		case 1: // A
			for _, ip := range cfg.a {
				v4 := ip.To4()
				if v4 == nil {
					continue
				}
				ans := make([]byte, 12+4)
				ans[0], ans[1] = 0xC0, 0x0C
				binary.BigEndian.PutUint16(ans[2:4], 1)
				binary.BigEndian.PutUint16(ans[4:6], 1)
				binary.BigEndian.PutUint32(ans[6:10], 60)
				binary.BigEndian.PutUint16(ans[10:12], 4)
				copy(ans[12:], v4)
				answers = append(answers, ans)
			}
		case 28: // AAAA
			for _, ip := range cfg.aaaa {
				v6 := ip.To16()
				if v6 == nil || ip.To4() != nil {
					continue
				}
				ans := make([]byte, 12+16)
				ans[0], ans[1] = 0xC0, 0x0C
				binary.BigEndian.PutUint16(ans[2:4], 28)
				binary.BigEndian.PutUint16(ans[4:6], 1)
				binary.BigEndian.PutUint32(ans[6:10], 60)
				binary.BigEndian.PutUint16(ans[10:12], 16)
				copy(ans[12:], v6)
				answers = append(answers, ans)
			}
		}
	}

	out := make([]byte, 12, 12+(qEnd-12)+len(answers)*28)
	copy(out[0:2], req[0:2])
	flags := uint16(0x8180) | uint16(cfg.rcode&0x0F)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(answers)))
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	out = append(out, req[12:qEnd]...)
	for _, a := range answers {
		out = append(out, a...)
	}
	return out
}

func TestValidateIPSSRFPolicy(t *testing.T) {
	cases := []struct {
		ip           string
		allowPrivate bool
		wantErr      bool
	}{
		{"8.8.8.8", false, false},
		{"2606:4700:4700::1111", false, false},
		{"127.0.0.1", false, true},
		{"127.0.0.1", true, false},
		{"::1", true, false},
		{"10.1.1.2", false, true},
		{"10.1.1.2", true, false},
		{"10.0.0.1", true, false},
		{"100.64.0.1", false, true},
		{"100.64.0.1", true, false},
		{"169.254.169.254", false, true},
		{"169.254.169.254", true, true},        // Always hard-blocked
		{"169.254.170.2", true, true},          // AWS ECS metadata hard-blocked
		{"100.100.100.200", true, true},        // Alibaba Cloud metadata hard-blocked
		{"fd00:ec2::254", false, true},         // AWS IMDSv2 IPv6 hard-blocked
		{"fd00:ec2::254", true, true},          // AWS IMDSv2 IPv6 hard-blocked even when allowPrivate=true
		{"::ffff:169.254.169.254", true, true}, // IPv4-mapped IPv6 metadata hard-blocked
		{"::ffff:100.100.100.200", true, true}, // IPv4-mapped IPv6 Alibaba metadata hard-blocked
		{"fe80::1", false, true},
		{"fe80::1", true, true}, // Always hard-blocked
		{"0.0.0.0", true, true}, // Always hard-blocked
		{"::", true, true},      // Always hard-blocked
		{"255.255.255.255", true, true},
		{"224.0.0.1", true, true},
	}

	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		err := ValidateIP(addr, tc.allowPrivate)
		if tc.wantErr && !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("ValidateIP(%s, allowPrivate=%v) = %v, want ErrBlockedAddress", tc.ip, tc.allowPrivate, err)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("ValidateIP(%s, allowPrivate=%v) unexpected err: %v", tc.ip, tc.allowPrivate, err)
		}
	}
}

func TestCheckerMockUDPQueries(t *testing.T) {
	srv := startMockDNSServer(t, map[string]mockDNSResponse{
		"ok.example": {
			a:    []net.IP{net.ParseIP("93.184.216.34")},
			aaaa: []net.IP{net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
		},
		"slow.example": {
			a:     []net.IP{net.ParseIP("93.184.216.35")},
			delay: 80 * time.Millisecond,
		},
		"nx.example": {
			rcode: 3,
		},
		"timeout.example": {
			drop: true,
		},
	})

	host, port, _ := net.SplitHostPort(srv.addr)
	resolverTarget := config.ResolverTarget{
		Raw:     srv.addr,
		Host:    host,
		Port:    port,
		Address: srv.addr,
	}

	chk := New()
	ctx := context.Background()

	t.Run("A query ok", func(t *testing.T) {
		cfg := config.Config{RecordType: "A", WarnLatencyMs: 500, TimeoutSeconds: 2, AllowPrivateResolvers: true}
		res := chk.CheckPair(ctx, resolverTarget, "ok.example", cfg)
		if res.Status != StatusOK || res.RecordCount != 1 || res.Records[0] != "93.184.216.34" {
			t.Fatalf("unexpected A result: %+v", res)
		}
	})

	t.Run("AAAA query ok", func(t *testing.T) {
		cfg := config.Config{RecordType: "AAAA", WarnLatencyMs: 500, TimeoutSeconds: 2, AllowPrivateResolvers: true}
		res := chk.CheckPair(ctx, resolverTarget, "ok.example", cfg)
		if res.Status != StatusOK || res.RecordCount != 1 || res.Records[0] != "2606:2800:220:1:248:1893:25c8:1946" {
			t.Fatalf("unexpected AAAA result: %+v", res)
		}
	})

	t.Run("BOTH query ok", func(t *testing.T) {
		cfg := config.Config{RecordType: "BOTH", WarnLatencyMs: 500, TimeoutSeconds: 2, AllowPrivateResolvers: true}
		res := chk.CheckPair(ctx, resolverTarget, "ok.example", cfg)
		if res.Status != StatusOK || res.RecordCount != 2 {
			t.Fatalf("unexpected BOTH result: %+v", res)
		}
	})

	t.Run("slow response triggers warn", func(t *testing.T) {
		cfg := config.Config{RecordType: "A", WarnLatencyMs: 20, TimeoutSeconds: 2, AllowPrivateResolvers: true}
		res := chk.CheckPair(ctx, resolverTarget, "slow.example", cfg)
		if res.Status != StatusWarn || res.RecordCount != 1 {
			t.Fatalf("expected warn for slow response, got %+v", res)
		}
	})

	t.Run("NXDOMAIN triggers error", func(t *testing.T) {
		cfg := config.Config{RecordType: "A", WarnLatencyMs: 500, TimeoutSeconds: 2, AllowPrivateResolvers: true}
		res := chk.CheckPair(ctx, resolverTarget, "nx.example", cfg)
		if res.Status != StatusError || res.ErrorCode != "nxdomain" {
			t.Fatalf("expected nxdomain error, got %+v", res)
		}
	})

	t.Run("timeout triggers error", func(t *testing.T) {
		cfg := config.Config{RecordType: "A", WarnLatencyMs: 500, TimeoutSeconds: 1, AllowPrivateResolvers: true}
		res := chk.CheckPair(ctx, resolverTarget, "timeout.example", cfg)
		if res.Status != StatusError || res.ErrorCode != "timeout" {
			t.Fatalf("expected timeout error, got %+v", res)
		}
	})

	t.Run("private resolver blocked by default", func(t *testing.T) {
		cfg := config.Config{RecordType: "A", WarnLatencyMs: 500, TimeoutSeconds: 2, AllowPrivateResolvers: false}
		res := chk.CheckPair(ctx, resolverTarget, "ok.example", cfg)
		if res.Status != StatusError || res.ErrorCode != "ssrf_blocked" {
			t.Fatalf("expected ssrf_blocked, got %+v", res)
		}
	})

	t.Run("metadata IPv4/IPv6/Alibaba hard blocked even when allow_private_resolvers=true", func(t *testing.T) {
		cfg := config.Config{RecordType: "A", WarnLatencyMs: 500, TimeoutSeconds: 2, AllowPrivateResolvers: true}
		blockedResolvers := []config.ResolverTarget{
			{Raw: "169.254.169.254:53", Host: "169.254.169.254", Port: "53", Address: "169.254.169.254:53"},
			{Raw: "[fd00:ec2::254]:53", Host: "fd00:ec2::254", Port: "53", Address: "[fd00:ec2::254]:53"},
			{Raw: "100.100.100.200:53", Host: "100.100.100.200", Port: "53", Address: "100.100.100.200:53"},
			{Raw: "[::ffff:169.254.169.254]:53", Host: "::ffff:169.254.169.254", Port: "53", Address: "[::ffff:169.254.169.254]:53"},
		}
		for _, target := range blockedResolvers {
			res := chk.CheckPair(ctx, target, "ok.example", cfg)
			if res.Status != StatusError || res.ErrorCode != "ssrf_blocked" {
				t.Fatalf("expected ssrf_blocked for metadata IP %s, got %+v", target.Host, res)
			}
		}
	})
}
