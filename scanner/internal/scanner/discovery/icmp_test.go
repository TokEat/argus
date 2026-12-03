package discovery

import (
	"errors"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/TokEat/argus/scanner/ddout"
)

type fakeICMPPacketConn struct {
	replies chan string
	closed  chan struct{}
	once    sync.Once
}

func newFakeICMPPacketConn(replies ...string) *fakeICMPPacketConn {
	ch := make(chan string, len(replies))
	for _, r := range replies {
		ch <- r
	}
	return &fakeICMPPacketConn{
		replies: ch,
		closed:  make(chan struct{}),
	}
}

func (f *fakeICMPPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case ip := <-f.replies:
		return 28, &net.IPAddr{IP: net.ParseIP(ip)}, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakeICMPPacketConn) WriteTo(b []byte, dst net.Addr) (int, error) {
	return len(b), nil
}

func (f *fakeICMPPacketConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func TestCheckLivePacketModeFiltersNonTargetsAndDeduplicates(t *testing.T) {
	prevListen := icmpListenPacket
	t.Cleanup(func() { icmpListenPacket = prevListen })

	icmpListenPacket = func(network, address string) (icmpPacketConn, error) {
		return newFakeICMPPacketConn("198.51.100.99", "192.0.2.10", "192.0.2.10", "192.0.2.11"), nil
	}

	var emitted []string
	alive := CheckLive([]string{"192.0.2.10", "192.0.2.11", "192.0.2.10"}, false, func(msg ddout.OutputMessage) {
		if msg.Type == "IPAlive" && msg.AdditionalMsg == "ICMP" {
			emitted = append(emitted, msg.IP)
		}
	})
	want := []string{"192.0.2.10", "192.0.2.11"}
	if !reflect.DeepEqual(alive, want) {
		t.Fatalf("alive = %v, want %v", alive, want)
	}
	if !reflect.DeepEqual(emitted, want) {
		t.Fatalf("emitted = %v, want %v", emitted, want)
	}
}

func TestCheckLiveConcurrentRunsAreIsolated(t *testing.T) {
	prevListen := icmpListenPacket
	prevCanDial := icmpCanDial
	prevPing := icmpPingCommand
	t.Cleanup(func() {
		icmpListenPacket = prevListen
		icmpCanDial = prevCanDial
		icmpPingCommand = prevPing
	})

	icmpListenPacket = func(network, address string) (icmpPacketConn, error) {
		return nil, errors.New("raw socket denied")
	}
	icmpCanDial = func() bool { return false }
	icmpPingCommand = func(ip string) bool {
		time.Sleep(2 * time.Millisecond)
		return ip == "192.0.2.1" || ip == "198.51.100.2"
	}

	var wg sync.WaitGroup
	results := make([][]string, 8)
	for i := 0; i < len(results); i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				results[idx] = CheckLive([]string{"192.0.2.1", "192.0.2.9"}, false, nil)
			} else {
				results[idx] = CheckLive([]string{"198.51.100.2", "198.51.100.9"}, true, nil)
			}
		}(i)
	}
	wg.Wait()

	for idx, got := range results {
		want := []string{"192.0.2.1"}
		if idx%2 == 1 {
			want = []string{"198.51.100.2"}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d = %v, want %v", idx, got, want)
		}
	}
}

func TestICMPEchoRequestAndPingArgsRejectNonIPv4(t *testing.T) {
	pkt := makeICMPEchoRequest("192.0.2.1")
	if icmpChecksum(pkt) != 0 {
		t.Fatalf("expected valid RFC 792 checksum (verify==0), got %#x", icmpChecksum(pkt))
	}
	if execCommandPing("127.0.0.1; touch /tmp/bad") {
		t.Fatal("non-IP input must be rejected before spawning ping")
	}
	if args := pingArgsForOS("darwin", "127.0.0.1"); len(args) != 6 || args[5] != "127.0.0.1" {
		t.Fatalf("unexpected darwin ping args: %v", args)
	}
}
