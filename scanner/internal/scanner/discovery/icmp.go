// Package discovery 主机发现：同网段 ARP，其余 ICMP，ICMP 全空再 TCP。
package discovery

import (
	"bytes"
	"context"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TokEat/argus/scanner/ddout"
	"github.com/projectdiscovery/gologger"
	"golang.org/x/net/icmp"
)

type icmpPacketConn interface {
	ReadFrom(b []byte) (int, net.Addr, error)
	WriteTo(b []byte, dst net.Addr) (int, error)
	Close() error
}

var (
	icmpListenPacket = func(network, address string) (icmpPacketConn, error) {
		return icmp.ListenPacket(network, address)
	}
	icmpCanDial = func() bool {
		conn, err := net.DialTimeout("ip4:icmp", "127.0.0.1", 3*time.Second)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}
	icmpDialHost    = icmpAliveByDial
	icmpPingCommand = execCommandPing
)

type icmpProber struct {
	targets   []string
	targetSet map[string]struct{}
	emit      func(ddout.OutputMessage)

	mu        sync.Mutex
	seen      map[string]struct{}
	alive     []string
	allDone   chan struct{}
	closeOnce sync.Once
}

func newICMPProber(ips []string, emit func(ddout.OutputMessage)) *icmpProber {
	targetSet := make(map[string]struct{}, len(ips))
	targets := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if _, exists := targetSet[ip]; exists {
			continue
		}
		targetSet[ip] = struct{}{}
		targets = append(targets, ip)
	}
	return &icmpProber{
		targets:   targets,
		targetSet: targetSet,
		emit:      emit,
		seen:      make(map[string]struct{}, len(targets)),
		allDone:   make(chan struct{}),
	}
}

func (p *icmpProber) recordAlive(ip string) {
	ip = strings.TrimSpace(ip)
	if _, ok := p.targetSet[ip]; !ok {
		return
	}

	p.mu.Lock()
	if _, exists := p.seen[ip]; exists {
		p.mu.Unlock()
		return
	}
	p.seen[ip] = struct{}{}
	p.alive = append(p.alive, ip)
	done := len(p.alive) >= len(p.targets)
	p.mu.Unlock()

	if p.emit != nil {
		p.emit(ddout.OutputMessage{
			Type:          "IPAlive",
			IP:            ip,
			AdditionalMsg: "ICMP",
		})
	}
	if done {
		p.closeOnce.Do(func() { close(p.allDone) })
	}
}

func (p *icmpProber) snapshotAlive() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.alive...)
}

// CheckLive 执行无全局可变状态的实例级 ICMP 存活探测。
func CheckLive(ips []string, ping bool, emit func(ddout.OutputMessage)) []string {
	prober := newICMPProber(ips, emit)
	if len(prober.targets) == 0 {
		return nil
	}

	gologger.AuditTimeLogger("ICMP发包探测存活，目标IP如下")
	gologger.AuditLogger("%s", strings.Join(prober.targets, ","))

	if ping {
		prober.runWorkerProbe(50, icmpPingCommand)
		return prober.snapshotAlive()
	}

	if conn, err := icmpListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		prober.runICMPListen(conn, icmpListenWait(len(prober.targets)))
		return prober.snapshotAlive()
	}
	if icmpCanDial() {
		prober.runWorkerProbe(256, icmpDialHost)
		return prober.snapshotAlive()
	}

	gologger.Error().Msg("尝试ICMP探测失败，转为Ping探测存活")
	prober.runWorkerProbe(50, icmpPingCommand)
	return prober.snapshotAlive()
}

func icmpListenWait(targetCount int) time.Duration {
	if targetCount <= 256 {
		return 3 * time.Second
	}
	return 6 * time.Second
}

func (p *icmpProber) runICMPListen(conn icmpPacketConn, wait time.Duration) {
	var stopped atomic.Bool
	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		buf := make([]byte, 128)
		for !stopped.Load() {
			_, sourceAddr, err := conn.ReadFrom(buf)
			if sourceAddr != nil {
				p.recordAlive(extractAddrIP(sourceAddr))
			}
			if err != nil && stopped.Load() {
				return
			}
		}
	}()

	for _, host := range p.targets {
		dst, err := net.ResolveIPAddr("ip4", host)
		if err != nil || dst == nil {
			continue
		}
		_, _ = conn.WriteTo(makeICMPEchoRequest(host), dst)
	}

	timer := time.NewTimer(wait)
	select {
	case <-p.allDone:
	case <-timer.C:
	}
	timer.Stop()

	stopped.Store(true)
	_ = conn.Close()
	readerWG.Wait()
}

func (p *icmpProber) runWorkerProbe(maxConcurrency int, check func(string) bool) {
	workers := maxConcurrency
	if workers <= 0 {
		workers = 1
	}
	if workers > len(p.targets) {
		workers = len(p.targets)
	}

	jobs := make(chan string, len(p.targets))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				if check(host) {
					p.recordAlive(host)
				}
			}
		}()
	}
	for _, host := range p.targets {
		jobs <- host
	}
	close(jobs)
	wg.Wait()
}

func extractAddrIP(addr net.Addr) string {
	switch typed := addr.(type) {
	case *net.IPAddr:
		if typed.IP != nil {
			return typed.IP.String()
		}
	case *net.UDPAddr:
		if typed.IP != nil {
			return typed.IP.String()
		}
	}
	raw := addr.String()
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return host
	}
	return raw
}

func icmpAliveByDial(host string) bool {
	startTime := time.Now()
	conn, err := net.DialTimeout("ip4:icmp", host, 3*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()

	if err := conn.SetDeadline(startTime.Add(3 * time.Second)); err != nil {
		return false
	}
	if _, err := conn.Write(makeICMPEchoRequest(host)); err != nil {
		return false
	}
	receive := make([]byte, 64)
	_, err = conn.Read(receive)
	return err == nil
}

func pingArgsForOS(goos string, ip string) []string {
	switch goos {
	case "windows":
		return []string{"-n", "1", "-w", "1000", ip}
	case "darwin":
		return []string{"-n", "-c", "1", "-W", "1000", ip}
	default:
		return []string{"-n", "-c", "1", "-W", "1", ip}
	}
}

func execCommandPing(rawIP string) bool {
	parsed := net.ParseIP(strings.TrimSpace(rawIP))
	if parsed == nil || parsed.To4() == nil {
		return false
	}
	canonicalIP := parsed.To4().String()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ping", pingArgsForOS(runtime.GOOS, canonicalIP)...)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.Contains(strings.ToLower(out.String()), "ttl=")
	}
	return true
}

func makeICMPEchoRequest(host string) []byte {
	msg := make([]byte, 40)
	msg[0] = 8 // Echo Request
	msg[1] = 0
	if len(host) > 0 {
		msg[4] = host[0]
	}
	if len(host) > 1 {
		msg[5] = host[1]
	}
	msg[6] = 0
	msg[7] = 1
	check := icmpChecksum(msg)
	msg[2] = byte(check >> 8)
	msg[3] = byte(check & 0xff)
	return msg
}

func icmpChecksum(msg []byte) uint16 {
	sum := 0
	length := len(msg)
	for i := 0; i < length-1; i += 2 {
		sum += int(msg[i])<<8 + int(msg[i+1])
	}
	if length%2 == 1 {
		sum += int(msg[length-1]) << 8
	}
	sum = (sum >> 16) + (sum & 0xffff)
	sum += sum >> 16
	return uint16(^sum)
}
