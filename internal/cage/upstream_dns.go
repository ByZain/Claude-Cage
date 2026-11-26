package cage

import (
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

// SOCKS and HTTP CONNECT accept a destination name. For transparent TCP,
// clients learn a guest-only IPv4 address that we translate back to that name.
// The selected proxy resolves it. Addresses are scoped to an Egress and never
// reused during its lifetime, including across gate revocations.
type upstreamDNS struct {
	mu     sync.RWMutex
	byName map[string]netip.Addr
	names  []string
}

const upstreamDNSMaxNames = 1<<16 - 2

func (d *upstreamDNS) name(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if !ip.Is4() {
		return "", false
	}
	bytes := ip.As4()
	if bytes[0] != 198 || bytes[1] != 19 {
		return "", false
	}
	index := int(bytes[2])<<8 | int(bytes[3])
	d.mu.RLock()
	defer d.mu.RUnlock()
	if index < 1 || index > len(d.names) {
		return "", false
	}
	return d.names[index-1], true
}

func (d *upstreamDNS) address(host string) netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ip, ok := d.byName[host]; ok {
		return ip
	}
	if len(d.names) >= upstreamDNSMaxNames {
		return netip.Addr{}
	}
	index := len(d.names) + 1
	ip := netip.AddrFrom4([4]byte{198, 19, byte(index >> 8), byte(index)})
	if d.byName == nil {
		d.byName = make(map[string]netip.Addr)
	}
	d.byName[host] = ip
	d.names = append(d.names, host)
	return ip
}

func upstreamName(name string) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(name, "."))
	if len(host) > 253 {
		return "", false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", false
	}
	tld := labels[len(labels)-1]
	if _, icann := publicsuffix.PublicSuffix(tld); !icann || tld == "arpa" {
		return "", false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(host); err != nil {
		return "", false
	}
	return host, true
}

func (d *upstreamDNS) exchange(query *dns.Msg) *dns.Msg {
	reply := new(dns.Msg).SetReply(query)
	if len(query.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		return reply
	}
	question := query.Question[0]
	host, ok := upstreamName(question.Name)
	if !ok {
		reply.Rcode = dns.RcodeNameError
		return reply
	}
	reply.RecursionAvailable = true
	if question.Qclass != dns.ClassINET || question.Qtype != dns.TypeA {
		return reply
	}
	ip := d.address(host)
	if !ip.IsValid() {
		reply.Rcode = dns.RcodeServerFailure
		return reply
	}
	reply.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.IP(ip.AsSlice()),
	}}
	return reply
}
