package managedproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sylvinus/agent-vm/internal/netguard"
)

// ErrLocalProxyNode distinguishes a saved route that needs migration from
// an unconfigured or temporarily unavailable upstream.
var ErrLocalProxyNode = errors.New("本机代理端口不能用作节点。请导入原客户端的具体节点，在 Cage 中按中转到最终出口的顺序重新配置并应用")

const loopbackServer = "127.0.0.1"

// LoopbackNode is accepted only by the explicit manual-node request. It does
// not expose the native proxy config fields that can change how a node dials.
type LoopbackNode struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	DNSURL   string `json:"dns_url,omitempty"`
}

func (n LoopbackNode) Validate() error {
	if name := strings.TrimSpace(n.Name); name == "" || len(name) > 240 {
		return errors.New("节点名称为空或过长")
	}
	if !isLoopbackUpstream(n.Server, n.Type, "", n.Port) {
		return errors.New("本机上游请选择 HTTP 或 SOCKS5，服务器填写 127.0.0.1，端口填写 1–65535")
	}
	return ValidateLocalProxyDNSURL(n.DNSURL)
}

// ValidateLocalProxyDNSURL accepts an optional public HTTPS resolver URL for a manual local proxy.
func ValidateLocalProxyDNSURL(raw string) error {
	_, _, err := ParseLocalProxyDNSURL(raw)
	return err
}

// ParseLocalProxyDNSURL accepts a plain HTTPS URL or a numeric HTTPS endpoint
// with its TLS and HTTP hostname after #. The returned URL is ready to request.
func ParseLocalProxyDNSURL(raw string) (requestURL string, connectIP string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", nil
	}
	invalid := errors.New("本机代理的加密 DNS 请填写公网 HTTPS DoH 地址，固定 IP 时用 #域名指定 HTTPS 主机名")
	base, tlsHost, pinned := strings.Cut(raw, "#")
	local := newLocalServers()
	if len(raw) > 2048 || !isSafeSourceDNS(base, local) {
		return "", "", invalid
	}
	endpoint, _ := url.Parse(base)
	if endpoint.RawQuery != "" || endpoint.ForceQuery {
		return "", "", invalid
	}
	name := strings.ToLower(strings.TrimSuffix(endpoint.Hostname(), "."))
	ip, ipErr := netip.ParseAddr(name)
	if ipErr != nil && !pinned {
		ip = legacyIPv4(name)
	}
	if ip.IsValid() {
		if ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() || !(&netguard.Policy{}).Allows("tcp", netip.AddrPortFrom(ip, 443)) {
			return "", "", invalid
		}
	} else if !exactDNSHost(name) || strings.HasSuffix(name, ".local") || strings.HasSuffix(name, ".internal") {
		return "", "", invalid
	}
	if !pinned {
		return base, "", nil
	}
	tlsHost = strings.ToLower(strings.TrimSuffix(tlsHost, "."))
	if ipErr != nil || !validResolverTLSHost(tlsHost, &local) {
		return "", "", invalid
	}
	port := endpoint.Port()
	endpoint.Host = tlsHost
	if port != "" {
		endpoint.Host = net.JoinHostPort(tlsHost, port)
	}
	return endpoint.String(), ip.Unmap().String(), nil
}

func validResolverTLSHost(host string, local *localServers) bool {
	if !strings.Contains(host, ".") || !exactDNSHost(host) || strings.Contains(host, "_") || legacyIPv4(host).IsValid() ||
		local.contains(host) || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		host == "home.arpa" || strings.HasSuffix(host, ".home.arpa") {
		return false
	}
	if topLevelLabel := host[strings.LastIndexByte(host, '.')+1:]; strings.Trim(topLevelLabel, "0123456789") == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

func (s *Store) ImportLoopback(name string, input LoopbackNode) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return errors.New("请填写 1–100 字节的来源名称")
	}
	if err := input.Validate(); err != nil {
		return err
	}
	if input.Port == s.Port {
		return errors.New("本机上游端口与 Cage 内置代理监听端口冲突，请使用原客户端的监听端口")
	}
	sourceID := Token()[:16]
	nodeName := strings.TrimSpace(input.Name)
	nodeID := importedNodeID(sourceID, nodeName)
	node := Node{ID: nodeID, Name: nodeName, Type: input.Type, Loopback: true, LoopbackDNSURL: strings.TrimSpace(input.DNSURL), Config: map[string]any{
		"name": nodeID, "type": input.Type, "server": input.Server, "port": input.Port,
		"username": input.Username, "password": input.Password, "udp": false,
	}}
	now := time.Now()
	s.Sources = append(s.Sources, Source{ID: sourceID, Name: name, Updated: now, Attempted: now, Nodes: []Node{node}})
	return nil
}

// LocalProxyDNS returns the optional resolver of a manually added local proxy.
// An empty ID selects the current route's final node.
func (s Store) LocalProxyDNS(id string) (endpoint string, local bool) {
	if id == "" {
		id = s.Selected
	}
	node, found := s.Find(id)
	if !found {
		return "", false
	}
	port := node.loopbackPort()
	if port == 0 || port == s.Port {
		return "", false
	}
	endpoint = strings.TrimSpace(node.LoopbackDNSURL)
	if ValidateLocalProxyDNSURL(endpoint) != nil {
		return "", true
	}
	return endpoint, true
}

func isLoopbackUpstream(server, typ, via string, port int) bool {
	return server == loopbackServer && (typ == "http" || typ == "socks5") && via == "" && port >= 1 && port <= 65535
}

func (n Node) loopbackPort() int {
	if !n.Loopback {
		return 0
	}
	server, _ := n.Config["server"].(string)
	typ, _ := n.Config["type"].(string)
	via, _ := n.Config["dialer-proxy"].(string)
	port := proxyPort(n.Config["port"])
	if isLoopbackUpstream(server, typ, via, port) {
		return port
	}
	return 0
}

func proxyPort(value any) int {
	// Ports are ints on import and float64 after decoding a saved store.
	port, _ := strconv.Atoi(fmt.Sprint(value))
	return port
}

func (s Store) loopbackUsesPort(port int) bool {
	if port == 0 {
		return false
	}
	for _, src := range s.Sources {
		for _, node := range src.Nodes {
			if node.loopbackPort() == port {
				return true
			}
		}
	}
	return false
}

type localServers struct {
	hostname  string
	addresses map[netip.Addr]bool
}

func newLocalServers() localServers {
	host, _ := os.Hostname()
	return localServers{hostname: strings.ToLower(strings.TrimSuffix(host, "."))}
}

func (local *localServers) contains(server string) bool {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(server), "."))
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "localhost.localdomain" || host == "ip6-localhost" || host == "ip6-loopback" {
		return true
	}
	if local.hostname != "" {
		short, _, _ := strings.Cut(local.hostname, ".")
		if host == local.hostname || host == short || host == short+".local" {
			return true
		}
	}
	ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	if err != nil {
		ip = legacyIPv4(host)
		if !ip.IsValid() {
			return false
		}
	}
	ip = ip.WithZone("").Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	if local.addresses == nil {
		local.addresses = make(map[netip.Addr]bool)
		addrs, _ := net.InterfaceAddrs()
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				local.addresses[prefix.Addr().Unmap()] = true
			}
		}
	}
	return local.addresses[ip]
}

// Some clients accept the inet_aton notation (127.1, hexadecimal, or one
// integer). Treat those spellings as the same address during import.
func legacyIPv4(host string) netip.Addr {
	if len(host) == 0 || host[0] < '0' || host[0] > '9' {
		return netip.Addr{}
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return netip.Addr{}
	}
	var value uint32
	for i, part := range parts {
		bits := 8
		if i == len(parts)-1 {
			bits = 32 - i*8
		}
		octet, err := strconv.ParseUint(part, 0, bits)
		if err != nil || strings.ContainsAny(part, "_+") {
			return netip.Addr{}
		}
		if i == len(parts)-1 {
			value |= uint32(octet)
		} else {
			value |= uint32(octet) << (24 - 8*i)
		}
	}
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], value)
	return netip.AddrFrom4(raw)
}

// BlockedNodes also covers imported dialer dependencies. Retain the original
// records and IDs so that a user can inspect and replace their saved routes.
func (s Store) BlockedNodes() map[string]string {
	local := newLocalServers()
	blocked := map[string]string{}
	dependents := map[string][]string{}
	var queue []string
	for _, src := range s.Sources {
		for _, n := range src.Nodes {
			server, _ := n.Config["server"].(string)
			port := n.loopbackPort()
			if (port == 0 || port == s.Port) && local.contains(server) {
				blocked[n.ID] = ErrLocalProxyNode.Error()
				queue = append(queue, n.ID)
			}
			if via, _ := n.Config["dialer-proxy"].(string); via != "" {
				dependents[via] = append(dependents[via], n.ID)
			}
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, child := range dependents[id] {
			if blocked[child] == "" {
				blocked[child] = "原代理链包含本机代理端口。请导入各跳的具体节点后重建代理链"
				queue = append(queue, child)
			}
		}
	}
	return blocked
}

func (s Store) checkRouteNodes(route []string, blocked map[string]string) ([]string, error) {
	for i, id := range route {
		if blocked[id] != "" {
			n, _ := s.Find(id)
			return route, fmt.Errorf("节点 %q 需要迁移：%w", n.Name, ErrLocalProxyNode)
		}
		if i > 0 {
			n, _ := s.Find(id)
			if n.loopbackPort() != 0 {
				return route, fmt.Errorf("本机上游 %q 必须作为代理链第一跳，由 Cage 宿主机直接连接", n.Name)
			}
		}
	}
	return route, nil
}
