// Package cage supplies the configuration and network boundary of Claude Cage.
package cage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
	_ "time/tzdata"

	"github.com/sylvinus/agent-vm/internal/guestprofile"
	"github.com/sylvinus/agent-vm/internal/managedproxy"
)

const ConfigEnv = "CLAUDE_CAGE_CONFIG"

type Config struct {
	GuestProfile    *guestprofile.Profile `json:"-"`
	ProxyURL        string                `json:"proxy_url"`
	ProxyRevision   string                `json:"proxy_revision,omitempty"`
	DNSURL          string                `json:"dns_url"`
	Timezone        string                `json:"timezone"`
	Locale          string                `json:"locale"`
	BrowserLanguage string                `json:"browser_language"`
	ExitPolicy      ExitPolicy            `json:"exit_policy"`
	// DNS holds backup and bootstrap resolvers from dns.json beside this file.
	DNS DNSOptions `json:"-"`
	// TLSClientHelloSplit is loaded from workbench.json beside this file so
	// older versions with DisallowUnknownFields on config.json stay compatible.
	TLSClientHelloSplit bool `json:"-"`
	DNSUseCustomDoH     bool `json:"-"`
	nodeDNSURL          string
	nodeDNSConnectIP    string
	localProxyDNS       bool
}

func DefaultConfig() Config {
	return Config{ProxyURL: "socks5://127.0.0.1:17896", DNSURL: managedproxy.DefaultGuestDNSURL, Timezone: "Etc/UTC", Locale: "en_US.UTF-8", BrowserLanguage: "en-US"}
}

func Load(path string) (Config, error) {
	var c Config
	f, err := os.Open(path)
	if err != nil {
		return c, fmt.Errorf("cannot read cage configuration: %w", err)
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 64<<10))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, errors.New("invalid cage JSON configuration")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return c, errors.New("cage configuration must contain one JSON object")
	}
	c.ExitPolicy = c.ExitPolicy.Normalized()
	if err = c.Validate(); err != nil {
		return c, err
	}
	dir := filepath.Dir(path)
	if c.DNS, err = loadDNSOptions(dir); err != nil {
		return c, err
	}
	prefs := loadNetworkPreferences(dir)
	c.TLSClientHelloSplit, c.DNSUseCustomDoH = prefs.TLSClientHelloSplit, prefs.DNSUseCustomDoH
	if c.ProxyRevision != "" {
		if store, err := proxyDNSStore.Load(dir); err == nil && store.Revision == c.ProxyRevision && store.Endpoint() == c.ProxyURL {
			c = c.WithProxyDNS(store, store.Selected)
		}
	}
	c.GuestProfile, err = guestprofile.Load(dir)
	return c, err
}

var proxyDNSStore managedproxy.StoreReader

type networkPreferences struct {
	TLSClientHelloSplit bool `json:"tls_client_hello_split"`
	DNSUseCustomDoH     bool `json:"dns_use_custom_doh"`
}

func loadNetworkPreferences(dir string) networkPreferences {
	var prefs networkPreferences
	data, err := os.ReadFile(filepath.Join(dir, "workbench.json"))
	if err != nil || len(data) > 1<<20 || json.Unmarshal(data, &prefs) != nil {
		return networkPreferences{}
	}
	return prefs
}

func (c Config) Validate() error {
	u, err := url.Parse(c.ProxyURL)
	if err != nil || u == nil {
		return errors.New("invalid proxy URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return errors.New("proxy must use http, https or socks5")
	}
	// The proxy endpoint itself must not require the host DNS resolver.
	if net.ParseIP(u.Hostname()) == nil {
		return errors.New("proxy endpoint must be a numeric IP address; DNS bootstrap is not allowed")
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return errors.New("proxy requires a valid explicit port")
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("proxy URL must not contain a path, query or fragment")
	}
	if _, err := validDoH(c.DNSURL); err != nil {
		return err
	}
	if err := c.DNS.Validate(); err != nil {
		return err
	}
	if c.Timezone == "" || c.Timezone == "Local" {
		return errors.New("timezone must be an explicit IANA name, e.g. Etc/UTC")
	}
	if _, err := time.LoadLocation(c.Timezone); err != nil {
		return errors.New("unknown cage timezone")
	}
	if !regexp.MustCompile(`^[A-Za-z]{2,3}_[A-Za-z]{2,3}\.UTF-8$`).MatchString(c.Locale) {
		return errors.New("locale must have the form en_US.UTF-8")
	}
	if !regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$`).MatchString(c.BrowserLanguage) {
		return errors.New("invalid browser language tag")
	}
	return c.ExitPolicy.Validate()
}
