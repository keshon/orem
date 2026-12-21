package engines

import (
	"net/netip"
	"slices"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type xraySettings struct {
	Clients    []xrayUser     `json:"clients"`
	Decryption string         `json:"decryption,omitempty"`
	Fallbacks  []xrayFallback `json:"fallbacks,omitempty"`
}

type xrayFallback struct {
	Dest string `json:"dest"`
}

type xrayInbound struct {
	Tag      string       `json:"tag"`
	Listen   string       `json:"listen,omitempty"`
	Port     uint16       `json:"port"`
	Protocol string       `json:"protocol"`
	Settings xraySettings `json:"settings"`
	Stream   *xrayStream  `json:"streamSettings,omitempty"`
}

type xrayStream struct {
	Network  string       `json:"network"`
	Security string       `json:"security"`
	Reality  *xrayReality `json:"realitySettings,omitempty"`
	TLS      *xrayTLS     `json:"tlsSettings,omitempty"`
}

type xrayReality struct {
	Target      string   `json:"target"`
	ServerNames []string `json:"serverNames"`
	PrivateKey  string   `json:"privateKey"`
	ShortIDs    []string `json:"shortIds"`
}

type xrayCertificate struct {
	CertificateFile string `json:"certificateFile"`
	KeyFile         string `json:"keyFile"`
	OCSPStapling    uint64 `json:"ocspStapling"`
}

type xrayTLS struct {
	Certificates []xrayCertificate `json:"certificates"`
	ALPN         []string          `json:"alpn,omitempty"`
}

type xrayAPI struct {
	Tag      string   `json:"tag"`
	Listen   string   `json:"listen"`
	Services []string `json:"services"`
}

type xrayOutbound struct {
	Protocol string              `json:"protocol"`
	Tag      string              `json:"tag"`
	Settings xrayFreedomSettings `json:"settings"`
}

type xrayFreedomSettings struct {
	FinalRules []xrayFinalRule `json:"finalRules"`
}

type xrayFinalRule struct {
	Action string   `json:"action"`
	IP     []string `json:"ip"`
}

type xrayLevelPolicy struct {
	StatsUserUplink   bool `json:"statsUserUplink"`
	StatsUserDownlink bool `json:"statsUserDownlink"`
}

type xrayPolicy struct {
	Levels map[string]xrayLevelPolicy `json:"levels"`
}

type xrayServer struct {
	Stats     struct{}          `json:"stats"`
	Policy    xrayPolicy        `json:"policy"`
	API       xrayAPI           `json:"api"`
	Log       map[string]string `json:"log"`
	Inbounds  []xrayInbound     `json:"inbounds"`
	Outbounds []xrayOutbound    `json:"outbounds"`
}

func xrayConfig(address netip.Addr, p nodepolicy.Engine, api, host, target, webFallback, cert, key string) xrayServer {
	policy := xrayPolicy{Levels: map[string]xrayLevelPolicy{
		"0": {StatsUserUplink: true, StatsUserDownlink: true},
	}}
	config := xrayServer{
		Policy: policy,
		API:    xrayAPI{Tag: "api", Listen: api, Services: []string{"HandlerService", "StatsService"}},
		Log:    map[string]string{"loglevel": "warning", "access": "none"},
		Inbounds: []xrayInbound{
			{
				Tag: "reality", Listen: address.String(), Port: p.RealityPort, Protocol: "vless",
				Settings: xraySettings{Clients: []xrayUser{}, Decryption: "none"},
				Stream:   &xrayStream{Network: "raw", Security: "reality", Reality: &xrayReality{Target: target, ServerNames: []string{host}, PrivateKey: p.RealityPrivate, ShortIDs: []string{p.ShortID}}},
			},
			{
				Tag: "trojan", Listen: address.String(), Port: p.TrojanPort, Protocol: "trojan",
				Settings: xraySettings{
					Clients:   []xrayUser{},
					Fallbacks: []xrayFallback{{Dest: webFallback}},
				},
				Stream: &xrayStream{Network: "raw", Security: "tls", TLS: &xrayTLS{
					Certificates: []xrayCertificate{{CertificateFile: cert, KeyFile: key, OCSPStapling: 60}},
					ALPN:         []string{"h2", "http/1.1"},
				}},
			},
		},
		Outbounds: []xrayOutbound{
			{
				Protocol: "freedom",
				Tag:      "direct",
				Settings: xrayFreedomSettings{
					FinalRules: []xrayFinalRule{
						{Action: "block", IP: []string{
							"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
							"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
							"224.0.0.0/4", "240.0.0.0/4", "::/96", "fc00::/7",
							"fe80::/10", "ff00::/8",
						}},
					},
				},
			},
		},
	}
	config.Inbounds = slices.DeleteFunc(config.Inbounds, func(inbound xrayInbound) bool { return inbound.Port == 0 })
	return config
}

type hysteriaServer struct {
	Listen string `json:"listen"`
	TLS    struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
	} `json:"tls"`
	Auth struct {
		Type string `json:"type"`
		HTTP struct {
			URL string `json:"url"`
		} `json:"http"`
	} `json:"auth"`
	ACL struct {
		Inline []string `json:"inline"`
	} `json:"acl"`
	Masquerade struct {
		Type  string `json:"type"`
		Proxy struct {
			URL         string `json:"url"`
			RewriteHost bool   `json:"rewriteHost"`
		} `json:"proxy"`
	} `json:"masquerade"`
	TrafficStats struct {
		Listen string `json:"listen"`
		Secret string `json:"secret"`
	} `json:"trafficStats"`
}

func hysteriaConfig(address netip.Addr, port uint16, cert, key, auth, stats, secret, webFallback string) hysteriaServer {
	var config hysteriaServer
	config.Listen = netip.AddrPortFrom(address, port).String()
	config.TLS.Cert, config.TLS.Key = cert, key
	config.Auth.Type, config.Auth.HTTP.URL = "http", auth
	config.TrafficStats.Listen, config.TrafficStats.Secret = stats, secret
	config.ACL.Inline = []string{
		"reject(0.0.0.0/8)", "reject(10.0.0.0/8)", "reject(100.64.0.0/10)", "reject(127.0.0.0/8)", "reject(169.254.0.0/16)", "reject(172.16.0.0/12)", "reject(192.168.0.0/16)", "reject(224.0.0.0/4)", "reject(240.0.0.0/4)", "reject(::/96)", "reject(fc00::/7)", "reject(fe80::/10)", "reject(ff00::/8)", "direct(all)",
	}
	config.Masquerade.Type = "proxy"
	config.Masquerade.Proxy.URL = "http://" + webFallback
	config.Masquerade.Proxy.RewriteHost = true
	return config
}
