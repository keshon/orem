package hysteria

import (
	"net/netip"
)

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
