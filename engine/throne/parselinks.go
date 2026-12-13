package main

// `pvpn-engine parse-links` reads pasted proxy text on stdin and prints what
// the proxy chain would use, so the CLI and the app validate a hop with the
// same parser and core the tunnel runs.

import (
	"encoding/json"
	"fmt"
	"io"

	"ThroneCore/internal/boxmain"
	"ThroneCore/internal/xray"
)

type inspectedHop struct {
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"`
	Server   string   `json:"server"`
	Port     int      `json:"port"`
	Core     string   `json:"core"`
	Source   string   `json:"source"`
	Warnings []string `json:"warnings"`
}

type inspectResult struct {
	Hops  []inspectedHop `json:"hops"`
	Error string         `json:"error,omitempty"`
}

// checkHop builds the hop in the core that will run it, which catches what
// the parser lets through, such as a bad key or an unknown option.
func checkHop(hop *proxyHop) error {
	if hop.Core == coreXray {
		outbound := copyMap(hop.Xray)
		outbound["tag"] = "check"
		config, err := json.Marshal(map[string]any{"inbounds": []any{}, "outbounds": []any{outbound}})
		if err != nil {
			return err
		}
		return xray.CheckXrayConfig(string(config))
	}
	object := copyMap(hop.Box)
	object["tag"] = "check"
	key := "outbounds"
	if hop.Endpoint {
		key = "endpoints"
	}
	config, err := json.Marshal(map[string]any{"log": map[string]any{"disabled": true}, key: []any{object}})
	if err != nil {
		return err
	}
	return boxmain.Check(config)
}

func inspectProxyText(text string) inspectResult {
	result := inspectResult{Hops: []inspectedHop{}}
	hops, err := parseProxyEntry(text)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	for i, hop := range hops {
		if err := checkHop(hop); err != nil {
			if len(hops) > 1 {
				result.Error = fmt.Sprintf("proxy %d: %v", i+1, err)
			} else {
				result.Error = err.Error()
			}
			result.Hops = []inspectedHop{}
			return result
		}
		warnings := hop.Warnings
		if warnings == nil {
			warnings = []string{}
		}
		result.Hops = append(result.Hops, inspectedHop{
			Name: hop.Name, Protocol: hop.Protocol, Server: hop.Server, Port: hop.Port,
			Core: string(hop.Core), Source: hop.Source, Warnings: warnings,
		})
	}
	return result
}

// runParseLinks prints one JSON object; the exit code is 1 when the text was
// rejected.
func runParseLinks(r io.Reader, w io.Writer) int {
	data, err := io.ReadAll(io.LimitReader(r, maxIPCPayload))
	result := inspectResult{Hops: []inspectedHop{}}
	if err != nil {
		result.Error = err.Error()
	} else {
		result = inspectProxyText(string(data))
	}
	out, _ := json.Marshal(result)
	fmt.Fprintln(w, string(out))
	if result.Error != "" {
		return 1
	}
	return 0
}
