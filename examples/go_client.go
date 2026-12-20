// Call the Noroxi MCP server from Go. Standard library only.
//
//	go run go_client.go
//	go run go_client.go pkg:golang/golang.org/x/net@0.17.0
//
// Lookups need no key (5,000 tool calls per day per IP address). To use your account's
// daily allowance instead, set NOROXI_API_KEY to a key from
// https://noroxi.com/account/settings/api
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

const mcp = "https://noroxi.com/api/mcp"

type reply struct {
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	Result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent json.RawMessage `json:"structuredContent"`
		IsError           bool            `json:"isError"`
	} `json:"result"`
}

// callTool runs one tool and decodes its structured result into out.
func callTool(name string, arguments map[string]any, out any) error {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": arguments},
	})
	req, err := http.NewRequest(http.MethodPost, mcp, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("user-agent", "noroxi-mcp-example/1.0 (go)")
	if key := os.Getenv("NOROXI_API_KEY"); key != "" {
		req.Header.Set("authorization", "Bearer "+key)
	}
	res, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var r reply
	if err := json.NewDecoder(res.Body).Decode(&r); err != nil {
		return err
	}
	if r.Error != nil { // protocol error: unknown tool, bad arguments
		return errors.New(r.Error.Message)
	}
	if r.Result.IsError { // the tool refused: rate limit, sign-in needed, invalid target
		return errors.New(r.Result.Content[0].Text)
	}
	if len(r.Result.StructuredContent) > 0 {
		return json.Unmarshal(r.Result.StructuredContent, out)
	}
	return json.Unmarshal([]byte(r.Result.Content[0].Text), out)
}

func main() {
	purl := "pkg:npm/lodash@4.17.20"
	if len(os.Args) > 1 {
		purl = os.Args[1]
	}

	// Is this package version affected, and which version clears every known record?
	var report struct {
		Vulnerable      bool    `json:"vulnerable"`
		FixedIn         *string `json:"fixed_in"`
		Vulnerabilities []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			Kev      bool   `json:"kev"`
			URL      string `json:"url"`
		} `json:"vulnerabilities"`
	}
	if err := callTool("check_package", map[string]any{"purl": purl}, &report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fixed := "none known"
	if report.FixedIn != nil {
		fixed = *report.FixedIn
	}
	fmt.Println(purl, "vulnerable:", report.Vulnerable, "| upgrade to:", fixed)
	for _, v := range report.Vulnerabilities {
		fmt.Printf("  %-16s %-9s kev=%v %s\n", v.ID, v.Severity, v.Kev, v.URL)
	}
}
