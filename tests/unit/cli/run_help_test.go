package cli_test

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"

	"github.com/yggdevsec-labs/dns-inspector-go/internal/cli"
)

// noLookupResolver fails the test if an informational command performs DNS resolution.
func noLookupResolver(t *testing.T) mockResolver {
	t.Helper()
	return mockResolver{
		lookup: func(context.Context, string, string) ([]net.IP, error) {
			t.Fatal("DNS resolver must not be called")
			return nil, nil
		},
	}
}

func TestRunHelp(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "long flag", args: []string{"--help"}},
		{name: "short flag", args: []string{"-h"}},
		{name: "explicit true", args: []string{"--help=true"}},
		{name: "short explicit true", args: []string{"-h=true"}},
		{name: "help before JSON", args: []string{"--help", "--json"}},
		{name: "JSON before help", args: []string{"--json", "--help"}},
		{name: "help with type flag", args: []string{"--type", "MX", "--help"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var output, errorOutput bytes.Buffer

			code := cli.Run(tt.args, &output, &errorOutput, noLookupResolver(t))
			if code != cli.ExitSuccess {
				t.Fatalf("expected exit code %d, got %d", cli.ExitSuccess, code)
			}
			if errorOutput.Len() != 0 {
				t.Errorf("unexpected stderr: %q", errorOutput.String())
			}

			for _, expected := range []string{
				"DNS Inspector",
				"Usage: dns-inspector",
				"Options:",
				"-type",
				"-json",
				"-help",
				"-version",
				"Supported types: A, AAAA, MX, NS, TXT, CNAME, SRV, PTR, SOA, CAA",
			} {
				if !strings.Contains(output.String(), expected) {
					t.Errorf("help output missing %q:\n%s", expected, output.String())
				}
			}
		})
	}
}

func TestRunVersion(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "long flag", args: []string{"--version"}},
		{name: "single dash", args: []string{"-version"}},
		{name: "explicit true", args: []string{"--version=true"}},
		{name: "version before JSON", args: []string{"--version", "--json"}},
		{name: "JSON before version", args: []string{"--json", "--version"}},
		{name: "help explicitly false", args: []string{"--help=false", "--version=true"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var output, errorOutput bytes.Buffer

			code := cli.Run(tt.args, &output, &errorOutput, noLookupResolver(t))
			if code != cli.ExitSuccess {
				t.Fatalf("expected exit code %d, got %d", cli.ExitSuccess, code)
			}
			if errorOutput.Len() != 0 {
				t.Errorf("unexpected stderr: %q", errorOutput.String())
			}
			if !strings.HasPrefix(output.String(), "dns-inspector ") {
				t.Errorf("unexpected version output: %q", output.String())
			}
			if strings.TrimSpace(output.String()) == "dns-inspector" ||
				!strings.HasSuffix(output.String(), "\n") ||
				strings.Count(output.String(), "\n") != 1 {
				t.Errorf("expected one version line with a nonempty version, got %q", output.String())
			}
		})
	}
}

func TestRunInformationalCommandsRejectDomain(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "help with domain", args: []string{"--help", "example.com"}},
		{name: "version with domain", args: []string{"--version", "example.com"}},
		{name: "help true with domain", args: []string{"--help=true", "example.com"}},
		{name: "version true with domain", args: []string{"--version=true", "example.com"}},
		{name: "help with invalid domain", args: []string{"--help", "-example.com"}},
		{name: "help false without domain", args: []string{"--help=false"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var output, errorOutput bytes.Buffer

			code := cli.Run(tt.args, &output, &errorOutput, noLookupResolver(t))
			if code != cli.ExitInvalidArguments {
				t.Errorf("expected exit code %d, got %d", cli.ExitInvalidArguments, code)
			}
			if output.Len() != 0 {
				t.Errorf("unexpected stdout: %q", output.String())
			}
			if errorOutput.String() != "Usage: dns-inspector <domain>\n" {
				t.Errorf("unexpected stderr: %q", errorOutput.String())
			}
		})
	}
}

func TestRunInformationalOutputFailure(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{name: "help", args: []string{"--help"}},
		{name: "version", args: []string{"--version"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var errorOutput bytes.Buffer

			code := cli.Run(tt.args, failingWriter{}, &errorOutput, noLookupResolver(t))
			if code != cli.ExitFailure {
				t.Errorf("expected exit code %d, got %d", cli.ExitFailure, code)
			}
			if errorOutput.String() != "Output failed: write failed\n" {
				t.Errorf("unexpected stderr: %q", errorOutput.String())
			}
		})
	}
}

func TestExitCodeValues(t *testing.T) {
	if cli.ExitSuccess != 0 || cli.ExitFailure != 1 || cli.ExitInvalidArguments != 2 {
		t.Errorf("exit code values changed: success=%d failure=%d invalid=%d",
			cli.ExitSuccess, cli.ExitFailure, cli.ExitInvalidArguments)
	}
}
