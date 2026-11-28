package cli

import (
	"flag"
	"io"
	"strings"

	"github.com/yggdevsec-labs/dns-inspector-go/internal/dns"
)

// cliOptions holds parsed command-line arguments.
type cliOptions struct {
	recordType  dns.RecordType
	domain      string
	jsonOutput  bool
	showHelp    bool
	showVersion bool
}

// newCLIFlagSet defines supported flags in one place so help text can be
// generated from the same definitions.
func newCLIFlagSet(opts *cliOptions) *flag.FlagSet {
	flags := flag.NewFlagSet("dns-inspector", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	flags.Func("type", "DNS record type (default: A)", func(value string) error {
		opts.recordType = dns.RecordType(strings.ToUpper(value))
		return nil
	})
	flags.BoolVar(&opts.jsonOutput, "json", false, "Output results as JSON")
	flags.BoolVar(&opts.showHelp, "help", false, "Show help")
	flags.BoolVar(&opts.showHelp, "h", false, "Show help (shorthand)")
	flags.BoolVar(&opts.showVersion, "version", false, "Show version")

	return flags
}

// parseArgs parses flags before the final positional domain argument.
func parseArgs(args []string) (cliOptions, bool) {
	opts := cliOptions{recordType: dns.RecordTypeA}
	flags := newCLIFlagSet(&opts)

	if len(args) == 0 {
		return cliOptions{}, false
	}

	// Help and version commands do not require a domain.
	switch args[len(args)-1] {
	case "--help", "-help", "-h", "--version", "-version":
		if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
			return cliOptions{}, false
		}
		return opts, opts.showHelp || opts.showVersion
	}

	// The domain is always positional, even when malformed (for example,
	// "-example.com"). Leave domain validation to Run.
	if err := flags.Parse(args[:len(args)-1]); err != nil || flags.NArg() != 0 {
		return cliOptions{}, false
	}
	if opts.showHelp || opts.showVersion {
		return cliOptions{}, false
	}

	opts.domain = args[len(args)-1]
	return opts, true
}
