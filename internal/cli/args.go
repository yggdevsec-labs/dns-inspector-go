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

// parseArgs parses CLI flags and the optional informational commands.
func parseArgs(args []string) (cliOptions, bool) {
	opts := cliOptions{recordType: dns.RecordTypeA}
	flags := newCLIFlagSet(&opts)

	// Parse the complete argument list first. This supports informational
	// flags in any order, including --help=true and --version=true.
	if err := flags.Parse(args); err == nil {
		if opts.showHelp || opts.showVersion {
			return opts, flags.NArg() == 0
		}
		if flags.NArg() != 1 {
			return cliOptions{}, false
		}
		opts.domain = flags.Arg(0)
		return opts, true
	}

	// A domain may begin with a hyphen (and be invalid). In that case Go's
	// flag parser mistakes it for a flag. Parse only the preceding options
	// and let Run report the domain validation error, as before.
	if len(args) == 0 ||
		!strings.HasPrefix(args[len(args)-1], "-") ||
		strings.HasPrefix(args[len(args)-1], "--") {
		return cliOptions{}, false
	}

	opts = cliOptions{recordType: dns.RecordTypeA}
	flags = newCLIFlagSet(&opts)
	if err := flags.Parse(args[:len(args)-1]); err != nil ||
		flags.NArg() != 0 || opts.showHelp || opts.showVersion {
		return cliOptions{}, false
	}

	opts.domain = args[len(args)-1]
	return opts, true
}
