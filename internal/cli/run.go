package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/yggdevsec-labs/dns-inspector-go/internal/dns"
)

const lookupTimeout = 5 * time.Second

// supportedRecordTypes is shared by validation and help output.
var supportedRecordTypes = []dns.RecordType{
	dns.RecordTypeA,
	dns.RecordTypeAAAA,
	dns.RecordTypeMX,
	dns.RecordTypeNS,
	dns.RecordTypeTXT,
	dns.RecordTypeCNAME,
	dns.RecordTypeSRV,
	dns.RecordTypePTR,
	dns.RecordTypeSOA,
	dns.RecordTypeCAA,
}

// Run executes a CLI command and returns an exit code.
func Run(args []string, output, errorOutput io.Writer, resolver dns.IPResolver) int {
	opts, ok := parseArgs(args)
	if !ok {
		_, _ = fmt.Fprintln(errorOutput, "Usage: dns-inspector <domain>")
		return ExitInvalidArguments
	}

	if opts.showHelp {
		return printHelp(output, errorOutput)
	}

	if opts.showVersion {
		return writeCLIOutput(output, errorOutput, "dns-inspector "+version+"\n")
	}

	if strings.TrimSpace(opts.domain) == "" {
		_, _ = fmt.Fprintln(errorOutput, "Usage: dns-inspector <domain>")
		return ExitInvalidArguments
	}

	if !isSupportedRecordType(opts.recordType) {
		_, _ = fmt.Fprintf(errorOutput, "Unsupported record type: use %s\n", supportedRecordTypesText(" or "))
		return ExitInvalidArguments
	}

	if opts.recordType == dns.RecordTypePTR {
		if net.ParseIP(opts.domain) == nil {
			_, _ = fmt.Fprintln(errorOutput, "Invalid IP address")
			return ExitInvalidArguments
		}
	} else {
		if err := dns.ValidateDomain(opts.domain); err != nil {
			_, _ = fmt.Fprintf(errorOutput, "Invalid domain: %v\n", err)
			return ExitInvalidArguments
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()

	records, err := lookupRecords(ctx, resolver, opts.recordType, opts.domain)
	if err != nil {
		_, _ = fmt.Fprintf(errorOutput, "DNS lookup failed: %v\n", err)
		return ExitFailure
	}

	if len(records) == 0 {
		if opts.recordType == dns.RecordTypeCNAME {
			_, _ = fmt.Fprintln(errorOutput, "No CNAME alias found")
		} else {
			_, _ = fmt.Fprintf(errorOutput, "No %s records found\n", opts.recordType)
		}
		return ExitFailure
	}

	return writeOutput(output, errorOutput, opts, records)
}

func printHelp(output, errorOutput io.Writer) int {
	var help bytes.Buffer

	_, _ = fmt.Fprintln(&help, "DNS Inspector")
	_, _ = fmt.Fprintln(&help)
	_, _ = fmt.Fprintln(&help, "Usage: dns-inspector [--type TYPE] [--json] <domain>")
	_, _ = fmt.Fprintln(&help)
	_, _ = fmt.Fprintln(&help, "Options:")

	flags := newCLIFlagSet(&cliOptions{})
	flags.SetOutput(&help)
	flags.PrintDefaults()

	_, _ = fmt.Fprintln(&help)
	_, _ = fmt.Fprintf(&help, "Supported types: %s\n", supportedRecordTypesText(", "))
	_, _ = fmt.Fprintln(&help, "PTR lookups require an IP address; SRV lookups require a service-specific name.")

	return writeCLIOutput(output, errorOutput, help.String())
}

func writeCLIOutput(output, errorOutput io.Writer, message string) int {
	if _, err := io.WriteString(output, message); err != nil {
		_, _ = fmt.Fprintf(errorOutput, "Output failed: %v\n", err)
		return ExitFailure
	}
	return ExitSuccess
}

func isSupportedRecordType(recordType dns.RecordType) bool {
	for _, supported := range supportedRecordTypes {
		if supported == recordType {
			return true
		}
	}
	return false
}

// supportedRecordTypesText formats the shared record type list.
// finalSeparator is ", " for help and " or " for validation errors.
func supportedRecordTypesText(finalSeparator string) string {
	types := make([]string, 0, len(supportedRecordTypes))
	for _, recordType := range supportedRecordTypes {
		types = append(types, string(recordType))
	}

	if len(types) == 0 {
		return ""
	}
	if len(types) == 1 {
		return types[0]
	}
	return strings.Join(types[:len(types)-1], ", ") + finalSeparator + types[len(types)-1]
}
