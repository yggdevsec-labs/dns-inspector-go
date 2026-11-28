package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/yggdevsec-labs/dns-inspector-go/internal/dns"
)

// lookupRecords resolves DNS records without formatting output.
func lookupRecords(
	ctx context.Context,
	resolver dns.IPResolver,
	recordType dns.RecordType,
	domain string,
) ([]string, error) {
	switch recordType {
	case dns.RecordTypeA, dns.RecordTypeAAAA:
		return lookupIPRecords(ctx, resolver, recordType, domain)

	case dns.RecordTypeMX:
		return lookupMXRecords(ctx, resolver, domain)

	case dns.RecordTypeNS:
		return lookupNSRecords(ctx, resolver, domain)

	case dns.RecordTypeTXT:
		return lookupTXTRecords(ctx, resolver, domain)

	case dns.RecordTypeCNAME:
		return lookupCNAMERecords(ctx, resolver, domain)

	case dns.RecordTypeSRV:
		return lookupSRVRecords(ctx, resolver, domain)

	case dns.RecordTypeSOA:
		return lookupSOARecords(ctx, resolver, domain)

	case dns.RecordTypePTR:
		return lookupPTRRecords(ctx, resolver, domain)

	case dns.RecordTypeCAA:
		return lookupCAARecords(ctx, resolver, domain)

	default:
		return nil, fmt.Errorf("unsupported record type: %s", recordType)
	}
}

func lookupIPRecords(
	ctx context.Context,
	resolver dns.IPResolver,
	recordType dns.RecordType,
	domain string,
) ([]string, error) {
	var addresses []net.IP
	var err error

	if recordType == dns.RecordTypeAAAA {
		addresses, err = dns.LookupAAAA(ctx, resolver, domain)
	} else {
		addresses, err = dns.LookupA(ctx, resolver, domain)
	}

	if err != nil {
		return nil, err
	}

	records := make([]string, 0, len(addresses))
	for _, address := range addresses {
		records = append(records, address.String())
	}
	return records, nil
}

func lookupMXRecords(
	ctx context.Context,
	resolver dns.IPResolver,
	domain string,
) ([]string, error) {
	mxResolver, ok := resolver.(dns.MXResolver)
	if !ok {
		return nil, errors.New("resolver does not support MX lookups")
	}

	mxRecords, err := dns.LookupMX(ctx, mxResolver, domain)
	if err != nil {
		return nil, err
	}

	records := make([]string, 0, len(mxRecords))
	for _, record := range mxRecords {
		records = append(records,
			fmt.Sprintf("%d %s", record.Pref, record.Host))
	}
	return records, nil
}

func lookupNSRecords(
	ctx context.Context,
	resolver dns.IPResolver,
	domain string,
) ([]string, error) {
	nsResolver, ok := resolver.(dns.NSResolver)
	if !ok {
		return nil, errors.New("resolver does not support NS lookups")
	}

	nsRecords, err := dns.LookupNS(ctx, nsResolver, domain)
	if err != nil {
		return nil, err
	}

	records := make([]string, 0, len(nsRecords))
	for _, record := range nsRecords {
		records = append(records, record.Host)
	}
	return records, nil
}

func lookupTXTRecords(
	ctx context.Context,
	resolver dns.IPResolver,
	domain string,
) ([]string, error) {
	txtResolver, ok := resolver.(dns.TXTResolver)
	if !ok {
		return nil, errors.New("resolver does not support TXT lookups")
	}

	return dns.LookupTXT(ctx, txtResolver, domain)
}

func lookupCNAMERecords(
	ctx context.Context,
	resolver dns.IPResolver,
	domain string,
) ([]string, error) {
	cnameResolver, ok := resolver.(dns.CNAMEResolver)
	if !ok {
		return nil, errors.New("resolver does not support CNAME lookups")
	}

	cname, err := dns.LookupCNAME(ctx, cnameResolver, domain)
	if err != nil {
		return nil, err
	}

	if strings.EqualFold(
		strings.TrimSuffix(cname, "."),
		strings.TrimSuffix(domain, "."),
	) {
		return nil, nil
	}

	return []string{cname}, nil
}

func lookupSRVRecords(
	ctx context.Context,
	resolver dns.IPResolver,
	domain string,
) ([]string, error) {
	srvResolver, ok := resolver.(dns.SRVResolver)
	if !ok {
		return nil, errors.New("resolver does not support SRV lookups")
	}

	srvRecords, err := dns.LookupSRV(ctx, srvResolver, domain)
	if err != nil {
		return nil, err
	}

	records := make([]string, 0, len(srvRecords))
	for _, record := range srvRecords {
		records = append(records, fmt.Sprintf(
			"%d %d %d %s",
			record.Priority,
			record.Weight,
			record.Port,
			record.Target,
		))
	}

	return records, nil
}

func lookupSOARecords(
	ctx context.Context,
	resolver dns.IPResolver,
	domain string,
) ([]string, error) {
	soaResolver, ok := resolver.(dns.SOAResolver)
	if !ok {
		return nil, errors.New("resolver does not support SOA lookups")
	}

	soa, err := dns.LookupSOA(ctx, soaResolver, domain)
	if err != nil {
		return nil, err
	}

	if soa == nil {
		return nil, nil
	}

	record := fmt.Sprintf(
		"%q %q %d %d %d %d %d",
		soa.NS,
		soa.MBox,
		soa.Serial,
		soa.Refresh,
		soa.Retry,
		soa.Expire,
		soa.MinTTL,
	)

	return []string{record}, nil
}

func lookupPTRRecords(
	ctx context.Context,
	resolver dns.IPResolver,
	domain string,
) ([]string, error) {
	ptrResolver, ok := resolver.(dns.PTRResolver)
	if !ok {
		return nil, errors.New("resolver does not support PTR lookups")
	}

	return dns.LookupPTR(ctx, ptrResolver, domain)
}

func lookupCAARecords(
	ctx context.Context,
	resolver dns.IPResolver,
	domain string,
) ([]string, error) {
	caaResolver, ok := resolver.(dns.CAAResolver)
	if !ok {
		return nil, errors.New("resolver does not support CAA lookups")
	}

	caaRecords, err := dns.LookupCAA(ctx, caaResolver, domain)
	if err != nil {
		return nil, err
	}

	records := make([]string, 0, len(caaRecords))

	for _, record := range caaRecords {
		records = append(records, fmt.Sprintf(
			"%d %q %q",
			record.Flag,
			record.Tag,
			record.Value,
		))
	}

	return records, nil
}
