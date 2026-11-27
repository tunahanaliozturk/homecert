// Go's crypto/x509 verdict on each probe case, as net/http and crypto/tls
// reach it: the chain's root as the only root, the intermediate as given,
// server auth, and the host as a name or an address.
//
// Usage: go run verify.go <cases file>. Each line of the cases file is
// case, root file, chain file, host and port, separated by tabs. Prints
// "case<TAB>accept", "case<TAB>reject<TAB>reason", or "case<TAB>error<TAB>reason"
// when the files cannot be read.
package main

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

func certs(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out, nil
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
}

func verify(rootFile, chainFile, host string) (bool, error) {
	roots, err := certs(rootFile)
	if err != nil {
		return false, err
	}
	chain, err := certs(chainFile)
	if err != nil {
		return false, err
	}
	opts := x509.VerifyOptions{
		DNSName:       host,
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	opts.Roots.AddCert(roots[0])
	for _, c := range chain[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err = chain[0].Verify(opts)
	return true, err
}

func main() {
	file, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		f := strings.Split(scanner.Text(), "\t")
		verified, err := verify(f[1], f[2], f[3])
		switch {
		case !verified:
			fmt.Printf("%s\terror\t%s\n", f[0], err)
		case err != nil:
			fmt.Printf("%s\treject\t%s\n", f[0], strings.ReplaceAll(err.Error(), "\n", " "))
		default:
			fmt.Printf("%s\taccept\n", f[0])
		}
	}
}
