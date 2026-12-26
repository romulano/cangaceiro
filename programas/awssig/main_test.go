package main

import (
	"encoding/hex"
	"strings"
	"testing"
)

// TestCanonicalRequestGetVanilla valida a assinatura SigV4 contra o vetor oficial
// "get-vanilla" da AWS. So fecha se o canonical request mantiver a linha em branco
// entre o bloco de headers e os SignedHeaders (o bug era um TrimRight que a comia).
func TestCanonicalRequestGetVanilla(t *testing.T) {
	const (
		secret    = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
		region    = "us-east-1"
		service   = "service"
		amzDate   = "20150830T123600Z"
		dateStamp = "20150830"
		wantSig   = "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	)

	payloadHash := sha256Hex([]byte(""))
	headers := "host:example.amazonaws.com\nx-amz-date:" + amzDate + "\n"

	canonReq := buildCanonicalRequest("GET", "/", "", headers, payloadHash)

	// A linha em branco antes de SignedHeaders e obrigatoria no SigV4.
	if !strings.Contains(canonReq, "\n\nhost;x-amz-date\n") {
		t.Fatalf("canonical request sem a linha em branco antes de SignedHeaders:\n%q", canonReq)
	}

	credScope := strings.Join([]string{dateStamp, region, service, "aws4_request"}, "/")
	stringToSign := strings.Join([]string{
		algorithm,
		amzDate,
		credScope,
		sha256Hex([]byte(canonReq)),
	}, "\n")
	signature := hex.EncodeToString(hmacSHA256(signKey(secret, dateStamp, region, service), []byte(stringToSign)))

	if signature != wantSig {
		t.Fatalf("assinatura divergiu do vetor oficial get-vanilla\n got  %s\n want %s\ncanonical request:\n%q",
			signature, wantSig, canonReq)
	}
}
