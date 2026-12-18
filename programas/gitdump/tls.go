package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

func tlsInseguro() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }

func ehErroDeCertificado(err error) bool {
	if err == nil {
		return false
	}
	var verif *tls.CertificateVerificationError
	if errors.As(err, &verif) {
		return true
	}
	var autoridade x509.UnknownAuthorityError
	var nome x509.HostnameError
	var invalido x509.CertificateInvalidError
	return errors.As(err, &autoridade) || errors.As(err, &nome) || errors.As(err, &invalido)
}
