package main

import "testing"

func TestSudoVulnChroot(t *testing.T) {
	vuln := []string{"Sudo version 1.9.14", "Sudo version 1.9.15p5", "Sudo version 1.9.16", "Sudo version 1.9.17"}
	safe := []string{"Sudo version 1.9.13p3", "Sudo version 1.9.17p1", "Sudo version 1.9.17p2", "Sudo version 1.9.5p2", "Sudo version 1.8.31"}
	for _, v := range vuln {
		if !sudoVulnChroot(v) {
			t.Errorf("%q devia ser vulnerável (CVE-2025-32463)", v)
		}
	}
	for _, v := range safe {
		if sudoVulnChroot(v) {
			t.Errorf("%q NÃO é vulnerável, marcou como sim", v)
		}
	}
}
