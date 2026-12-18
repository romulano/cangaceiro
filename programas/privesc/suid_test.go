package main

import "testing"

func TestEhSuAndroid(t *testing.T) {
	android := []string{
		"/system/xbin/su", "/system/bin/su", "/sbin/su",
		"/vendor/bin/su", "/apex/com.android.runtime/bin/su",
	}
	for _, p := range android {
		if !ehSuAndroid(p) {
			t.Errorf("ehSuAndroid(%q) = false, esperava true (su de Android)", p)
		}
	}
	linux := []string{"/bin/su", "/usr/bin/su", "/usr/local/bin/su", "/system/bin/passwd"}
	for _, p := range linux {
		if ehSuAndroid(p) {
			t.Errorf("ehSuAndroid(%q) = true, esperava false (su comum do Linux / não-su)", p)
		}
	}
}
