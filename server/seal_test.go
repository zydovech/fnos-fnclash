package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestBrowserSealsSubscription(t *testing.T) {
	const script = `
 const vm = require('node:vm');
 const fs = require('node:fs');
 const browser = vm.createContext({crypto: require('node:crypto').webcrypto, TextEncoder, Uint8Array, btoa, atob});
 vm.runInContext('this.self = this.window = this', browser);
 for (const file of ['../web/nacl.min.js','../web/seal.js']) {
   vm.runInContext(fs.readFileSync(file, 'utf8'), browser, {filename: file});
 }
 const {url,key} = JSON.parse(fs.readFileSync(0, 'utf8'));
 process.stdout.write(JSON.stringify([browser.sealURL(url,key),browser.sealURL(url,key)]));
 `
	for _, plain := range []string{"https://subscriptions.example/feed?key=測試&scope=a+b/c%3D", strings.Repeat("a", 4096)} {
		data, err := json.Marshal(map[string]string{"url": plain, "key": publicKey()})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("node", "-e", script)
		cmd.Stdin = bytes.NewReader(data)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Browser harness failed: %v: %s", err, output)
		}
		var envelopes []string
		if json.Unmarshal(output, &envelopes) != nil || len(envelopes) != 2 || envelopes[0] == envelopes[1] {
			t.Fatal("Expected fresh ciphertext every time")
		}
		for _, encrypted := range envelopes {
			raw, err := base64.StdEncoding.DecodeString(encrypted)
			if err != nil || bytes.Contains(raw, []byte(plain)) {
				t.Fatal("Unexpected plaintext or malformed output")
			}
			result, err := openURL(encrypted)
			if err != nil || result != plain {
				t.Fatal("Cannot open URL encrypted with the actual browser scripts")
			}
			for _, i := range []int{0, 32, 56, len(raw) - 1} {
				damaged := bytes.Clone(raw)
				damaged[i] ^= 1
				assertInvalidSeal(t, base64.StdEncoding.EncodeToString(damaged))
			}
		}
	}
}

func assertInvalidSeal(t *testing.T, ciphertext string) {
	t.Helper()
	if result, err := openURL(ciphertext); err == nil || result != "" {
		t.Fatal("Invalid subscription envelope was accepted")
	}
}

func TestInvalidSubscriptionEnvelope(t *testing.T) {
	otherPublic, otherSecret, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range [][]byte{nil, {0xff}, bytes.Repeat([]byte("a"), 4097)} {
		var nonce [24]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			t.Fatal(err)
		}
		wrapped := append(otherPublic[:], nonce[:]...)
		wrapped = box.Seal(wrapped, message, &nonce, sealPublic, otherSecret)
		assertInvalidSeal(t, base64.StdEncoding.EncodeToString(wrapped))
	}
	for _, malformed := range []string{"", "not base64", "https://example.test", publicKey(), strings.Repeat("a", 65536)} {
		assertInvalidSeal(t, malformed)
	}
}
