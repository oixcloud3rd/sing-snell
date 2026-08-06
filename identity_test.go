package snell

import (
	"encoding/hex"
	"testing"
)

func TestIdentityV2Vector(t *testing.T) {
	psk := []byte("test-snell-ech-identity-v2")
	exporter := make([]byte, IdentityExporterLength)
	for index := range exporter {
		exporter[index] = byte(index)
	}
	salt := make([]byte, SaltLen)
	for index := range salt {
		salt[index] = byte(0xf0 + index)
	}
	if actual := hex.EncodeToString(IdentityV2HeaderFromPSK(psk)); actual != "39644b63122b8057a8f9149f1d9c805c" {
		t.Fatalf("unexpected identity: %s", actual)
	}
	tag, err := IdentityV2AuthTag(psk, exporter, salt)
	if err != nil {
		t.Fatal(err)
	}
	if actual := hex.EncodeToString(tag); actual != "babe8bba8b99279b4951627c506d2d9d" {
		t.Fatalf("unexpected authentication tag: %s", actual)
	}

	exporter[0] ^= 1
	changedExporterTag, err := IdentityV2AuthTag(psk, exporter, salt)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(changedExporterTag) == hex.EncodeToString(tag) {
		t.Fatal("exporter change did not affect authentication tag")
	}
	exporter[0] ^= 1
	salt[0] ^= 1
	changedSaltTag, err := IdentityV2AuthTag(psk, exporter, salt)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(changedSaltTag) == hex.EncodeToString(tag) {
		t.Fatal("salt change did not affect authentication tag")
	}
}
