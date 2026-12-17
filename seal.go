package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"unicode/utf8"

	"golang.org/x/crypto/nacl/box"
)

var sealPublic, sealPrivate, sealErr = box.GenerateKey(rand.Reader)
var errOpenURL = errors.New("订阅链接校验失败，请刷新页面后重新输入。")

func publicKey() string {
	if sealErr != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(sealPublic[:])
}

func openURL(encrypted string) (string, error) {
	const overhead = 32 + 24 + box.Overhead
	if sealErr != nil || len(encrypted) > base64.StdEncoding.EncodedLen(overhead+4096) {
		return "", errOpenURL
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encrypted)
	if err != nil || len(data) <= overhead || len(data) > overhead+4096 || base64.StdEncoding.EncodeToString(data) != encrypted || data[31]&0x80 != 0 {
		return "", errOpenURL
	}
	sender := (*[32]byte)(data[:32])
	nonce := (*[24]byte)(data[32:56])
	message, ok := box.Open(nil, data[56:], nonce, sender, sealPrivate)
	defer clear(message)
	if !ok || !utf8.Valid(message) {
		return "", errOpenURL
	}
	return string(message), nil
}
