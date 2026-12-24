package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func printable(s string) bool {
	if s == "" || len(s) > 2048 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func login(in io.Reader, out *os.File, prompt io.Writer, client *http.Client) bool {
	info, err := out.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return false
	}
	var p struct {
		Issuer   string `json:"issuer"`
		Audience string `json:"audience"`
	}
	if !readInput(in, &p) || !httpsEndpoint(p.Issuer) || strings.Contains(p.Issuer, "?") || p.Audience == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	ctx = issuerContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, p.Issuer)
	if err != nil {
		return false
	}
	var metadata oidc.ProviderConfig
	if provider.Claims(&metadata) != nil || !httpsEndpoint(metadata.DeviceAuthURL) ||
		!httpsEndpoint(metadata.TokenURL) || !httpsEndpoint(metadata.JWKSURL) {
		return false
	}
	cfg := oauth2.Config{ClientID: p.Audience, Scopes: []string{oidc.ScopeOpenID, "email"}, Endpoint: provider.Endpoint()}
	cfg.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	device, err := cfg.DeviceAuth(ctx)
	if err != nil || device.DeviceCode == "" || !device.Expiry.After(time.Now()) ||
		device.Interval < 0 || device.Interval > 600 || !httpsEndpoint(device.VerificationURI) ||
		!printable(device.VerificationURI) || !printable(device.UserCode) {
		return false
	}
	if _, err := fmt.Fprintf(prompt, "Open %s and enter code %s.\n", device.VerificationURI, device.UserCode); err != nil {
		return false
	}
	token, err := cfg.DeviceAccessToken(ctx, device)
	if err != nil {
		return false
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" || len(raw) > 64*1024 {
		return false
	}
	if subject, _ := verifiedIdentity(ctx, provider, p.Issuer, p.Audience, raw); subject == "" {
		return false
	}
	_, err = fmt.Fprintln(out, raw)
	return err == nil
}
