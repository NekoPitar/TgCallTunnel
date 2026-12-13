package tgauth

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestStdinBrokerAndValidationErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	in := strings.NewReader("NOISE\ncode| 543-21 \npassword|mySecret2FA\n")
	broker := newStdinLineBroker(in)

	code, err := broker.waitPrefix(ctx, "CODE")
	if err != nil || code != "543-21" {
		t.Fatalf("expected code 543-21, got %q (err=%v)", code, err)
	}
	pwd, err := broker.waitPrefix(ctx, "PASSWORD")
	if err != nil || pwd != "mySecret2FA" {
		t.Fatalf("expected password mySecret2FA, got %q (err=%v)", pwd, err)
	}

	var out bytes.Buffer
	err = RunInteractiveAuth(ctx, InteractiveOptions{
		APIID:   0,
		APIHash: "",
		Phone:   "+79990001122",
		Stdout:  &out,
	})
	if err == nil {
		t.Fatalf("expected error when APIID/APIHash missing")
	}
	if !strings.Contains(out.String(), "AUTH_EVENT|ERROR|") || !strings.Contains(out.String(), "MISSING_API_CREDENTIALS") {
		t.Fatalf("expected AUTH_EVENT|ERROR|MISSING_API_CREDENTIALS, got: %s", out.String())
	}
}
