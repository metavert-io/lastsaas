package email

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewServiceSelection(t *testing.T) {
	t.Run("defaults to Resend when resend key is present", func(t *testing.T) {
		svc, name, err := NewService("", "re_123", "seq_live_456", "noreply@example.com", "App", "App", "https://app.example.com", nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if name != "Resend" {
			t.Fatalf("expected Resend, got %q", name)
		}
		if _, ok := svc.(*ResendService); !ok {
			t.Fatalf("expected *ResendService, got %T", svc)
		}
	})

	t.Run("auto-selects Sequenzy when only sequenzy key is set", func(t *testing.T) {
		svc, name, err := NewService("", "", "seq_live_456", "noreply@example.com", "App", "App", "https://app.example.com", nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if name != "Sequenzy" {
			t.Fatalf("expected Sequenzy, got %q", name)
		}
		if _, ok := svc.(*SequenzyService); !ok {
			t.Fatalf("expected *SequenzyService, got %T", svc)
		}
	})

	t.Run("explicit sequenzy provider selects Sequenzy even if resend key is set", func(t *testing.T) {
		svc, name, err := NewService("sequenzy", "re_123", "seq_live_456", "noreply@example.com", "App", "App", "https://app.example.com", nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if name != "Sequenzy" {
			t.Fatalf("expected Sequenzy, got %q", name)
		}
		if _, ok := svc.(*SequenzyService); !ok {
			t.Fatalf("expected *SequenzyService, got %T", svc)
		}
	})

	t.Run("returns nil without error when no keys are configured", func(t *testing.T) {
		svc, name, err := NewService("sequenzy", "", "", "noreply@example.com", "App", "App", "https://app.example.com", nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if svc != nil || name != "" {
			t.Fatalf("expected nil service, got %T (%q)", svc, name)
		}
	})

	t.Run("rejects unknown provider", func(t *testing.T) {
		_, _, err := NewService("unknown", "", "", "noreply@example.com", "App", "App", "https://app.example.com", nil)
		if err == nil {
			t.Fatal("expected error for unsupported provider")
		}
	})
}

func TestSequenzyServiceSendEmail(t *testing.T) {
	var gotAuth, gotContentType, gotPath string
	var gotPayload sequenzySendRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			t.Errorf("failed to decode request body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"emailSendId":"send_123"}`))
	}))
	defer srv.Close()

	svc := NewSequenzyService("seq_live_test_key", "noreply@example.com", "LastSaaS", "LastSaaS", "https://app.example.com", nil)
	svc.baseURL = srv.URL
	svc.baseRetryDelay = time.Millisecond

	if err := svc.SendEmail("user@example.com", "Hello", "<p>Body</p>"); err != nil {
		t.Fatalf("SendEmail failed: %v", err)
	}

	if gotPath != "/api/v1/transactional/send" {
		t.Fatalf("expected path /api/v1/transactional/send, got %q", gotPath)
	}
	if gotAuth != "Bearer seq_live_test_key" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Fatalf("unexpected Content-Type header: %q", gotContentType)
	}
	if gotPayload.To != "user@example.com" || gotPayload.Subject != "Hello" || gotPayload.Body != "<p>Body</p>" || gotPayload.From != "LastSaaS <noreply@example.com>" {
		t.Fatalf("unexpected payload: %+v", gotPayload)
	}
}

func TestSequenzyServiceRetriesTransientAndFailsFastOn401(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"success":false,"error":"Rate limited"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"emailSendId":"send_retry"}`))
	}))
	defer srv.Close()

	svc := NewSequenzyService("seq_live_secret_token", "noreply@example.com", "", "LastSaaS", "https://app.example.com", nil)
	svc.baseURL = srv.URL
	svc.baseRetryDelay = time.Millisecond

	if err := svc.SendEmail("user@example.com", "Retry", "<p>Hi</p>"); err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", attempts.Load())
	}

	var authAttempts atomic.Int32
	authErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authAttempts.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"success":false,"error":"Invalid API key"}`))
	}))
	defer authErrSrv.Close()

	svc.baseURL = authErrSrv.URL
	err := svc.SendEmail("user@example.com", "Fail", "<p>Hi</p>")
	if err == nil {
		t.Fatal("expected error on 401")
	}
	if authAttempts.Load() != 1 {
		t.Fatalf("expected 401 not to retry, got %d attempts", authAttempts.Load())
	}
	if strings.Contains(err.Error(), "seq_live_secret_token") {
		t.Fatalf("error leaked API key: %v", err)
	}
	if !strings.Contains(err.Error(), "Invalid API key") {
		t.Fatalf("expected API error detail, got: %v", err)
	}
}

func TestSequenzyServiceTemplatedEmails(t *testing.T) {
	var sent []sequenzySendRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p sequenzySendRequest
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode failed: %v", err)
		}
		sent = append(sent, p)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"emailSendId":"send_tmpl"}`))
	}))
	defer srv.Close()

	svc := NewSequenzyService("seq_live_test", "noreply@example.com", "Acme", "Acme", "https://acme.example.com", nil)
	svc.baseURL = srv.URL
	svc.baseRetryDelay = time.Millisecond

	if err := svc.SendVerificationEmail("a@example.com", "Alice", "tok1"); err != nil {
		t.Fatalf("SendVerificationEmail: %v", err)
	}
	if err := svc.SendPasswordResetEmail("b@example.com", "Bob", "tok2"); err != nil {
		t.Fatalf("SendPasswordResetEmail: %v", err)
	}
	if err := svc.SendMagicLinkEmail("c@example.com", "Carol", "tok3"); err != nil {
		t.Fatalf("SendMagicLinkEmail: %v", err)
	}
	if err := svc.SendInvitationEmail("d@example.com", "Alice", "Acme Corp", "tok4"); err != nil {
		t.Fatalf("SendInvitationEmail: %v", err)
	}

	if len(sent) != 4 {
		t.Fatalf("expected 4 emails, got %d", len(sent))
	}
	if !strings.Contains(sent[0].Body, "https://acme.example.com/verify-email?token=tok1") {
		t.Fatalf("missing verify URL in body")
	}
	if !strings.Contains(sent[1].Body, "https://acme.example.com/reset-password?token=tok2") {
		t.Fatalf("missing reset URL in body")
	}
	if !strings.Contains(sent[2].Body, "https://acme.example.com/auth/magic-link?token=tok3") {
		t.Fatalf("missing magic link URL in body")
	}
	if !strings.Contains(sent[3].Body, "https://acme.example.com/signup?invitation=tok4") {
		t.Fatalf("missing invite URL in body")
	}
}
