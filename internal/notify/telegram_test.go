package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

func TestTelegramDisabledAndNotes(t *testing.T) {
	none := NewTelegram("", "")
	if none.Enabled() || none.Note() != "" {
		t.Fatalf("empty config: enabled=%v note=%q", none.Enabled(), none.Note())
	}
	if err := none.Send(context.Background(), "hi"); err == nil {
		t.Fatal("disabled notifier sent successfully")
	}
	tokenOnly := NewTelegram("123:abc", "")
	if tokenOnly.Enabled() || !strings.Contains(tokenOnly.Note(), "chat ID") {
		t.Fatalf("token-only: enabled=%v note=%q", tokenOnly.Enabled(), tokenOnly.Note())
	}
	chatOnly := NewTelegram("", "42")
	if chatOnly.Enabled() || !strings.Contains(chatOnly.Note(), "token") {
		t.Fatalf("chat-only: enabled=%v note=%q", chatOnly.Enabled(), chatOnly.Note())
	}
	full := NewTelegram("123:abc", "42")
	if !full.Enabled() || full.Note() != "" || full.ChatID() != "42" {
		t.Fatalf("full config: enabled=%v note=%q chat=%q", full.Enabled(), full.Note(), full.ChatID())
	}
}

func TestTelegramSend(t *testing.T) {
	var gotPath, gotChat, gotText string
	var status = http.StatusOK
	var reply = `{"ok":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		var body struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotChat, gotText = body.ChatID, body.Text
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	defer srv.Close()

	tg := NewTelegram("123:secret", "-10042")
	tg.SetBaseURL(srv.URL)
	if err := tg.Send(context.Background(), "Hello from HomeSnitch"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if gotPath != "/bot123:secret/sendMessage" || gotChat != "-10042" || gotText != "Hello from HomeSnitch" {
		t.Fatalf("request path=%q chat=%q text=%q", gotPath, gotChat, gotText)
	}

	// API-level failure surfaces Telegram's description.
	status = http.StatusBadRequest
	reply = `{"ok":false,"description":"chat not found"}`
	err := tg.Send(context.Background(), "again")
	if err == nil || !strings.Contains(err.Error(), "chat not found") || !strings.Contains(err.Error(), "400") {
		t.Fatalf("error = %v, want HTTP 400 chat not found", err)
	}

	// Long messages are truncated to Telegram's 4096 limit.
	status = http.StatusOK
	reply = `{"ok":true}`
	long := strings.Repeat("x", 5000)
	if err := tg.Send(context.Background(), long); err != nil {
		t.Fatalf("long Send: %v", err)
	}
	if len(gotText) != 4096 || !strings.HasSuffix(gotText, "...") {
		t.Fatalf("long message length = %d, suffix = %q", len(gotText), gotText[len(gotText)-3:])
	}
}

func TestFormatAlert(t *testing.T) {
	msg := FormatAlert(model.Alert{Severity: "warning", Title: "Device tried to bypass", PlainMessage: "Laptop sent DNS to 8.8.8.8."})
	if !strings.HasPrefix(msg, "WARNING: Device tried to bypass") || !strings.Contains(msg, "Laptop sent DNS") {
		t.Fatalf("formatted = %q", msg)
	}
}

func TestTelegramRetryAndRateLimit(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Too Many Requests","parameters":{"retry_after":0}}`))
			return
		}
		if attempts == 2 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`upstream`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	tg := NewTelegram("123:secret", "-10042")
	tg.SetBaseURL(srv.URL)
	tg.SetRateLimit(time.Minute)
	if err := tg.SendWithRetry(context.Background(), "retry test", 4); err != nil {
		t.Fatalf("SendWithRetry: %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}

	// EnqueueAlert suppresses duplicate warning alerts within rate-limit window,
	// while critical alerts bypass the deduplication window.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tg.Start(ctx)
	defer tg.Stop()

	a := model.Alert{AlertType: model.AlertExternalDNS, DeviceID: "dev1", Severity: "warning", Title: "Test"}
	if !tg.EnqueueAlert(a) {
		t.Fatal("first warning not queued")
	}
	if tg.EnqueueAlert(a) {
		t.Fatal("duplicate warning within rate limit should be suppressed")
	}
	a.Severity = "critical"
	if !tg.EnqueueAlert(a) {
		t.Fatal("critical alert should bypass rate limit")
	}
}
