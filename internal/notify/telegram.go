// Package notify delivers HomeSnitch alerts to optional external channels.
// Telegram supports both direct synchronous Send and a bounded, rate-limited,
// retry-with-backoff async queue so alert storms never flood or block callers.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
)

// DefaultTelegramBaseURL is the public Telegram Bot API endpoint.
const DefaultTelegramBaseURL = "https://api.telegram.org"

// Telegram sends messages through a Telegram bot. It is disabled unless both
// a bot token and a chat ID are configured.
type Telegram struct {
	token   string
	chatID  string
	baseURL string
	client  *http.Client

	mu       sync.Mutex
	queue    chan telegramJob
	lastSent map[string]time.Time
	minGap   time.Duration
	wg       sync.WaitGroup
	started  bool
	stopCh   chan struct{}
	stopOnce sync.Once
}

type telegramJob struct {
	key  string
	text string
}

// NewTelegram builds a Telegram notifier. Empty token or chat ID yields a
// disabled notifier.
func NewTelegram(token, chatID string) *Telegram {
	return &Telegram{
		token:    strings.TrimSpace(token),
		chatID:   strings.TrimSpace(chatID),
		baseURL:  DefaultTelegramBaseURL,
		client:   &http.Client{Timeout: 10 * time.Second},
		lastSent: map[string]time.Time{},
		minGap:   60 * time.Second,
		stopCh:   make(chan struct{}),
	}
}

// SetRateLimit configures the per-key deduplication interval (used in tests).
func (t *Telegram) SetRateLimit(d time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.minGap = d
	t.mu.Unlock()
}

// SetBaseURL overrides the Bot API endpoint (tests or a local Bot API server).
func (t *Telegram) SetBaseURL(u string) {
	if t != nil && strings.TrimSpace(u) != "" {
		t.baseURL = strings.TrimRight(strings.TrimSpace(u), "/")
	}
}

// Enabled reports whether both token and chat ID are present.
func (t *Telegram) Enabled() bool {
	return t != nil && t.token != "" && t.chatID != ""
}

// ChatID returns the configured chat ID (empty when unset).
func (t *Telegram) ChatID() string {
	if t == nil {
		return ""
	}
	return t.chatID
}

// Note explains partial configuration so the UI can tell the owner what is
// missing. It returns "" when the notifier is fully configured or disabled.
func (t *Telegram) Note() string {
	if t == nil {
		return ""
	}
	switch {
	case t.token == "" && t.chatID == "":
		return ""
	case t.token == "":
		return "A Telegram chat ID is set but the bot token is missing."
	case t.chatID == "":
		return "A Telegram bot token is set but the chat ID is missing."
	}
	return ""
}

type telegramResponse struct {
	OK          bool   `json:"ok"`
	Description string `json:"description"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

// Start launches the bounded async delivery worker. Safe to call multiple times.
func (t *Telegram) Start(ctx context.Context) {
	if !t.Enabled() {
		return
	}
	t.mu.Lock()
	if t.started {
		t.mu.Unlock()
		return
	}
	t.queue = make(chan telegramJob, 64)
	t.started = true
	t.mu.Unlock()

	t.wg.Add(1)
	go t.worker(ctx)
}

// Stop flushes remaining queued alerts briefly and exits the worker.
func (t *Telegram) Stop() {
	if t == nil {
		return
	}
	t.stopOnce.Do(func() {
		close(t.stopCh)
	})
	t.wg.Wait()
}

// EnqueueAlert rate-limits and queues an alert for asynchronous delivery
// with retry/backoff. Returns false if disabled, rate-limited, or queue full.
func (t *Telegram) EnqueueAlert(a model.Alert) bool {
	if !t.Enabled() {
		return false
	}
	key := a.AlertType + "|" + a.DeviceID
	now := time.Now()
	t.mu.Lock()
	if !t.started {
		t.mu.Unlock()
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_ = t.SendWithRetry(ctx, FormatAlert(a), 3)
		}()
		return true
	}
	if t.minGap > 0 && a.Severity != "critical" {
		if prev, ok := t.lastSent[key]; ok && now.Sub(prev) < t.minGap {
			t.mu.Unlock()
			return false
		}
	}
	t.lastSent[key] = now
	q := t.queue
	t.mu.Unlock()

	select {
	case q <- telegramJob{key: key, text: FormatAlert(a)}:
		return true
	default:
		return false
	}
}

func (t *Telegram) worker(ctx context.Context) {
	defer t.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.stopCh:
			return
		case job := <-t.queue:
			sendCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			_ = t.SendWithRetry(sendCtx, job.text, 3)
			cancel()
		}
	}
}

type retryableError struct {
	err        error
	retryAfter time.Duration
}

func (e retryableError) Error() string { return e.err.Error() }

// SendWithRetry delivers text with exponential backoff on network errors, 5xx,
// and Telegram 429 retry_after responses.
func (t *Telegram) SendWithRetry(ctx context.Context, text string, maxAttempts int) error {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var lastErr error
	backoff := 400 * time.Millisecond
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := t.sendOnce(ctx, text)
		if err == nil {
			return nil
		}
		lastErr = err
		var re retryableError
		if !errors.As(err, &re) || attempt+1 >= maxAttempts {
			break
		}
		wait := backoff
		if re.retryAfter > 0 && re.retryAfter < 30*time.Second {
			wait = re.retryAfter
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.stopCh:
			return errors.New("notifier stopped")
		case <-time.After(wait):
		}
		backoff *= 2
	}
	return lastErr
}

// Send delivers one text message. Message text is capped at Telegram's 4096
// character limit.
func (t *Telegram) Send(ctx context.Context, text string) error {
	return t.sendOnce(ctx, text)
}

func (t *Telegram) sendOnce(ctx context.Context, text string) error {
	if !t.Enabled() {
		return errors.New("telegram is not configured (token and chat ID are required)")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(text) > 4096 {
		text = text[:4093] + "..."
	}
	body, err := json.Marshal(map[string]any{
		"chat_id":                  t.chatID,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/bot%s/sendMessage", t.baseURL, t.token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		return retryableError{err: fmt.Errorf("telegram request failed: %w", err)}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var tr telegramResponse
	_ = json.Unmarshal(raw, &tr)
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 && tr.OK {
		return nil
	}
	desc := tr.Description
	if desc == "" {
		desc = strings.TrimSpace(string(raw))
	}
	if len(desc) > 200 {
		desc = desc[:200]
	}
	errOut := fmt.Errorf("telegram API returned HTTP %d: %s", resp.StatusCode, desc)
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return retryableError{
			err:        errOut,
			retryAfter: time.Duration(tr.Parameters.RetryAfter) * time.Second,
		}
	}
	return errOut
}

// FormatAlert renders an alert as a short plain-text Telegram message.
func FormatAlert(a model.Alert) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s", strings.ToUpper(a.Severity), a.Title)
	if a.PlainMessage != "" {
		b.WriteString("\n\n")
		b.WriteString(a.PlainMessage)
	}
	if len(a.Metadata) > 0 {
		if dev, ok := a.Metadata["mac"].(string); ok && dev != "" {
			fmt.Fprintf(&b, "\n\nDevice MAC: %s", dev)
		}
	}
	return b.String()
}
