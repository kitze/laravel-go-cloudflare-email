package cfemail_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/mail"

	"github.com/kitze/laravel-go-cloudflare-email"
	"github.com/kitze/laravel-go-mail-kit"
)

const testAccountID = "0123456789abcdef0123456789abcdef"

func TestConfigEnvFallbacksValidationAndRedaction(t *testing.T) {
	t.Parallel()

	env := config.NewEnv(map[string]string{
		"CLOUDFLARE_ACCOUNT_ID":      testAccountID,
		"CLOUDFLARE_EMAIL_API_TOKEN": "cf_super_secret",
		"SPONSOR_EMAIL_FROM":         "hi@kitze.io",
		"SPONSOR_EMAIL_FROM_NAME":    "Kitze",
		"SPONSOR_REPLY_TO":           "reply@kitze.io",
	})
	cfg := cfemail.ConfigFromEnv(env)
	if !cfg.IsConfigured() {
		t.Fatal("expected IsConfigured() == true")
	}
	if cfg.FromAddress != "hi@kitze.io" || cfg.FromName != "Kitze" || cfg.ReplyTo != "reply@kitze.io" {
		t.Fatalf("unexpected fallback fields: %+v", cfg)
	}
	wantEndpoint := "https://api.cloudflare.com/client/v4/accounts/" + testAccountID + "/email/sending/send"
	if got, err := cfg.SendEndpoint(); err != nil || got != wantEndpoint {
		t.Fatalf("SendEndpoint() = (%q, %v), want %q", got, err, wantEndpoint)
	}

	if dbg := cfg.String(); strings.Contains(dbg, "cf_super_secret") || !strings.Contains(dbg, "[REDACTED]") {
		t.Fatalf("token leaked in Config.String(): %s", dbg)
	}

	// Origin-only override appends /client/v4 automatically.
	originCfg := cfg
	originCfg.APIBaseURL = "https://api.cloudflare.com/"
	if got, err := originCfg.SendEndpoint(); err != nil || got != wantEndpoint {
		t.Fatalf("origin SendEndpoint() = (%q, %v), want %q", got, err, wantEndpoint)
	}

	// Insecure HTTP rejected unless loopback + opt-in.
	originCfg.APIBaseURL = "http://evil.example.com"
	if _, err := originCfg.SendEndpoint(); err == nil {
		t.Fatal("expected error for non-loopback http URL")
	}
	originCfg.APIBaseURL = "http://127.0.0.1:8787"
	if _, err := originCfg.SendEndpoint(); err == nil {
		t.Fatal("expected error for loopback http URL without opt-in")
	}
	originCfg.AllowInsecureAPIURL = true
	if got, err := originCfg.SendEndpoint(); err != nil || got != "http://127.0.0.1:8787/client/v4/accounts/"+testAccountID+"/email/sending/send" {
		t.Fatalf("unexpected loopback endpoint: (%q, %v)", got, err)
	}

	// Embedded credentials and path traversal in AccountID rejected.
	originCfg.APIBaseURL = "https://user:pass@api.cloudflare.com/client/v4"
	if _, err := originCfg.SendEndpoint(); err == nil {
		t.Fatal("expected error for embedded credentials")
	}
	badAcct := cfemail.DefaultConfig("../evil", "tok")
	if _, err := badAcct.SendEndpoint(); err == nil {
		t.Fatal("expected error for traversal account_id")
	}

	if got := cfemail.ParseSender("Kitze <hi@kitze.io>"); got != cfemail.NewSender("hi@kitze.io", "Kitze") {
		t.Fatalf("unexpected ParseSender: %+v", got)
	}
}

func TestWirePayloadParityLaravelTransportAndErrors(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var requests []struct {
		path string
		auth string
		ct   string
		body string
	}
	nextStatus := http.StatusOK
	nextResp := map[string]any{"success": true, "result": map[string]any{"id": "cf_msg_123"}}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)

		mu.Lock()
		requests = append(requests, struct {
			path string
			auth string
			ct   string
			body string
		}{
			path: r.URL.Path,
			auth: r.Header.Get("Authorization"),
			ct:   r.Header.Get("Content-Type"),
			body: buf.String(),
		})
		status := nextStatus
		resp := nextResp
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)

	env := config.NewEnv(map[string]string{
		"APP_ENV":                    string(config.Testing),
		"APP_KEY":                    "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"APP_NAME":                   "Kitze",
		"CACHE_STORE":                "memory",
		"SESSION_DRIVER":             "memory",
		"MAIL_MAILER":                "cloudflare",
		"MAIL_FROM_ADDRESS":          "hi@kitze.io",
		"MAIL_FROM_NAME":             "Kitze",
		"SPONSOR_REPLY_TO":           "hi@kitze.io",
		"CLOUDFLARE_ACCOUNT_ID":      testAccountID,
		"CLOUDFLARE_EMAIL_API_TOKEN": "cf_test_token_123",
		"CLOUDFLARE_API_BASE_URL":    srv.URL,
		"CLOUDFLARE_EMAIL_ALLOW_INSECURE_API_URL": "true",
	})
	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{cfemail.New()},
	})
	if err != nil {
		t.Fatalf("laravel.New failed: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())
	client := cfemail.From(ctx)

	// 1. Direct SendEmail matches exact Cloudflare wire JSON byte-for-byte.
	res, err := client.SendEmail(ctx, cfemail.EmailMessage{
		To:      cfemail.Recipients{"Ada@Acme.dev"},
		Subject: "Sign in to your kitze.io sponsor panel",
		HTML:    "<p>Hello</p>",
		Text:    "Hello",
	})
	if err != nil || !res.IsSent() || res.MessageID != "cf_msg_123" {
		t.Fatalf("SendEmail unexpected result: %+v, err=%v", res, err)
	}

	mu.Lock()
	firstReq := requests[0]
	mu.Unlock()
	wantPath := "/client/v4/accounts/" + testAccountID + "/email/sending/send"
	if firstReq.path != wantPath || firstReq.auth != "Bearer cf_test_token_123" || firstReq.ct != "application/json" {
		t.Fatalf("unexpected request headers/path: %+v", firstReq)
	}
	wantJSON := `{"from":{"address":"hi@kitze.io","name":"Kitze"},"html":"<p>Hello</p>","reply_to":"hi@kitze.io","subject":"Sign in to your kitze.io sponsor panel","text":"Hello","to":"Ada@Acme.dev"}`
	if firstReq.body != wantJSON {
		t.Fatalf("wire JSON mismatch:\ngot:  %s\nwant: %s", firstReq.body, wantJSON)
	}

	// 2. Multi-recipient Laravel mail.Transport serializes `to` as an array and honors reply_to.
	err = mail.To(mail.Addr("one@acme.dev"), mail.Addr("two@acme.dev")).Send(ctx, mail.Message{
		Subject: "Multi",
		Text:    "Plain body",
		ReplyTo: []mail.Address{mail.Addr("support@kitze.io")},
	})
	if err != nil {
		t.Fatalf("multi-recipient mail.Send failed: %v", err)
	}
	mu.Lock()
	secondReq := requests[1]
	mu.Unlock()
	var secondBody map[string]any
	if err := json.Unmarshal([]byte(secondReq.body), &secondBody); err != nil {
		t.Fatalf("decode second body: %v", err)
	}
	if _, isArr := secondBody["to"].([]any); !isArr {
		t.Fatalf("expected JSON array for multi-recipient `to`, got %#v", secondBody["to"])
	}
	if secondBody["reply_to"] != "support@kitze.io" {
		t.Fatalf("expected reply_to=support@kitze.io, got %#v", secondBody["reply_to"])
	}

	// 3. CC and attachments fail explicitly instead of silently dropping.
	err = mail.To(mail.Addr("ada@acme.dev")).CC(mail.Addr("cc@acme.dev")).Send(ctx, mail.Message{
		Subject: "With CC",
		Text:    "hi",
	})
	if !errors.Is(err, cfemail.ErrUnsupportedFeature) {
		t.Fatalf("expected ErrUnsupportedFeature for CC, got %v", err)
	}
	err = mail.To(mail.Addr("ada@acme.dev")).Send(ctx, mail.Message{
		Subject:     "With Att",
		Text:        "hi",
		Attachments: []mail.Attachment{mail.AttachData([]byte("x"), "a.txt")},
	})
	if !errors.Is(err, cfemail.ErrUnsupportedFeature) {
		t.Fatalf("expected ErrUnsupportedFeature for attachment, got %v", err)
	}

	// 4. Direct mailkit.Mailer usage.
	mkRes, err := client.Send(ctx, mailkit.Message{
		From:    mailkit.Addr("hi@kitze.io", "Kitze"),
		To:      []mailkit.Address{mailkit.Addr("ada@acme.dev")},
		Subject: "Via mailkit",
		Text:    "Hello",
	})
	if err != nil || mkRes.Provider != "cloudflare" || mkRes.ID != "cf_msg_123" || mkRes.Skipped {
		t.Fatalf("unexpected mailkit Send result: %+v, err=%v", mkRes, err)
	}

	// 5. Cloudflare v4 error array surfaced cleanly with Permanent() flag.
	mu.Lock()
	nextStatus = http.StatusForbidden
	nextResp = map[string]any{
		"success": false,
		"errors":  []map[string]any{{"code": 10000, "message": "Authentication error"}},
	}
	mu.Unlock()

	_, err = client.SendEmail(ctx, cfemail.EmailMessage{
		To:      cfemail.Recipients{"ada@acme.dev"},
		Subject: "Fail",
		Text:    "hi",
	})
	var apiErr *cfemail.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 403 || !strings.Contains(apiErr.Message, "[10000] Authentication error") || !apiErr.Permanent() {
		t.Fatalf("unexpected APIError: %#v (err=%v)", apiErr, err)
	}
}

func TestUnconfiguredSkipsWithoutHTTPAndStrictFails(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	cfg := cfemail.DefaultConfig("", "")
	cfg.APIBaseURL = srv.URL
	cfg.AllowInsecureAPIURL = true
	cfg.FromAddress = "hi@kitze.io"
	client := cfemail.NewClient(cfg)

	msg := cfemail.EmailMessage{
		To:      cfemail.Recipients{"ada@acme.dev"},
		Subject: "No creds",
		Text:    "hi",
	}

	res, err := client.SendEmail(context.Background(), msg)
	if err != nil || !res.IsSkipped() {
		t.Fatalf("expected skipped result, got (%+v, %v)", res, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls when unconfigured, got %d", hits.Load())
	}

	if _, err := client.SendStrict(context.Background(), msg); !errors.Is(err, cfemail.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig from SendStrict, got %v", err)
	}

	// Laravel Transport.Send must NOT swallow missing credentials as nil (silent drop).
	err = client.Transport().Send(context.Background(), &mail.Email{
		From:    mail.Addr("hi@kitze.io"),
		To:      []mail.Address{mail.Addr("ada@acme.dev")},
		Subject: "No creds via transport",
		Text:    "hi",
	})
	if !errors.Is(err, cfemail.ErrInvalidConfig) {
		t.Fatalf("Transport.Send unconfigured err=%v, want ErrInvalidConfig", err)
	}
}

func TestMalformedResponsesSubjectCRLFAndUnsupportedFeatures(t *testing.T) {
	t.Parallel()

	var respBody atomic.Value
	respBody.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(respBody.Load().(string)))
	}))
	t.Cleanup(srv.Close)

	cfg := cfemail.DefaultConfig(testAccountID, "cf_tok")
	cfg.APIBaseURL = srv.URL
	cfg.AllowInsecureAPIURL = true
	cfg.FromAddress = "hi@kitze.io"
	client := cfemail.NewClient(cfg)

	validMsg := cfemail.EmailMessage{
		To:      cfemail.Recipients{"ada@acme.dev"},
		Subject: "Hi",
		Text:    "Hello",
	}

	// 1. HTTP 200 with non-JSON HTML, missing success, or string-code success:false must return ErrAPI.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"html-200", "<html>OK</html>"},
		{"missing-success", `{"result":{"id":"x"}}`},
		{"string-error-code", `{"success":false,"errors":[{"code":"10000","message":"Rejected"}]}`},
	} {
		respBody.Store(tc.body)
		if _, err := client.SendStrict(context.Background(), validMsg); !errors.Is(err, cfemail.ErrAPI) {
			t.Fatalf("%s: expected ErrAPI, got %v", tc.name, err)
		}
	}

	// 2. Subject CRLF rejected in SendStrict and mailkit Client.Send.
	badSubj := validMsg
	badSubj.Subject = "Hello\r\nBcc: evil@attacker.example"
	if _, err := client.SendStrict(context.Background(), badSubj); !errors.Is(err, cfemail.ErrInvalidRequest) {
		t.Fatalf("SendStrict CRLF subject err=%v, want ErrInvalidRequest", err)
	}
	if _, err := client.Send(context.Background(), mailkit.Message{
		From:    mailkit.Addr("hi@kitze.io"),
		To:      []mailkit.Address{mailkit.Addr("ada@acme.dev")},
		Subject: "Hello\r\nBcc: evil@attacker.example",
		Text:    "Body",
	}); !errors.Is(err, mailkit.ErrInvalidMessage) {
		t.Fatalf("Client.Send CRLF subject err=%v, want mailkit.ErrInvalidMessage", err)
	}

	// 3. Multiple ReplyTo, custom Headers, and Tags fail loudly with ErrUnsupportedFeature in both adapters.
	if _, err := client.Send(context.Background(), mailkit.Message{
		From:    mailkit.Addr("hi@kitze.io"),
		To:      []mailkit.Address{mailkit.Addr("ada@acme.dev")},
		ReplyTo: []mailkit.Address{mailkit.Addr("a@acme.dev"), mailkit.Addr("b@acme.dev")},
		Subject: "Multi ReplyTo",
		Text:    "Body",
	}); !errors.Is(err, cfemail.ErrUnsupportedFeature) {
		t.Fatalf("Client.Send multi ReplyTo err=%v, want ErrUnsupportedFeature", err)
	}
	if _, err := client.Send(context.Background(), mailkit.Message{
		From:    mailkit.Addr("hi@kitze.io"),
		To:      []mailkit.Address{mailkit.Addr("ada@acme.dev")},
		Headers: map[string]string{"In-Reply-To": "<1@acme.dev>"},
		Subject: "With Headers",
		Text:    "Body",
	}); !errors.Is(err, cfemail.ErrUnsupportedFeature) {
		t.Fatalf("Client.Send Headers err=%v, want ErrUnsupportedFeature", err)
	}
	if err := client.Transport().Send(context.Background(), &mail.Email{
		From:    mail.Addr("hi@kitze.io"),
		To:      []mail.Address{mail.Addr("ada@acme.dev")},
		ReplyTo: []mail.Address{mail.Addr("a@acme.dev"), mail.Addr("b@acme.dev")},
		Subject: "Multi ReplyTo",
		Text:    "Body",
	}); !errors.Is(err, cfemail.ErrUnsupportedFeature) {
		t.Fatalf("Transport.Send multi ReplyTo err=%v, want ErrUnsupportedFeature", err)
	}
	if err := client.Transport().Send(context.Background(), &mail.Email{
		From:    mail.Addr("hi@kitze.io"),
		To:      []mail.Address{mail.Addr("ada@acme.dev")},
		Headers: map[string]string{"List-Unsubscribe": "<https://acme.dev/unsub>"},
		Subject: "With Headers",
		Text:    "Body",
	}); !errors.Is(err, cfemail.ErrUnsupportedFeature) {
		t.Fatalf("Transport.Send Headers err=%v, want ErrUnsupportedFeature", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCustomHTTPClientEnforcesConfiguredTimeoutAndPreservesErrorChain(t *testing.T) {
	t.Parallel()

	var seenDeadline time.Time
	var hadDeadline bool

	cfg := cfemail.DefaultConfig(testAccountID, "cf_tok")
	cfg.FromAddress = "hi@kitze.io"
	cfg.Timeout = 1 * time.Second
	cfg.HTTPClient = &http.Client{
		Timeout: 0,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenDeadline, hadDeadline = r.Context().Deadline()
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       http.NoBody,
				Header:     make(http.Header),
			}, nil
		}),
	}
	client := cfemail.NewClient(cfg)

	msg := cfemail.EmailMessage{
		To:      cfemail.Recipients{"ada@acme.dev"},
		Subject: "Hi",
		Text:    "Hello",
	}

	// Long parent deadline must be tightened to EffectiveTimeout (1s).
	longCtx, cancelLong := context.WithTimeout(context.Background(), time.Minute)
	defer cancelLong()
	start := time.Now()
	_, _ = client.SendStrict(longCtx, msg)
	if !hadDeadline {
		t.Fatal("expected request context to have deadline")
	}
	remaining := seenDeadline.Sub(start)
	if remaining <= 0 || remaining > 2*time.Second {
		t.Fatalf("expected deadline ~1s from start, got %v", remaining)
	}

	// Shorter parent deadline remains effective.
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelShort()
	start = time.Now()
	_, _ = client.SendStrict(shortCtx, msg)
	remaining = seenDeadline.Sub(start)
	if remaining <= 0 || remaining > 300*time.Millisecond {
		t.Fatalf("expected shorter parent deadline (~150ms), got %v", remaining)
	}

	// Canceled context preserves both ErrHTTP and context.Canceled.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.SendStrict(canceledCtx, msg)
	if !errors.Is(err, cfemail.ErrHTTP) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected ErrHTTP + context.Canceled, got %v", err)
	}

	// Expired deadline preserves both ErrHTTP and context.DeadlineExceeded.
	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	_, err = client.SendStrict(expiredCtx, msg)
	if !errors.Is(err, cfemail.ErrHTTP) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected ErrHTTP + context.DeadlineExceeded, got %v", err)
	}
}

func TestTransportEmptyFromFallsBackToDefaultAndTrimsDirectRecipients(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		mu.Lock()
		bodies = append(bodies, buf.String())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"ok"}}`))
	}))
	t.Cleanup(srv.Close)

	cfg := cfemail.DefaultConfig(testAccountID, "cf_tok")
	cfg.APIBaseURL = srv.URL
	cfg.AllowInsecureAPIURL = true
	cfg.FromAddress = "default@kitze.io"
	cfg.FromName = "Kitze Default"
	client := cfemail.NewClient(cfg)

	// 1. Transport.Send with empty From falls back to default sender.
	if err := client.Transport().Send(context.Background(), &mail.Email{
		To:      []mail.Address{mail.Addr("ada@acme.dev")},
		Subject: "Default From",
		Text:    "Hello",
	}); err != nil {
		t.Fatalf("Transport.Send with empty From failed: %v", err)
	}

	// 2. Transport.Send with explicit From overrides default.
	if err := client.Transport().Send(context.Background(), &mail.Email{
		From:    mail.Addr("custom@kitze.io", "Custom"),
		To:      []mail.Address{mail.Addr("ada@acme.dev")},
		Subject: "Custom From",
		Text:    "Hello",
	}); err != nil {
		t.Fatalf("Transport.Send with explicit From failed: %v", err)
	}

	// 3. Direct SendStrict trims recipient whitespace without mutating caller slice.
	origTo := cfemail.Recipients{"  alice@example.com  ", " bob@example.com "}
	if _, err := client.SendStrict(context.Background(), cfemail.EmailMessage{
		To:      origTo,
		Subject: "Trimmed",
		Text:    "Hello",
	}); err != nil {
		t.Fatalf("SendStrict with padded recipients failed: %v", err)
	}
	if origTo[0] != "  alice@example.com  " || origTo[1] != " bob@example.com " {
		t.Fatalf("caller slice was mutated: %#v", origTo)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(bodies))
	}
	if !strings.Contains(bodies[0], `"from":{"address":"default@kitze.io","name":"Kitze Default"}`) {
		t.Fatalf("expected default sender in body[0], got %s", bodies[0])
	}
	if !strings.Contains(bodies[1], `"from":{"address":"custom@kitze.io","name":"Custom"}`) {
		t.Fatalf("expected custom sender in body[1], got %s", bodies[1])
	}
	if !strings.Contains(bodies[2], `"to":["alice@example.com","bob@example.com"]`) {
		t.Fatalf("expected trimmed recipients in body[2], got %s", bodies[2])
	}
}

func TestConfigRejectsForceQueryAndTypesUnmarshalCorrectly(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"https://api.cloudflare.com?",
		"https://api.cloudflare.com/client/v4?",
	} {
		cfg := cfemail.DefaultConfig(testAccountID, "tok")
		cfg.APIBaseURL = raw
		if _, err := cfg.SendEndpoint(); !errors.Is(err, cfemail.ErrInvalidConfig) {
			t.Fatalf("SendEndpoint(%q) err=%v, want ErrInvalidConfig", raw, err)
		}
	}

	// APIErrorDetail code parsing.
	for _, tc := range []struct {
		name     string
		raw      string
		wantCode *int64
		wantMsg  string
	}{
		{"int", `{"code":10000,"message":"m1"}`, ptrInt64(10000), "m1"},
		{"string-int", `{"code":"10000","message":"m2"}`, ptrInt64(10000), "m2"},
		{"padded-string-int", `{"code":" 42 ","message":"m3"}`, ptrInt64(42), "m3"},
		{"mixed-alnum", `{"code":"10000abc","message":"m4"}`, nil, "m4"},
		{"decimal-string", `{"code":"10000.5","message":"m5"}`, nil, "m5"},
		{"overflow", `{"code":"99999999999999999999999","message":"m6"}`, nil, "m6"},
	} {
		var d cfemail.APIErrorDetail
		if err := json.Unmarshal([]byte(tc.raw), &d); err != nil {
			t.Fatalf("%s: unmarshal failed: %v", tc.name, err)
		}
		if d.Message != tc.wantMsg {
			t.Fatalf("%s: message=%q, want %q", tc.name, d.Message, tc.wantMsg)
		}
		if (d.Code == nil) != (tc.wantCode == nil) || (d.Code != nil && *d.Code != *tc.wantCode) {
			t.Fatalf("%s: code=%v, want %v", tc.name, d.Code, tc.wantCode)
		}
	}

	// Recipients JSON round-trip including null.
	var r cfemail.Recipients = cfemail.Recipients{"prior@example.com"}
	if err := json.Unmarshal([]byte("null"), &r); err != nil {
		t.Fatalf("unmarshal null: %v", err)
	}
	if r != nil {
		t.Fatalf("expected nil Recipients for JSON null, got %#v", r)
	}

	if b, err := json.Marshal(cfemail.Recipients(nil)); err != nil || string(b) != "null" {
		t.Fatalf("marshal nil Recipients = (%q, %v)", string(b), err)
	}

	if err := json.Unmarshal([]byte(`[]`), &r); err != nil || len(r) != 0 {
		t.Fatalf("unmarshal []: (%#v, %v)", r, err)
	}
	if err := json.Unmarshal([]byte(`"one@example.com"`), &r); err != nil || len(r) != 1 || r[0] != "one@example.com" {
		t.Fatalf("unmarshal single: (%#v, %v)", r, err)
	}
	if err := json.Unmarshal([]byte(`["a@example.com","b@example.com"]`), &r); err != nil || len(r) != 2 {
		t.Fatalf("unmarshal multi: (%#v, %v)", r, err)
	}
	if err := json.Unmarshal([]byte(`123`), &r); err == nil {
		t.Fatal("expected error for invalid JSON type 123")
	}
}

func ptrInt64(v int64) *int64 { return &v }
