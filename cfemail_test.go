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

	var respBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(respBody))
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
		respBody = tc.body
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
