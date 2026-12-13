package cfemail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	"go.laravel.com/mail"

	"github.com/kitze/laravel-go-mail-kit"
)

type wirePayload struct {
	From    Sender     `json:"from"`
	HTML    string     `json:"html,omitempty"`
	ReplyTo string     `json:"reply_to,omitempty"`
	Subject string     `json:"subject"`
	Text    string     `json:"text,omitempty"`
	To      Recipients `json:"to"`
}

type cfEnvelope struct {
	Success *bool             `json:"success"`
	Result  *cfEnvelopeResult `json:"result"`
	Errors  []APIErrorDetail  `json:"errors"`
}

type cfEnvelopeResult struct {
	ID        string `json:"id"`
	MessageID string `json:"message_id"`
}

// Client is an HTTP client for the Cloudflare Email Sending REST API
// (POST /client/v4/accounts/{account_id}/email/sending/send).
// It implements mailkit.Mailer directly and exposes Transport() for go.laravel.com/mail.Transport.
type Client struct {
	cfg        Config
	httpClient *http.Client
}

// NewClient constructs a Cloudflare Email Sending Client from cfg.
func NewClient(cfg Config) *Client {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: cfg.EffectiveTimeout(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &Client{
		cfg:        cfg,
		httpClient: hc,
	}
}

// Config returns a copy of the client's Config.
func (c *Client) Config() Config { return c.cfg }

// IsConfigured reports whether both CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_EMAIL_API_TOKEN are set.
func (c *Client) IsConfigured() bool { return c.cfg.IsConfigured() }

// Transport returns a go.laravel.com/mail.Transport backed by c.
func (c *Client) Transport() *Transport { return NewTransport(c) }

// Send implements mailkit.Mailer. Explicitly rejects CC, BCC, Attachments,
// custom Headers, Tags, and multiple Reply-To addresses rather than silently dropping them.
func (c *Client) Send(ctx context.Context, msg mailkit.Message) (mailkit.SendResult, error) {
	if len(msg.CC) > 0 || len(msg.BCC) > 0 {
		return mailkit.SendResult{}, fmt.Errorf("%w: Cloudflare Email Sending does not support cc or bcc recipients", ErrUnsupportedFeature)
	}
	if len(msg.Attachments) > 0 {
		return mailkit.SendResult{}, fmt.Errorf("%w: Cloudflare Email Sending does not support binary email attachments", ErrUnsupportedFeature)
	}
	if len(msg.Headers) > 0 {
		return mailkit.SendResult{}, fmt.Errorf("%w: Cloudflare Email Sending does not support custom headers", ErrUnsupportedFeature)
	}
	if len(msg.Tags) > 0 {
		return mailkit.SendResult{}, fmt.Errorf("%w: Cloudflare Email Sending does not support tags", ErrUnsupportedFeature)
	}
	if len(msg.ReplyTo) > 1 {
		return mailkit.SendResult{}, fmt.Errorf("%w: Cloudflare Email Sending supports at most one reply-to address", ErrUnsupportedFeature)
	}
	if len(msg.To) == 0 {
		return mailkit.SendResult{}, fmt.Errorf("%w: email must have at least one recipient", ErrInvalidRequest)
	}

	validateMsg := msg
	if validateMsg.From.IsZero() {
		if def := c.cfg.DefaultSender(); def != nil {
			validateMsg.From = mailkit.Addr(def.Address, def.Name)
		}
	}
	if !validateMsg.From.IsZero() {
		if err := mailkit.ValidateMessage(validateMsg); err != nil {
			return mailkit.SendResult{}, err
		}
	}

	to := make(Recipients, len(msg.To))
	for i, a := range msg.To {
		to[i] = strings.TrimSpace(a.Email)
	}

	cfMsg := EmailMessage{
		To:      to,
		Subject: msg.Subject,
		HTML:    msg.HTML,
		Text:    msg.Text,
	}
	if !msg.From.IsZero() {
		s := SenderFromAddress(msg.From, c.cfg.DefaultFromName())
		cfMsg.From = &s
	}
	if len(msg.ReplyTo) > 0 {
		cfMsg.ReplyTo = strings.TrimSpace(msg.ReplyTo[0].Email)
	}

	res, err := c.SendEmail(ctx, cfMsg)
	if err != nil {
		return mailkit.SendResult{}, err
	}
	return mailkit.SendResult{
		ID:       res.MessageID,
		Provider: "cloudflare",
		Skipped:  res.IsSkipped(),
		SentAt:   time.Now().UTC(),
	}, nil
}

// SendEmail sends a transactional email through Cloudflare Email Sending.
// When Cloudflare credentials are not configured (!IsConfigured()), logs and
// returns SendResult{Status: StatusSkipped} without making a network request.
func (c *Client) SendEmail(ctx context.Context, msg EmailMessage) (SendResult, error) {
	if !c.cfg.IsConfigured() {
		slog.InfoContext(ctx, "Cloudflare Email Sending not configured; skipping delivery", "subject", msg.Subject)
		return SendResult{Status: StatusSkipped}, nil
	}
	return c.sendConfigured(ctx, msg)
}

// SendStrict sends a transactional email, returning ErrInvalidConfig instead of
// skipping when Cloudflare credentials are missing.
func (c *Client) SendStrict(ctx context.Context, msg EmailMessage) (SendResult, error) {
	return c.sendConfigured(ctx, msg)
}

func (c *Client) sendConfigured(ctx context.Context, msg EmailMessage) (SendResult, error) {
	if msg.To.IsEmptyOrBlank() {
		return SendResult{}, fmt.Errorf("%w: at least one non-empty recipient email is required", ErrInvalidRequest)
	}
	if msg.To.HasControlChars() {
		return SendResult{}, fmt.Errorf("%w: recipient addresses must not contain control characters", ErrInvalidRequest)
	}
	if strings.ContainsFunc(msg.Subject, func(r rune) bool { return unicode.IsControl(r) && r != '\t' }) {
		return SendResult{}, fmt.Errorf("%w: subject must not contain line breaks or control characters", ErrInvalidRequest)
	}

	htmlBody := ""
	if strings.TrimSpace(msg.HTML) != "" {
		htmlBody = msg.HTML
	}
	textBody := ""
	if strings.TrimSpace(msg.Text) != "" {
		textBody = msg.Text
	}
	if htmlBody == "" && textBody == "" {
		return SendResult{}, fmt.Errorf("%w: email must have an HTML or plain-text body", ErrInvalidRequest)
	}

	from, err := resolveSender(msg.From, c.cfg)
	if err != nil {
		return SendResult{}, err
	}

	replyTo := strings.TrimSpace(msg.ReplyTo)
	if replyTo == "" {
		replyTo = c.cfg.DefaultReplyTo()
	}
	if strings.ContainsFunc(replyTo, unicode.IsControl) {
		return SendResult{}, fmt.Errorf("%w: reply_to address must not contain control characters", ErrInvalidRequest)
	}

	endpoint, err := c.cfg.SendEndpoint()
	if err != nil {
		return SendResult{}, err
	}
	token, err := c.cfg.ValidateAPIToken()
	if err != nil {
		return SendResult{}, err
	}

	to := make(Recipients, len(msg.To))
	for i, addr := range msg.To {
		to[i] = strings.TrimSpace(addr)
	}

	payload := wirePayload{
		From:    from,
		HTML:    htmlBody,
		ReplyTo: replyTo,
		Subject: msg.Subject,
		Text:    textBody,
		To:      to,
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return SendResult{}, fmt.Errorf("%w: marshal payload: %w", ErrInvalidRequest, err)
	}
	rawJSON := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))

	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.EffectiveTimeout())
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(rawJSON))
	if err != nil {
		return SendResult{}, fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return SendResult{}, fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	defer resp.Body.Close()

	const maxResponseBody = 4 << 20
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return SendResult{}, fmt.Errorf("%w: read response: %w", ErrHTTP, err)
	}
	if len(respBody) > maxResponseBody {
		return SendResult{}, fmt.Errorf("%w: response body exceeds %d bytes", ErrHTTP, maxResponseBody)
	}

	return parseResponse(resp.StatusCode, respBody)
}

func resolveSender(override *Sender, cfg Config) (Sender, error) {
	var sender Sender
	if override != nil {
		sender = *override
	} else if def := cfg.DefaultSender(); def != nil {
		sender = *def
	} else {
		return Sender{}, fmt.Errorf("%w: sender address is not configured (set MAIL_FROM_ADDRESS / SPONSOR_EMAIL_FROM or pass From)", ErrInvalidConfig)
	}

	sender.Address = strings.TrimSpace(sender.Address)
	if sender.Address == "" || strings.ContainsFunc(sender.Address, unicode.IsControl) {
		return Sender{}, fmt.Errorf("%w: sender address must be non-empty and free of control characters", ErrInvalidRequest)
	}
	sender.Name = strings.TrimSpace(sender.Name)
	if sender.Name == "" {
		sender.Name = cfg.DefaultFromName()
	}
	if strings.ContainsFunc(sender.Name, unicode.IsControl) {
		return Sender{}, fmt.Errorf("%w: sender display name must not contain control characters", ErrInvalidRequest)
	}
	return sender, nil
}

func parseResponse(status int, body []byte) (SendResult, error) {
	var env cfEnvelope
	parsedOK := json.Unmarshal(body, &env) == nil

	if status >= 200 && status < 300 {
		if !parsedOK {
			return SendResult{}, &APIError{
				HTTPStatus: status,
				Message:    "unexpected non-JSON response: " + truncateBody(body, status),
			}
		}
		if env.Success == nil || !*env.Success {
			return SendResult{}, &APIError{
				HTTPStatus: status,
				Message:    formatErrorMessage(env.Errors, body, status),
				Errors:     env.Errors,
			}
		}
		var msgID string
		if env.Result != nil {
			if id := strings.TrimSpace(env.Result.MessageID); id != "" {
				msgID = id
			} else if id := strings.TrimSpace(env.Result.ID); id != "" {
				msgID = id
			}
		}
		return SendResult{Status: StatusSent, MessageID: msgID}, nil
	}

	if parsedOK {
		return SendResult{}, &APIError{
			HTTPStatus: status,
			Message:    formatErrorMessage(env.Errors, body, status),
			Errors:     env.Errors,
		}
	}
	return SendResult{}, &APIError{
		HTTPStatus: status,
		Message:    truncateBody(body, status),
	}
}

func formatErrorMessage(errs []APIErrorDetail, body []byte, status int) string {
	if len(errs) > 0 {
		parts := make([]string, len(errs))
		for i, e := range errs {
			if e.Code != nil {
				parts[i] = fmt.Sprintf("[%d] %s", *e.Code, e.Message)
			} else {
				parts[i] = e.Message
			}
		}
		return strings.Join(parts, "; ")
	}
	return truncateBody(body, status)
}

func truncateBody(body []byte, status int) string {
	const limit = 240
	s := strings.TrimSpace(string(body))
	if s == "" {
		return fmt.Sprintf("HTTP %d", status)
	}
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit]) + "…"
}

// Transport implements go.laravel.com/mail.Transport backed by *Client.
type Transport struct {
	client *Client
}

// NewTransport constructs a go.laravel.com/mail.Transport backed by client.
func NewTransport(client *Client) *Transport {
	return &Transport{client: client}
}

// Client returns the underlying *Client.
func (t *Transport) Client() *Client { return t.client }

// Send delivers a rendered *mail.Email via Cloudflare Email Sending.
func (t *Transport) Send(ctx context.Context, email *mail.Email) error {
	if t == nil || t.client == nil {
		return errors.New("cfemail: Transport has nil Client")
	}
	if email == nil {
		return fmt.Errorf("%w: nil email", ErrInvalidRequest)
	}
	if len(email.CC) > 0 || len(email.BCC) > 0 {
		return fmt.Errorf("%w: Cloudflare Email Sending transport does not support cc or bcc recipients", ErrUnsupportedFeature)
	}
	if len(email.Attachments) > 0 {
		return fmt.Errorf("%w: Cloudflare Email Sending transport does not support binary email attachments", ErrUnsupportedFeature)
	}
	if len(email.Headers) > 0 {
		return fmt.Errorf("%w: Cloudflare Email Sending transport does not support custom headers", ErrUnsupportedFeature)
	}
	if len(email.Tags) > 0 {
		return fmt.Errorf("%w: Cloudflare Email Sending transport does not support tags", ErrUnsupportedFeature)
	}
	if len(email.ReplyTo) > 1 {
		return fmt.Errorf("%w: Cloudflare Email Sending transport supports at most one reply-to address", ErrUnsupportedFeature)
	}
	if len(email.To) == 0 {
		return fmt.Errorf("%w: email must have at least one recipient", ErrInvalidRequest)
	}

	to := make(Recipients, len(email.To))
	for i, a := range email.To {
		to[i] = strings.TrimSpace(a.Email)
	}

	htmlBody := ""
	if strings.TrimSpace(email.HTML) != "" {
		htmlBody = email.HTML
	}
	textBody := ""
	if strings.TrimSpace(email.Text) != "" {
		textBody = email.Text
	}
	if htmlBody == "" && textBody == "" {
		return fmt.Errorf("%w: email must have an HTML or plain-text body for Cloudflare Email Sending", ErrInvalidRequest)
	}

	var from *Sender
	if strings.TrimSpace(email.From.Email) != "" || strings.TrimSpace(email.From.Name) != "" {
		s := SenderFromLaravelAddress(email.From, t.client.cfg.DefaultFromName())
		from = &s
	}
	var replyTo string
	if len(email.ReplyTo) > 0 {
		replyTo = strings.TrimSpace(email.ReplyTo[0].Email)
	}

	_, err := t.client.SendStrict(ctx, EmailMessage{
		To:      to,
		Subject: email.Subject,
		HTML:    htmlBody,
		Text:    textBody,
		From:    from,
		ReplyTo: replyTo,
	})
	return err
}

var (
	_ mailkit.Mailer = (*Client)(nil)
	_ mail.Transport = (*Transport)(nil)
)
