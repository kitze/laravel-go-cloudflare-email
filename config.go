// Package cfemail provides a Cloudflare Email Sending REST API client,
// mailkit.Mailer, go.laravel.com/mail.Transport, and Laravel package.
package cfemail

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"go.laravel.com/config"
)

const (
	DefaultAPIBaseURL = "https://api.cloudflare.com/client/v4"
	DefaultTimeout    = 15 * time.Second
	MinTimeout        = 1 * time.Second
	MaxTimeout        = 120 * time.Second
	DefaultMailerName = "cloudflare"
)

// Config holds settings for the Cloudflare Email Sending client and Laravel package.
type Config struct {
	// AccountID is the Cloudflare account ID (CLOUDFLARE_ACCOUNT_ID).
	AccountID string
	// APIToken is the Cloudflare API token (CLOUDFLARE_EMAIL_API_TOKEN), always redacted.
	APIToken string
	// APIBaseURL is the Cloudflare API base URL (CLOUDFLARE_API_BASE_URL).
	// Origin-only overrides (e.g. https://api.cloudflare.com) automatically append /client/v4.
	APIBaseURL string
	// FromAddress is the default sender email (MAIL_FROM_ADDRESS, fallback SPONSOR_EMAIL_FROM).
	FromAddress string
	// FromName is the default sender name (MAIL_FROM_NAME, fallback SPONSOR_EMAIL_FROM_NAME).
	FromName string
	// ReplyTo is the default Reply-To address (SPONSOR_REPLY_TO, fallback MAIL_REPLY_TO).
	ReplyTo string
	// AllowInsecureAPIURL allows http:// ONLY for loopback hosts during dev/tests.
	AllowInsecureAPIURL bool
	// Timeout is the HTTP timeout clamped to 1s..=120s (default 15s).
	Timeout time.Duration
	// MailerName is the mailer name registered with Laravel (default "cloudflare").
	MailerName string
	// HTTPClient optionally overrides the HTTP client used for API requests.
	HTTPClient *http.Client
}

// DefaultConfig returns a Config initialized with accountID, apiToken, and defaults.
func DefaultConfig(accountID, apiToken string) Config {
	return Config{
		AccountID:  accountID,
		APIToken:   apiToken,
		APIBaseURL: DefaultAPIBaseURL,
		Timeout:    DefaultTimeout,
		MailerName: DefaultMailerName,
	}
}

// ConfigFromEnv populates Config from a Laravel *config.Env, including
// SPONSOR_EMAIL_FROM / SPONSOR_EMAIL_FROM_NAME / SPONSOR_REPLY_TO fallbacks.
func ConfigFromEnv(env *config.Env) Config {
	cfg := DefaultConfig("", "")
	if env == nil {
		return cfg
	}

	cfg.AccountID = env.String("CLOUDFLARE_ACCOUNT_ID", "")
	cfg.APIToken = env.String("CLOUDFLARE_EMAIL_API_TOKEN", "")
	cfg.APIBaseURL = env.String("CLOUDFLARE_API_BASE_URL", DefaultAPIBaseURL)

	cfg.FromAddress = firstEnv(env, "MAIL_FROM_ADDRESS", "SPONSOR_EMAIL_FROM")
	cfg.FromName = firstEnv(env, "MAIL_FROM_NAME", "SPONSOR_EMAIL_FROM_NAME")
	cfg.ReplyTo = firstEnv(env, "SPONSOR_REPLY_TO", "MAIL_REPLY_TO")

	cfg.AllowInsecureAPIURL = env.Bool("CLOUDFLARE_EMAIL_ALLOW_INSECURE_API_URL", false)
	cfg.Timeout = time.Duration(env.Int("CLOUDFLARE_EMAIL_TIMEOUT_SECS", int(DefaultTimeout/time.Second))) * time.Second
	cfg.MailerName = env.String("CLOUDFLARE_EMAIL_MAILER_NAME", DefaultMailerName)
	return cfg
}

func firstEnv(env *config.Env, keys ...string) string {
	for _, k := range keys {
		if v, ok := env.Lookup(k); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// String returns a safe debug summary with APIToken and URL credentials redacted.
func (c Config) String() string {
	tok := ""
	if strings.TrimSpace(c.APIToken) != "" {
		tok = "[REDACTED]"
	}
	return fmt.Sprintf("Config{AccountID:%q, APIToken:%q, APIBaseURL:%q, FromAddress:%q, FromName:%q, ReplyTo:%q, AllowInsecureAPIURL:%t, Timeout:%s, MailerName:%q}",
		c.AccountID, tok, sanitizeURLForDebug(c.APIBaseURL), c.FromAddress, c.FromName, c.ReplyTo,
		c.AllowInsecureAPIURL, c.Timeout, c.MailerName)
}

// GoString implements fmt.GoStringer with APIToken redacted.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer with APIToken redacted.
func (c Config) LogValue() slog.Value {
	tok := ""
	if strings.TrimSpace(c.APIToken) != "" {
		tok = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("account_id", c.AccountID),
		slog.String("api_token", tok),
		slog.String("api_base_url", sanitizeURLForDebug(c.APIBaseURL)),
		slog.String("mailer_name", c.MailerName),
	)
}

// IsConfigured reports whether both AccountID and APIToken are non-empty.
func (c Config) IsConfigured() bool {
	return strings.TrimSpace(c.AccountID) != "" && strings.TrimSpace(c.APIToken) != ""
}

// ValidateAccountID returns the trimmed Cloudflare account ID or ErrInvalidConfig.
func (c Config) ValidateAccountID() (string, error) {
	id := strings.TrimSpace(c.AccountID)
	if id == "" {
		return "", fmt.Errorf("%w: CLOUDFLARE_ACCOUNT_ID is not configured", ErrInvalidConfig)
	}
	if len(id) > 128 {
		return "", fmt.Errorf("%w: CLOUDFLARE_ACCOUNT_ID must be at most 128 characters", ErrInvalidConfig)
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return "", fmt.Errorf("%w: CLOUDFLARE_ACCOUNT_ID must contain only ASCII alphanumeric characters, '-' or '_'", ErrInvalidConfig)
		}
	}
	return id, nil
}

// ValidateAPIToken returns the trimmed Cloudflare API token or ErrInvalidConfig.
func (c Config) ValidateAPIToken() (string, error) {
	tok := strings.TrimSpace(c.APIToken)
	if tok == "" {
		return "", fmt.Errorf("%w: CLOUDFLARE_EMAIL_API_TOKEN is not configured", ErrInvalidConfig)
	}
	if strings.ContainsFunc(tok, unicode.IsControl) {
		return "", fmt.Errorf("%w: CLOUDFLARE_EMAIL_API_TOKEN must not contain control characters", ErrInvalidConfig)
	}
	return tok, nil
}

// ValidateAPIBaseURL validates and normalizes APIBaseURL without trailing slash.
func (c Config) ValidateAPIBaseURL() (string, error) {
	raw := strings.TrimSpace(c.APIBaseURL)
	if raw == "" {
		raw = DefaultAPIBaseURL
	}
	if strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return "", fmt.Errorf("%w: CLOUDFLARE_API_BASE_URL must not contain control characters or whitespace", ErrInvalidConfig)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: invalid CLOUDFLARE_API_BASE_URL: %v", ErrInvalidConfig, err)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%w: CLOUDFLARE_API_BASE_URL must not contain embedded credentials", ErrInvalidConfig)
	}
	if parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: CLOUDFLARE_API_BASE_URL must not contain a query string or fragment", ErrInvalidConfig)
	}
	host := parsed.Hostname()
	if host == "" {
		return "", fmt.Errorf("%w: CLOUDFLARE_API_BASE_URL must include a host", ErrInvalidConfig)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !c.AllowInsecureAPIURL || !isLoopbackHost(host) {
			return "", fmt.Errorf("%w: CLOUDFLARE_API_BASE_URL must use https:// (plain http:// is only allowed for loopback hosts when CLOUDFLARE_EMAIL_ALLOW_INSECURE_API_URL=true)", ErrInvalidConfig)
		}
	default:
		return "", fmt.Errorf("%w: CLOUDFLARE_API_BASE_URL scheme %q is not allowed; expected https", ErrInvalidConfig, parsed.Scheme)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

// SendEndpoint builds the full Cloudflare Email Sending URL:
// {base}/accounts/{account_id}/email/sending/send, inserting /client/v4 when
// APIBaseURL does not already end with /client/v4.
func (c Config) SendEndpoint() (string, error) {
	base, err := c.ValidateAPIBaseURL()
	if err != nil {
		return "", err
	}
	acctID, err := c.ValidateAccountID()
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(base, "/client/v4") {
		return base + "/accounts/" + acctID + "/email/sending/send", nil
	}
	return base + "/client/v4/accounts/" + acctID + "/email/sending/send", nil
}

// DefaultSender returns the configured default Sender, or nil if FromAddress is empty.
func (c Config) DefaultSender() *Sender {
	addr := strings.TrimSpace(c.FromAddress)
	if addr == "" {
		return nil
	}
	return &Sender{
		Address: addr,
		Name:    c.DefaultFromName(),
	}
}

// DefaultFromName returns the trimmed default sender display name.
func (c Config) DefaultFromName() string {
	return strings.TrimSpace(c.FromName)
}

// DefaultReplyTo returns the trimmed default Reply-To address.
func (c Config) DefaultReplyTo() string {
	return strings.TrimSpace(c.ReplyTo)
}

// EffectiveTimeout returns Timeout clamped to 1s..=120s.
func (c Config) EffectiveTimeout() time.Duration {
	if c.Timeout <= 0 {
		return DefaultTimeout
	}
	if c.Timeout < MinTimeout {
		return MinTimeout
	}
	if c.Timeout > MaxTimeout {
		return MaxTimeout
	}
	return c.Timeout
}

// NormalizedMailerName returns the validated mailer name (falling back to "cloudflare").
func (c Config) NormalizedMailerName() string {
	trimmed := strings.TrimSpace(c.MailerName)
	if trimmed == "" || len(trimmed) > 64 {
		return DefaultMailerName
	}
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return DefaultMailerName
		}
	}
	return trimmed
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sanitizeURLForDebug(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "[INVALID_URL]"
	}
	if parsed.User != nil {
		parsed.User = url.User("[REDACTED]")
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery = "[REDACTED]"
	}
	parsed.Fragment = ""
	return parsed.String()
}
