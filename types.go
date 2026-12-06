package cfemail

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"go.laravel.com/mail"

	"github.com/kitze/laravel-go-mail-kit"
)

// Sentinel errors returned by cfemail.
var (
	ErrInvalidConfig      = errors.New("cfemail: invalid configuration")
	ErrInvalidRequest     = errors.New("cfemail: invalid request")
	ErrUnsupportedFeature = errors.New("cfemail: unsupported feature")
	ErrAPI                = errors.New("cfemail: API error")
	ErrHTTP               = errors.New("cfemail: HTTP request failed")
)

// APIErrorDetail represents one entry in Cloudflare's standard v4 `errors` array.
type APIErrorDetail struct {
	Code    *int64 `json:"code,omitempty"`
	Message string `json:"message"`
}

// UnmarshalJSON tolerates both numeric and string Cloudflare error codes so
// unexpected code types never prevent decoding an error envelope.
func (d *APIErrorDetail) UnmarshalJSON(data []byte) error {
	var raw struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	d.Message = raw.Message
	d.Code = nil
	if len(raw.Code) > 0 && string(raw.Code) != "null" {
		var n int64
		if err := json.Unmarshal(raw.Code, &n); err == nil {
			d.Code = &n
		} else {
			var s string
			if err := json.Unmarshal(raw.Code, &s); err == nil {
				if parsed, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n); err == nil && parsed == 1 {
					d.Code = &n
				}
			}
		}
	}
	return nil
}

// APIError represents an error returned by the Cloudflare Email Sending API.
type APIError struct {
	HTTPStatus int              `json:"statusCode"`
	Message    string           `json:"message"`
	Errors     []APIErrorDetail `json:"errors,omitempty"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("cfemail: Email Sending failed with status %d: %s", e.HTTPStatus, e.Message)
}

func (e *APIError) Unwrap() error { return ErrAPI }

// StatusCode returns the HTTP status code for Laravel web error rendering.
func (e *APIError) StatusCode() int { return http.StatusBadGateway }

// Permanent reports whether retrying cannot succeed (4xx except 408, 409, 429).
func (e *APIError) Permanent() bool {
	return e.HTTPStatus >= 400 && e.HTTPStatus < 500 &&
		e.HTTPStatus != http.StatusRequestTimeout &&
		e.HTTPStatus != http.StatusConflict &&
		e.HTTPStatus != http.StatusTooManyRequests
}

// Sender represents the Cloudflare Email Sending `from` object (`{"address":"...","name":"..."}`).
type Sender struct {
	Address string `json:"address"`
	Name    string `json:"name,omitempty"`
}

// NewSender creates a Sender with address and optional display name.
func NewSender(address string, name ...string) Sender {
	var n string
	if len(name) > 0 {
		n = strings.TrimSpace(name[0])
	}
	return Sender{
		Address: strings.TrimSpace(address),
		Name:    n,
	}
}

// ParseSender parses a bare email or RFC 5322 display-name string into Sender.
func ParseSender(raw string) Sender {
	addr := mailkit.ParseAddress(raw)
	return Sender{Address: addr.Email, Name: addr.Name}
}

// SenderFromAddress builds a Sender from a mailkit.Address, falling back to defaultName.
func SenderFromAddress(addr mailkit.Address, defaultName string) Sender {
	name := strings.TrimSpace(addr.Name)
	if name == "" {
		name = strings.TrimSpace(defaultName)
	}
	return Sender{
		Address: strings.TrimSpace(addr.Email),
		Name:    name,
	}
}

// SenderFromLaravelAddress builds a Sender from a go.laravel.com/mail.Address,
// falling back to defaultName when the address has no display name.
func SenderFromLaravelAddress(addr mail.Address, defaultName string) Sender {
	name := strings.TrimSpace(addr.Name)
	if name == "" {
		name = strings.TrimSpace(defaultName)
	}
	return Sender{
		Address: strings.TrimSpace(addr.Email),
		Name:    name,
	}
}

// Recipients serializes as a single JSON string when len == 1 (`"ada@acme.dev"`)
// and as a JSON string array when len != 1 (`["a@acme.dev","b@acme.dev"]`),
// matching the Cloudflare Email Sending REST payload.
type Recipients []string

// MarshalJSON encodes a single recipient as a string or multiple as an array.
func (r Recipients) MarshalJSON() ([]byte, error) {
	if len(r) == 1 {
		return json.Marshal(r[0])
	}
	return json.Marshal([]string(r))
}

// UnmarshalJSON decodes either a JSON string or a JSON string array.
func (r *Recipients) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*r = Recipients{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	*r = Recipients(list)
	return nil
}

// IsEmptyOrBlank reports whether there are no recipients or any recipient is blank.
func (r Recipients) IsEmptyOrBlank() bool {
	if len(r) == 0 {
		return true
	}
	for _, addr := range r {
		if strings.TrimSpace(addr) == "" {
			return true
		}
	}
	return false
}

// HasControlChars reports whether any recipient contains control characters.
func (r Recipients) HasControlChars() bool {
	for _, addr := range r {
		if strings.ContainsFunc(addr, unicode.IsControl) {
			return true
		}
	}
	return false
}

// EmailMessage is a transactional email request sent via Client.SendEmail / SendStrict.
type EmailMessage struct {
	To      Recipients
	Subject string
	HTML    string
	Text    string
	From    *Sender
	ReplyTo string
}

// SendStatus indicates whether Cloudflare Email Sending delivered or skipped the email.
type SendStatus string

const (
	StatusSent    SendStatus = "sent"
	StatusSkipped SendStatus = "skipped"
)

// SendResult is returned by Client.SendEmail and Client.SendStrict.
type SendResult struct {
	Status    SendStatus `json:"status"`
	MessageID string     `json:"messageId,omitempty"`
}

// IsSent reports whether the email was delivered to Cloudflare.
func (r SendResult) IsSent() bool { return r.Status == StatusSent }

// IsSkipped reports whether delivery was skipped because credentials are not configured.
func (r SendResult) IsSkipped() bool { return r.Status == StatusSkipped }
