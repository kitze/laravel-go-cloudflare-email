package cfemail

import (
	"context"

	laravel "go.laravel.com"
)

// Package installs Cloudflare Email Sending as a Laravel mailer and registers
// *Client as a service.
type Package struct {
	configure []func(*Config)
	cfg       Config
	client    *Client
}

// New returns a Cloudflare Email Sending laravel.Package for laravel.Options.Packages.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register implements laravel.Package, registering app.Mailer("cloudflare", ...)
// and exposing *Client via cfemail.From(ctx).
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := ConfigFromEnv(app.Env())
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	client := NewClient(cfg)
	p.cfg = cfg
	p.client = client

	app.Services(client)
	app.Mailer(cfg.NormalizedMailerName(), client.Transport())
	return nil
}

// From returns the *Client installed on ctx's Laravel application.
func From(ctx context.Context) *Client {
	return laravel.ServicesOf[*Client](ctx)
}

// Client returns the configured *Client after Register has run.
func (p *Package) Client() *Client { return p.client }

// Config returns the active Config after Register has run.
func (p *Package) Config() Config { return p.cfg }

var _ laravel.Package = (*Package)(nil)
