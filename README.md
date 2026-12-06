# laravel-go-cloudflare-email

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-cloudflare-email.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-cloudflare-email)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Cloudflare Email Sending REST API client and go.laravel.com/mail transport adapter for Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-cloudflare-email
```

## Key Features

- Typed Cloudflare Email Sending REST API client with automatic auth headers and structured `APIError` reporting.
- Drop-in `go.laravel.com/mail` `Transport` and `laravel-go-mail-kit` `Mailer` integration.
- Supports HTML + plain-text bodies, custom headers, attachments, reply-to, CC, and BCC.
- Environment-driven configuration via `DefaultConfig` and `cfemail.New()`.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-cloudflare-email"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			cfemail.New(),
		},
	}
}

// Retrieve inside any handler:
// client := cfemail.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
