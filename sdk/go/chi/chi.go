// Package falsedoorchi mounts the Falsedoor middleware in a chi router. chi middlewares are plain
// func(http.Handler) http.Handler, so this package has no dependencies beyond falsedoor:
//
//	r := chi.NewRouter()
//	r.Use(falsedoorchi.Middleware(m)) // first, before any other middleware and routes
//
// chi runs Use middlewares before routing, so decoy paths never reach a route.
package falsedoorchi

import (
	"net/http"

	falsedoor "github.com/samanx10/falsedoor/sdk/go"
)

// Middleware returns m.Handler as a chi middleware.
func Middleware(m *falsedoor.Middleware) func(http.Handler) http.Handler {
	return m.Handler
}
