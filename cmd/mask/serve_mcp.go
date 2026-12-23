package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/glory/mask/internal/daemon"
	"github.com/glory/mask/internal/mcpserver"
)

const shutdownTimeout = 5 * time.Second

// startMCPServer binds the MCP endpoint to 127.0.0.1 on a random port with a
// random bearer token - same spirit as the frida-server self-security
// invariant CLAUDE.md/CONTRACTS §10 already require (bind localhost, random
// port, never exposed to the network). Same machine, different process
// (CLAUDE.md's v1.x scope decision) - no TLS/remote auth needed, just enough
// to stop another local user/process on a shared machine from attaching
// unnoticed.
func startMCPServer(d *daemon.Daemon) (addr, token string, stop func(), err error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	tok, err := randomToken()
	if err != nil {
		listener.Close()
		return "", "", nil, err
	}

	server := mcpserver.New(d)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	httpServer := &http.Server{Handler: requireBearerToken(tok, handler)}

	go httpServer.Serve(listener) //nolint:errcheck // Serve's only error on a clean Shutdown is http.ErrServerClosed

	stop = func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		httpServer.Shutdown(ctx)
	}
	return listener.Addr().String(), tok, stop, nil
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func requireBearerToken(token string, next http.Handler) http.Handler {
	want := "Bearer " + token
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != want {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
