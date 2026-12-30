package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
)

// Локальная проверка контракта: две реплики делят Redis; браузер получает
// только свою подписку, не может повторить билет, а сервер не возвращает его.
func TestNotificationStreamTicketLifecycle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cache := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: cache.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	issuer := NewNotificationHandler(nil, client, "test:")
	consumer := NewNotificationHandler(nil, client, "test:")

	issue := func(expiry time.Time) string {
		t.Helper()
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/notifications/ws-ticket", nil)
		ctx.Set("user_id", "synthetic-resident")
		ctx.Set("auth_expires_at", expiry)
		issuer.IssueStreamTicket(ctx)

		var body struct{ Ticket string }

		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil ||
			rec.Code != http.StatusOK || body.Ticket == "" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("ticket issuance did not match the private response contract")
		}

		return body.Ticket
	}

	router := gin.New()
	router.GET("/notifications/ws", consumer.StreamAuth(func(c *gin.Context) { c.AbortWithStatus(http.StatusUnauthorized) }), func(c *gin.Context) {
		if c.GetString("user_id") != "synthetic-resident" || c.GetHeader("Sec-WebSocket-Protocol") != streamProtocol {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}

		c.Status(http.StatusNoContent)
	})
	redeem := func(ticket string) int {
		req := httptest.NewRequest(http.MethodGet, "/notifications/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Protocol", streamProtocol+", ticket."+ticket)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}

	ticket := issue(time.Now().Add(time.Hour))
	key := issuer.ticketKey(ticket)

	if strings.Contains(key, ticket) || cache.TTL(key) <= 0 || cache.TTL(key) > streamTicketTTL {
		t.Fatal("ticket storage violated the digest/TTL contract")
	}

	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Go(func() { statuses <- redeem(ticket) })
	}
	wg.Wait()
	close(statuses)

	successful, rejected := 0, 0
	for status := range statuses {
		switch status {
		case http.StatusNoContent:
			successful++
		case http.StatusUnauthorized:
			rejected++
		}
	}

	if successful != 1 || rejected != 1 {
		t.Fatalf("one-time redemption: success=%d rejected=%d", successful, rejected)
	}

	// Проверяем реальный handshake только на loopback, с изолированным Redis.
	live := gin.New()
	live.GET("/notifications/ws", consumer.StreamAuth(func(c *gin.Context) { c.AbortWithStatus(http.StatusUnauthorized) }), consumer.WebSocket)
	server := httptest.NewServer(live)
	defer server.Close()

	dialer := websocket.Dialer{Subprotocols: []string{streamProtocol, "ticket." + issue(time.Now().Add(time.Hour))}}
	conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/notifications/ws", nil)
	if err != nil {
		t.Fatal("failed to open authorized notification stream")
	}
	defer conn.Close()

	if conn.Subprotocol() != streamProtocol {
		t.Fatal("server did not negotiate the public protocol")
	}

	if err = client.Publish(t.Context(), "test:synthetic-resident", "synthetic notice").Err(); err != nil {
		t.Fatal(err)
	}

	if err = conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}

	kind, msg, err := conn.ReadMessage()
	if err != nil || kind != websocket.TextMessage || string(msg) != "synthetic notice" {
		t.Fatal("owner's notification did not arrive")
	}

	expiring := issue(time.Now().Add(2 * time.Second))
	cache.FastForward(3 * time.Second)

	if redeem(expiring) != http.StatusUnauthorized {
		t.Fatal("ticket outlived the issuing access token")
	}
}

func TestNotificationStreamOrigin(t *testing.T) {
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://portal.example.test")
	upgrader := newStreamUpgrader()

	for _, tc := range []struct {
		origin string
		want   bool
	}{
		{"", true},
		{"https://api.example.test", true},
		{"https://portal.example.test", true},
		{"https://other.example.test", false},
		{"null", false},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://api.example.test/notifications/ws", nil)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}

		if got := upgrader.CheckOrigin(req); got != tc.want {
			t.Errorf("origin %q accepted=%v, want %v", tc.origin, got, tc.want)
		}
	}
}
