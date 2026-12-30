package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
)

const (
	streamProtocol   = "acs.notifications.v1"
	streamTicketTTL  = 30 * time.Second
	streamTicketSize = 32
)

// IssueStreamTicket выдаёт уже авторизованному пользователю билет на одну подписку.
// Redis хранит только отпечаток билета, ID владельца и короткий срок действия.
func (h *NotificationHandler) IssueStreamTicket(c *gin.Context) {
	userID := c.GetString("user_id")
	expiry, _ := c.Get("auth_expires_at")
	expiresAt, ok := expiry.(time.Time)
	ttl := min(streamTicketTTL, time.Until(expiresAt))

	if userID == "" || !ok || ttl <= 0 {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}

	var raw [streamTicketSize]byte
	rand.Read(raw[:])
	ticket := base64.RawURLEncoding.EncodeToString(raw[:])
	created, err := h.redis.SetNX(c.Request.Context(), h.ticketKey(ticket), userID, ttl).Result()

	if err != nil || !created {
		c.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}

	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"ticket": ticket})
}

func (h *NotificationHandler) ticketKey(ticket string) string {
	digest := sha256.Sum256([]byte(ticket))
	return h.prefix + ":ws-ticket:v1:" + hex.EncodeToString(digest[:])
}

// StreamAuth оставляет Bearer-заголовок для небраузерных клиентов. Браузер
// предлагает билет вторым протоколом; сервер выбирает только первый, публичный.
func (h *NotificationHandler) StreamAuth(bearer gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.URL.RawQuery != "" || !websocket.IsWebSocketUpgrade(c.Request) {
			c.AbortWithStatus(http.StatusBadRequest)
			return
		}

		if !h.upgrader.CheckOrigin(c.Request) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}

		if c.Request.Header.Get("Authorization") != "" {
			bearer(c)
			return
		}

		protocols := websocket.Subprotocols(c.Request)
		// После разбора билет не нужен ни обработчику, ни журналу ошибок.
		c.Request.Header.Del("Sec-WebSocket-Protocol")

		if len(protocols) != 2 || protocols[0] != streamProtocol {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		ticket, ok := strings.CutPrefix(protocols[1], "ticket.")

		if !ok || len(ticket) != base64.RawURLEncoding.EncodedLen(streamTicketSize) {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		if _, err := base64.RawURLEncoding.Strict().DecodeString(ticket); err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		userID, err := h.redis.GetDel(c.Request.Context(), h.ticketKey(ticket)).Result()

		if errors.Is(err, redis.Nil) {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		if err != nil || userID == "" {
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}

		c.Request.Header.Set("Sec-WebSocket-Protocol", streamProtocol)
		c.Set("user_id", userID)
		c.Next()
	}
}

func newStreamUpgrader() websocket.Upgrader {
	allowed := make(map[string]bool)
	for _, origin := range strings.Split(envOrDefault("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"), ",") {
		allowed[strings.TrimSpace(origin)] = true
	}

	return websocket.Upgrader{
		Subprotocols: []string{streamProtocol},
		CheckOrigin: func(r *http.Request) bool {
			origins := r.Header.Values("Origin")

			if len(origins) == 0 {
				return true // Небраузерный клиент: всё равно требуется билет или Bearer.
			}

			if len(origins) != 1 {
				return false
			}

			origin := origins[0]
			parsed, err := url.Parse(origin)

			if err != nil || parsed.Host == "" || parsed.User != nil ||
				(parsed.Scheme != "https" && parsed.Scheme != "http") ||
				origin != parsed.Scheme+"://"+parsed.Host {
				return false
			}

			return allowed[origin] || strings.EqualFold(parsed.Host, r.Host)
		},
	}
}
