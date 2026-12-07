package middleware

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/models"
)

type contextKey string

const sessionContextKey contextKey = "session"

// AuthRequired returns middleware that validates the "cmddy_session" cookie.
// On success the session is stored in the request context; on failure a 401
// JSON error is returned.
func AuthRequired(authSvc *auth.AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authz := r.Header.Get("Authorization"); authz != "" {
				// Personal API token (Account > API tokens). No cookie is involved, so
				// the cross-site check doesn't apply.
				const bearer = "bearer "
				if len(authz) <= len(bearer) || !strings.EqualFold(authz[:len(bearer)], bearer) {
					ErrorResponse(w, http.StatusUnauthorized, "use Authorization: Bearer <API token>")
					return
				}
				session, err := authSvc.ValidateAPIToken(strings.TrimSpace(authz[len(bearer):]), ClientIP(r))
				if err != nil {
					w.Header().Set("WWW-Authenticate", `Bearer realm="cmddy", error="invalid_token"`)
					ErrorResponse(w, http.StatusUnauthorized, err.Error())
					return
				}
				if TokenForbiddenPath(r) {
					ErrorResponse(w, http.StatusForbidden, "API tokens can't change sign-in settings or manage tokens")
					return
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey, session)))
				return
			}
			if CrossSite(r) {
				ErrorResponse(w, http.StatusForbidden, "request from another site refused")
				return
			}
			cookie, err := r.Cookie("cmddy_session")
			if err != nil {
				ErrorResponse(w, http.StatusUnauthorized, "authentication required")
				return
			}

			session, err := authSvc.ValidateSession(cookie.Value)
			if err != nil {
				ErrorResponse(w, http.StatusUnauthorized, "invalid or expired session")
				return
			}

			ctx := context.WithValue(r.Context(), sessionContextKey, session)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// TokenForbiddenPath lists what an API token may never do: manage tokens, passkeys,
// two-factor sign-in or other account sign-in settings.
func TokenForbiddenPath(r *http.Request) bool {
	p := r.URL.Path
	if p == "/api/me" {
		return false
	}
	return strings.HasPrefix(p, "/api/me/") || strings.HasPrefix(p, "/api/tokens") || p == "/api/logout" ||
		strings.HasPrefix(p, "/api/users/2fa") || strings.HasPrefix(p, "/api/settings/sso") ||
		(strings.HasPrefix(p, "/api/users/") && strings.HasSuffix(strings.TrimSuffix(p, "/"), "/2fa"))
}

// ClientIP is the TCP peer address of the request (no forwarding headers).
func ClientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// CrossSite reports a state-changing request a browser sent on behalf of another site
// (including a sibling subdomain, which SameSite cookies don't stop).
func CrossSite(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return false
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return true
	case "same-origin", "none":
		return false
	}
	// Older browsers don't send Sec-Fetch-Site; fall back to the Origin header.
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	if origin == "null" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return true
	}
	for _, h := range []string{r.Host, r.Header.Get("X-Forwarded-Host")} {
		if h != "" && strings.EqualFold(u.Host, strings.TrimSpace(strings.Split(h, ",")[0])) {
			return false
		}
	}
	return true
}

// GetUserFromContext retrieves the session stored by AuthRequired middleware.
func GetUserFromContext(r *http.Request) *models.Session {
	session, ok := r.Context().Value(sessionContextKey).(*models.Session)
	if !ok {
		return nil
	}
	return session
}

// AdminRequired is middleware that checks the session role is "admin".
// It must be placed after AuthRequired in the middleware chain.
func AdminRequired(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := GetUserFromContext(r)
		if session == nil || session.Role != "admin" {
			ErrorResponse(w, http.StatusForbidden, "admin access required")
			return
		}
		if session.Token() && !session.TokenAdmin {
			ErrorResponse(w, http.StatusForbidden, "this API token has no admin scope")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// EditorRequired is middleware that checks the session role is "admin" or "editor".
func EditorRequired(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := GetUserFromContext(r)
		if session == nil || (session.Role != "admin" && session.Role != "editor") {
			ErrorResponse(w, http.StatusForbidden, "editor or admin access required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// JSONResponse writes a JSON-encoded response with the given status code.
func JSONResponse(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// ErrorResponse writes a JSON error response with the given status code and message.
func ErrorResponse(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}
