package web

import (
	"encoding/json"
	"net/http"
)

// writeError sends the API's one error schema: {"error": {"code": "...", "message": "..."}}.
func writeError(w http.ResponseWriter, status int, code, message string) {
	type body struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	writeJSON(w, status, map[string]body{"error": {code, message}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// requireUser guards API routes. The user comes only from the session, never from the request
// (WS2).
func requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r.Context()) == nil {
			writeError(w, http.StatusUnauthorized, "unauthenticated", "Sign in first.")
			return
		}
		next(w, r)
	}
}

func me(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	type user struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	writeJSON(w, http.StatusOK, map[string]user{"user": {u.UserID, u.Name, u.Email}})
}

func apiNotFound(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "No such API route.")
}
