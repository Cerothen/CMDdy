package handlers

import "github.com/Cerothen/CMDdy/internal/webtls"

// SetUITLS gives the handler the web UI certificate manager (nil for plain HTTP).
func (h *Handler) SetUITLS(m *webtls.Manager) { h.uiTLS = m }

type uiTLSView struct {
	HTTPS bool `json:"https"`
	webtls.Info
}

func (h *Handler) uiTLSInfo() uiTLSView {
	if h.uiTLS == nil {
		return uiTLSView{}
	}
	return uiTLSView{HTTPS: true, Info: h.uiTLS.Info()}
}
