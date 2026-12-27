package main

import (
	_ "embed"
	"net/http"
)

// Иконка видеосервера: папка с кнопкой воспроизведения.
// Один и тот же знак используется для вкладки браузера, ярлыков и установщика.

//go:embed assets/icon.ico
var faviconICO []byte

//go:embed assets/icon.svg
var faviconSVG []byte

func serveFavicon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=86400")
	if r.URL.Path == "/favicon.svg" {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write(faviconSVG)
		return
	}
	w.Header().Set("Content-Type", "image/x-icon")
	w.Write(faviconICO)
}
