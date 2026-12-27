package ui

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"strings"
)

//go:embed assets/index.html assets/styles.css assets/app.js
var assetsFS embed.FS

// BuildHardenedHTML embeds CSS and JS directly into memory with exact SHA-256 CSP hashes.
// Zero network origins, zero eval, zero inline event handlers, zero external fonts/CDNs.
func BuildHardenedHTML() (html string, styleHash string, scriptHash string, err error) {
	tmplBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		return "", "", "", err
	}
	cssBytes, err := assetsFS.ReadFile("assets/styles.css")
	if err != nil {
		return "", "", "", err
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		return "", "", "", err
	}

	styleSum := sha256.Sum256(cssBytes)
	scriptSum := sha256.Sum256(jsBytes)
	styleHash = "sha256-" + base64.StdEncoding.EncodeToString(styleSum[:])
	scriptHash = "sha256-" + base64.StdEncoding.EncodeToString(scriptSum[:])

	csp := "default-src 'none'; " +
		"img-src data:; " +
		"style-src '" + styleHash + "'; " +
		"script-src '" + scriptHash + "'; " +
		"connect-src 'none'; " +
		"frame-src 'none'; " +
		"object-src 'none'; " +
		"base-uri 'none'; " +
		"form-action 'none';"

	out := string(tmplBytes)
	out = strings.Replace(out, "<!--__AGENTSTALKER_CSP__-->", `<meta http-equiv="Content-Security-Policy" content="`+csp+`">`, 1)
	out = strings.Replace(out, "/*__AGENTSTALKER_CSS__*/", string(cssBytes), 1)
	out = strings.Replace(out, "/*__AGENTSTALKER_JS__*/", string(jsBytes), 1)
	return out, styleHash, scriptHash, nil
}
