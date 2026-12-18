package web

import "embed"

//go:embed index.html icon.svg launch.js trim.js app.js style.css nacl.min.js seal.js
var Assets embed.FS
