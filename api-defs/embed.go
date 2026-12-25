// Package apidefs holds the Technitium API document and the OpenAPI document written from it, for the tests that hold the client against them (see
// README.md here, and sdk/apidoc, which reads the document). Nothing the binary is built from imports it.
package apidefs

import "embed"

// Docs are the vendored documents, each named technitium-apidocs-<version>.md for the server version it describes.
//
//go:embed technitium-apidocs-*.md
var Docs embed.FS

// OpenAPI is the API document the client is generated from, technitium-openapi-<version>.json, which the canned server in sdk/technitiumtest holds
// every request against.
//
//go:embed technitium-openapi-*.json
var OpenAPI []byte
