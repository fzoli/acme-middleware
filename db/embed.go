// Package db embeds the goose migrations; sqlc reads the same directory as its schema.
package db

import "embed"

//go:embed migrations/*.sql
var Migrations embed.FS
