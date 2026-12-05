package storage

import (
	"strings"
	"testing"
)

func TestInitMigrationContainsAllSevenTables(t *testing.T) {
	required := []string{
		"CREATE TABLE IF NOT EXISTS hosts",
		"CREATE TABLE IF NOT EXISTS events",
		"CREATE TABLE IF NOT EXISTS alerts",
		"CREATE TABLE IF NOT EXISTS policies",
		"CREATE TABLE IF NOT EXISTS audit_logs",
		"CREATE TABLE IF NOT EXISTS module_status",
		"CREATE TABLE IF NOT EXISTS users",
		"JSONB",
	}
	for _, token := range required {
		if !strings.Contains(initMigrationSQL, token) {
			t.Fatalf("migration SQL missing required definition: %s", token)
		}
	}
}
