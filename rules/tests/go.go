// Test cases for ../opengrep/go.yml (`opengrep test` / `semgrep --test`).
package main

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"fmt"
	"os/exec"
)

func cases(ctx context.Context, db *sql.DB, user string, data []byte) {
	// ruleid: leuchtfeuer.go.sql-string-formatting
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", user))
	// ruleid: leuchtfeuer.go.sql-string-formatting
	db.ExecContext(ctx, "DELETE FROM users WHERE id = "+user)
	q := fmt.Sprintf("SELECT * FROM t WHERE x = %s", user)
	// ruleid: leuchtfeuer.go.sql-string-formatting
	db.QueryRow(q)
	// ok: leuchtfeuer.go.sql-string-formatting
	db.Query("SELECT * FROM users WHERE name = $1", user)

	// ruleid: leuchtfeuer.go.tls-insecure-skip-verify
	_ = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	// ok: leuchtfeuer.go.tls-insecure-skip-verify
	_ = &tls.Config{MinVersion: tls.VersionTLS12}

	// ruleid: leuchtfeuer.go.weak-hash
	_ = md5.Sum(data)
	// ok: leuchtfeuer.go.weak-hash
	_ = sha256.Sum256(data)

	// ruleid: leuchtfeuer.go.exec-shell
	_ = exec.Command("sh", "-c", "ls "+user)
	// ok: leuchtfeuer.go.exec-shell
	_ = exec.Command("sh", "-c", "ls -l")
	// ok: leuchtfeuer.go.exec-shell
	_ = exec.Command("ls", user)
}
