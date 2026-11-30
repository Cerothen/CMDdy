package audit

import (
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Logger provides a convenience wrapper around the database for creating
// audit log entries.
type Logger struct {
	db *database.DB
}

// New creates a new audit Logger backed by the given database.
func New(db *database.DB) *Logger {
	return &Logger{db: db}
}

// Log records an audit entry attributed to a specific user.
func (l *Logger) Log(userID *int64, username, action, details string) error {
	return l.db.CreateAuditLog(&models.AuditLog{
		UserID:   userID,
		Username: username,
		Action:   action,
		Details:  details,
	})
}

// LogSystem records an audit entry for a system-initiated action (no user).
func (l *Logger) LogSystem(action, details string) error {
	return l.db.CreateAuditLog(&models.AuditLog{
		UserID:   nil,
		Username: "system",
		Action:   action,
		Details:  details,
	})
}

// List returns a paginated slice of audit log entries (newest first) along
// with the total count across all pages.
func (l *Logger) List(offset, limit int) ([]models.AuditLog, int, error) {
	return l.db.ListAuditLogs(offset, limit)
}
