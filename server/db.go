package main

import (
	"database/sql"
	"log"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type AuditLog struct {
	ID          int       `json:"id"`
	PID         int       `json:"pid"`
	Comm        string    `json:"comm"`
	Filename    string    `json:"filename"`
	Timestamp   time.Time `json:"timestamp"`
	SyscallType string    `json:"syscall_type"`
}

type AggregateStat struct {
	ID            int       `json:"id"`
	PID           int       `json:"pid"`
	Comm          string    `json:"comm"`
	Minute        time.Time `json:"minute"`
	CallCount     int       `json:"call_count"`
	SyscallType   string    `json:"syscall_type"`
}

var db *sql.DB
var dbMutex sync.Mutex

func InitDB(dbPath string) error {
	var err error
	db, err = sql.Open("sqlite3", dbPath+"?_journal=WAL&_busy_timeout=5000")
	if err != nil {
		return err
	}

	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	createTables()
	return nil
}

func createTables() {
	dbMutex.Lock()
	defer dbMutex.Unlock()

	createAuditLogsTable := `
	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		pid INTEGER NOT NULL,
		comm TEXT NOT NULL,
		filename TEXT NOT NULL,
		timestamp DATETIME NOT NULL,
		syscall_type TEXT NOT NULL
	);`

	createAggregateStatsTable := `
	CREATE TABLE IF NOT EXISTS aggregate_stats (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		pid INTEGER NOT NULL,
		comm TEXT NOT NULL,
		minute DATETIME NOT NULL,
		call_count INTEGER NOT NULL,
		syscall_type TEXT NOT NULL,
		UNIQUE(pid, minute, syscall_type)
	);`

	_, err := db.Exec(createAuditLogsTable)
	if err != nil {
		log.Fatal(err)
	}

	_, err = db.Exec(createAggregateStatsTable)
	if err != nil {
		log.Fatal(err)
	}
}

func InsertAuditLog(log AuditLog) error {
	dbMutex.Lock()
	defer dbMutex.Unlock()

	stmt, err := db.Prepare("INSERT INTO audit_logs(pid, comm, filename, timestamp, syscall_type) VALUES(?, ?, ?, ?, ?)")
	if err != nil {
		return err
	}
	defer stmt.Close()

	_, err = stmt.Exec(log.PID, log.Comm, log.Filename, log.Timestamp, log.SyscallType)
	return err
}

func UpdateAggregateStat(pid int, comm string, minute time.Time, syscallType string) error {
	dbMutex.Lock()
	defer dbMutex.Unlock()

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var count int
	err = tx.QueryRow("SELECT call_count FROM aggregate_stats WHERE pid = ? AND minute = ? AND syscall_type = ?",
		pid, minute, syscallType).Scan(&count)

	if err == sql.ErrNoRows {
		_, err = tx.Exec("INSERT INTO aggregate_stats(pid, comm, minute, call_count, syscall_type) VALUES(?, ?, ?, 1, ?)",
			pid, comm, minute, syscallType)
	} else if err == nil {
		_, err = tx.Exec("UPDATE aggregate_stats SET call_count = call_count + 1, comm = ? WHERE pid = ? AND minute = ? AND syscall_type = ?",
			comm, pid, minute, syscallType)
	}

	if err != nil {
		return err
	}

	return tx.Commit()
}

func GetAuditLogs(page, pageSize int, pidFilter *int) ([]AuditLog, int, error) {
	dbMutex.Lock()
	defer dbMutex.Unlock()

	offset := (page - 1) * pageSize

	var rows *sql.Rows
	var err error
	var totalCount int

	if pidFilter != nil {
		err = db.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE pid = ?", *pidFilter).Scan(&totalCount)
		if err != nil {
			return nil, 0, err
		}
		rows, err = db.Query("SELECT id, pid, comm, filename, timestamp, syscall_type FROM audit_logs WHERE pid = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?",
			*pidFilter, pageSize, offset)
	} else {
		err = db.QueryRow("SELECT COUNT(*) FROM audit_logs").Scan(&totalCount)
		if err != nil {
			return nil, 0, err
		}
		rows, err = db.Query("SELECT id, pid, comm, filename, timestamp, syscall_type FROM audit_logs ORDER BY timestamp DESC LIMIT ? OFFSET ?",
			pageSize, offset)
	}

	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var logs []AuditLog
	for rows.Next() {
		var log AuditLog
		err := rows.Scan(&log.ID, &log.PID, &log.Comm, &log.Filename, &log.Timestamp, &log.SyscallType)
		if err != nil {
			return nil, 0, err
		}
		logs = append(logs, log)
	}

	return logs, totalCount, nil
}
