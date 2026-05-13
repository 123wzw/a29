package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/go-redis/redis/v8"
)

var ctx = context.Background()

type AuditEvent struct {
	PID         int       `json:"pid"`
	Comm        string    `json:"comm"`
	Filename    string    `json:"filename"`
	Timestamp   time.Time `json:"timestamp"`
	SyscallType string    `json:"syscall_type"`
	IsAlert     bool      `json:"is_alert"`
	AlertType   string    `json:"alert_type"`
	AlertReason string    `json:"alert_reason"`
	Username    string    `json:"username"`
}

func main() {
	err := InitDB("./audit.db")
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}

	rdb := redis.NewClient(&redis.Options{
		Addr: "localhost:6379",
		DB:   0,
	})

	streamName := "audit_events"
	groupName := "audit_group"

	err = rdb.XGroupCreateMkStream(ctx, streamName, groupName, "0").Err()
	if err != nil && err.Error() != "BUSYGROUP Consumer Group name already exists" {
		log.Printf("Warning creating consumer group: %v", err)
	}

	go consumeRedis(rdb, streamName, groupName, "consumer-1")

	http.HandleFunc("/api/v1/logs", GetLogsHandler)
	http.HandleFunc("/ws", WebSocketHandler)
	http.HandleFunc("/", DashboardHandler)

	log.Println("Server starting on :8080")
	log.Println("Dashboard available at: http://localhost:8080/")
	log.Println("WebSocket endpoint: ws://localhost:8080/ws")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func consumeRedis(rdb *redis.Client, streamName, groupName, consumerName string) {
	for {
		streams, err := rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
			Group:    groupName,
			Consumer: consumerName,
			Streams:  []string{streamName, ">"},
			Count:    10,
			Block:    0,
		}).Result()

		if err != nil {
			log.Printf("Error reading from stream: %v", err)
			time.Sleep(1 * time.Second)
			continue
		}

		for _, stream := range streams {
			for _, message := range stream.Messages {
				processMessage(message)

				_, err := rdb.XAck(ctx, streamName, groupName, message.ID).Result()
				if err != nil {
					log.Printf("Error acknowledging message: %v", err)
				}
			}
		}
	}
}

func processMessage(message redis.XMessage) {
	dataStr, ok := message.Values["data"].(string)
	if !ok {
		log.Printf("Invalid message format")
		return
	}

	var event AuditEvent
	err := json.Unmarshal([]byte(dataStr), &event)
	if err != nil {
		log.Printf("Error unmarshaling message: %v", err)
		return
	}

	auditLog := AuditLog{
		PID:         event.PID,
		Comm:        event.Comm,
		Filename:    event.Filename,
		Timestamp:   event.Timestamp,
		SyscallType: event.SyscallType,
	}

	err = InsertAuditLog(auditLog)
	if err != nil {
		log.Printf("Error inserting audit log: %v", err)
		return
	}

	minute := event.Timestamp.Truncate(time.Minute)
	err = UpdateAggregateStat(event.PID, event.Comm, minute, event.SyscallType)
	if err != nil {
		log.Printf("Error updating aggregate stat: %v", err)
	}

	if event.IsAlert {
		alert := AlertMessage{
			Type:        "alert",
			PID:         event.PID,
			Comm:        event.Comm,
			Filename:    event.Filename,
			Timestamp:   event.Timestamp.Format(time.RFC3339),
			AlertType:   event.AlertType,
			AlertReason: event.AlertReason,
			Username:    event.Username,
		}
		BroadcastAlert(alert)
		log.Printf("[ALERT] %s: PID=%d, User=%s, Comm=%s, File=%s",
			event.AlertType, event.PID, event.Username, event.Comm, event.Filename)
	} else {
		log.Printf("Processed: PID=%d, Comm=%s, Type=%s", event.PID, event.Comm, event.SyscallType)
	}
}
