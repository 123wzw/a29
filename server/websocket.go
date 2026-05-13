package main

import (
	"encoding/json"
	"log"
	"net/http"
	"sync"

	"github.com/gorilla/websocket"
)

type AlertMessage struct {
	Type        string `json:"type"`
	PID         int    `json:"pid"`
	Comm        string `json:"comm"`
	Filename    string `json:"filename"`
	Timestamp   string `json:"timestamp"`
	AlertType   string `json:"alert_type"`
	AlertReason string `json:"alert_reason"`
	Username    string `json:"username"`
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type Client struct {
	conn *websocket.Conn
	send chan AlertMessage
}

type Hub struct {
	clients    map[*Client]bool
	broadcast  chan AlertMessage
	register   chan *Client
	unregister chan *Client
	mu         sync.Mutex
}

var hub = &Hub{
	clients:    make(map[*Client]bool),
	broadcast:  make(chan AlertMessage),
	register:   make(chan *Client),
	unregister: make(chan *Client),
}

func (h *Hub) run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			h.mu.Unlock()
			log.Println("New WebSocket client connected")

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.send)
			}
			h.mu.Unlock()
			log.Println("WebSocket client disconnected")

		case message := <-h.broadcast:
			h.mu.Lock()
			for client := range h.clients {
				select {
				case client.send <- message:
				default:
					close(client.send)
					delete(h.clients, client)
				}
			}
			h.mu.Unlock()
		}
	}
}

func (c *Client) writePump() {
	defer func() {
		hub.unregister <- c
		c.conn.Close()
	}()

	for message := range c.send {
		err := c.conn.WriteJSON(message)
		if err != nil {
			log.Printf("WebSocket write error: %v", err)
			break
		}
	}
}

func (c *Client) readPump() {
	defer func() {
		hub.unregister <- c
		c.conn.Close()
	}()

	for {
		_, _, err := c.conn.ReadMessage()
		if err != nil {
			break
		}
	}
}

func WebSocketHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade error: %v", err)
		return
	}

	client := &Client{
		conn: conn,
		send: make(chan AlertMessage, 256),
	}

	hub.register <- client

	go client.writePump()
	client.readPump()
}

func BroadcastAlert(alert AlertMessage) {
	alertJson, _ := json.Marshal(alert)
	log.Printf("Broadcasting alert: %s", string(alertJson))
	hub.broadcast <- alert
}

func init() {
	go hub.run()
}
