package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"text/template"
)

type PaginatedResponse struct {
	Data       []AuditLog `json:"data"`
	Page       int        `json:"page"`
	PageSize   int        `json:"page_size"`
	TotalCount int        `json:"total_count"`
	TotalPages int        `json:"total_pages"`
}

func GetLogsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	page := 1
	pageSize := 20
	var pidFilter *int

	if pageStr := r.URL.Query().Get("page"); pageStr != "" {
		if p, err := strconv.Atoi(pageStr); err == nil && p > 0 {
			page = p
		}
	}

	if pageSizeStr := r.URL.Query().Get("page_size"); pageSizeStr != "" {
		if ps, err := strconv.Atoi(pageSizeStr); err == nil && ps > 0 {
			pageSize = ps
		}
	}

	if pidStr := r.URL.Query().Get("pid"); pidStr != "" {
		if pid, err := strconv.Atoi(pidStr); err == nil {
			pidFilter = &pid
		}
	}

	logs, totalCount, err := GetAuditLogs(page, pageSize, pidFilter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	totalPages := (totalCount + pageSize - 1) / pageSize

	response := PaginatedResponse{
		Data:       logs,
		Page:       page,
		PageSize:   pageSize,
		TotalCount: totalCount,
		TotalPages: totalPages,
	}

	json.NewEncoder(w).Encode(response)
}

var dashboardHTML = `
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Linux 系统审计 - 实时告警</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            min-height: 100vh;
            color: #fff;
        }

        .header {
            background: rgba(0, 0, 0, 0.3);
            padding: 20px 40px;
            border-bottom: 2px solid #e94560;
        }

        .header h1 {
            font-size: 28px;
            display: flex;
            align-items: center;
            gap: 15px;
        }

        .status-dot {
            width: 12px;
            height: 12px;
            border-radius: 50%;
            background: #4caf50;
            animation: pulse 2s infinite;
        }

        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.5; }
        }

        .container {
            max-width: 1400px;
            margin: 30px auto;
            padding: 0 20px;
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 20px;
            margin-bottom: 30px;
        }

        .stat-card {
            background: rgba(255, 255, 255, 0.1);
            border-radius: 12px;
            padding: 25px;
            border: 1px solid rgba(255, 255, 255, 0.1);
            backdrop-filter: blur(10px);
        }

        .stat-card h3 {
            font-size: 14px;
            color: #aaa;
            margin-bottom: 10px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }

        .stat-card .value {
            font-size: 36px;
            font-weight: bold;
        }

        .stat-card.alert .value {
            color: #e94560;
        }

        .alert-section {
            background: rgba(255, 255, 255, 0.05);
            border-radius: 12px;
            overflow: hidden;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }

        .alert-header {
            background: #e94560;
            padding: 15px 25px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .alert-header h2 {
            font-size: 18px;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .alerts-list {
            max-height: 600px;
            overflow-y: auto;
        }

        .alert-item {
            padding: 20px 25px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
            animation: slideIn 0.3s ease-out;
            border-left: 4px solid #e94560;
        }

        .alert-item.new {
            background: rgba(233, 69, 96, 0.1);
        }

        @keyframes slideIn {
            from {
                opacity: 0;
                transform: translateX(-20px);
            }
            to {
                opacity: 1;
                transform: translateX(0);
            }
        }

        .alert-item:hover {
            background: rgba(255, 255, 255, 0.05);
        }

        .alert-type {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: bold;
            margin-bottom: 10px;
            text-transform: uppercase;
        }

        .alert-type.shadow {
            background: #ff9800;
            color: #000;
        }

        .alert-type.chmod {
            background: #f44336;
            color: #fff;
        }

        .alert-details {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
        }

        .detail-item {
            display: flex;
            flex-direction: column;
        }

        .detail-label {
            font-size: 12px;
            color: #888;
            margin-bottom: 4px;
        }

        .detail-value {
            font-size: 14px;
            font-family: monospace;
            word-break: break-all;
        }

        .alert-timestamp {
            font-size: 12px;
            color: #666;
            margin-top: 10px;
        }

        .no-alerts {
            padding: 60px;
            text-align: center;
            color: #666;
        }

        .no-alerts .icon {
            font-size: 64px;
            margin-bottom: 20px;
        }

        .connection-status {
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 14px;
            font-weight: bold;
        }

        .connection-status.connected {
            background: #4caf50;
        }

        .connection-status.disconnected {
            background: #f44336;
        }

        ::-webkit-scrollbar {
            width: 8px;
        }

        ::-webkit-scrollbar-track {
            background: rgba(255, 255, 255, 0.05);
        }

        ::-webkit-scrollbar-thumb {
            background: rgba(255, 255, 255, 0.2);
            border-radius: 4px;
        }

        ::-webkit-scrollbar-thumb:hover {
            background: rgba(255, 255, 255, 0.3);
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>
            <span class="status-dot" id="statusDot"></span>
            Linux 系统审计 - 实时告警监控
        </h1>
    </div>

    <div class="container">
        <div class="stats-grid">
            <div class="stat-card">
                <h3>总告警数</h3>
                <div class="value" id="totalAlerts">0</div>
            </div>
            <div class="stat-card alert">
                <h3>访问 /etc/shadow</h3>
                <div class="value" id="shadowAlerts">0</div>
            </div>
            <div class="stat-card alert">
                <h3>chmod 777 执行</h3>
                <div class="value" id="chmodAlerts">0</div>
            </div>
        </div>

        <div class="alert-section">
            <div class="alert-header">
                <h2>⚠️ 实时告警</h2>
                <div class="connection-status" id="connectionStatus">连接中...</div>
            </div>
            <div class="alerts-list" id="alertsList">
                <div class="no-alerts">
                    <div class="icon">✓</div>
                    <h3>暂无告警</h3>
                    <p>等待安全事件触发告警...</p>
                </div>
            </div>
        </div>
    </div>

    <script>
        let totalAlerts = 0;
        let shadowAlerts = 0;
        let chmodAlerts = 0;
        let ws;

        function updateStats() {
            document.getElementById('totalAlerts').textContent = totalAlerts;
            document.getElementById('shadowAlerts').textContent = shadowAlerts;
            document.getElementById('chmodAlerts').textContent = chmodAlerts;
        }

        function updateConnectionStatus(connected) {
            const statusEl = document.getElementById('connectionStatus');
            const dotEl = document.getElementById('statusDot');
            
            if (connected) {
                statusEl.textContent = '已连接';
                statusEl.className = 'connection-status connected';
                dotEl.style.background = '#4caf50';
            } else {
                statusEl.textContent = '已断开';
                statusEl.className = 'connection-status disconnected';
                dotEl.style.background = '#f44336';
            }
        }

        function addAlert(alert) {
            const alertsList = document.getElementById('alertsList');
            
            const noAlerts = alertsList.querySelector('.no-alerts');
            if (noAlerts) {
                noAlerts.remove();
            }

            totalAlerts++;
            if (alert.alert_type === 'shadow_access') {
                shadowAlerts++;
            } else if (alert.alert_type === 'chmod_777') {
                chmodAlerts++;
            }
            updateStats();

            const alertTypeClass = alert.alert_type === 'shadow_access' ? 'shadow' : 'chmod';
            
            const alertItem = document.createElement('div');
            alertItem.className = 'alert-item new';
            alertItem.innerHTML = `
                <span class="alert-type ${alertTypeClass}">${alert.alert_type}</span>
                <div class="alert-details">
                    <div class="detail-item">
                        <span class="detail-label">原因</span>
                        <span class="detail-value">${alert.alert_reason}</span>
                    </div>
                    <div class="detail-item">
                        <span class="detail-label">用户名</span>
                        <span class="detail-value">${alert.username}</span>
                    </div>
                    <div class="detail-item">
                        <span class="detail-label">PID</span>
                        <span class="detail-value">${alert.pid}</span>
                    </div>
                    <div class="detail-item">
                        <span class="detail-label">进程名</span>
                        <span class="detail-value">${alert.comm}</span>
                    </div>
                    <div class="detail-item">
                        <span class="detail-label">文件</span>
                        <span class="detail-value">${alert.filename}</span>
                    </div>
                </div>
                <div class="alert-timestamp">${new Date(alert.timestamp).toLocaleString('zh-CN')}</div>
            `;

            alertsList.insertBefore(alertItem, alertsList.firstChild);

            setTimeout(() => {
                alertItem.classList.remove('new');
            }, 2000);

            if (navigator.vibrate) {
                navigator.vibrate([200, 100, 200]);
            }
        }

        function connectWebSocket() {
            const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            ws = new WebSocket(protocol + '//' + window.location.host + '/ws');

            ws.onopen = function() {
                console.log('WebSocket connected');
                updateConnectionStatus(true);
            };

            ws.onmessage = function(event) {
                const alert = JSON.parse(event.data);
                console.log('Received alert:', alert);
                addAlert(alert);
            };

            ws.onclose = function() {
                console.log('WebSocket disconnected, retrying in 3 seconds...');
                updateConnectionStatus(false);
                setTimeout(connectWebSocket, 3000);
            };

            ws.onerror = function(error) {
                console.error('WebSocket error:', error);
                updateConnectionStatus(false);
            };
        }

        connectWebSocket();
    </script>
</body>
</html>
`

var dashboardTemplate = template.Must(template.New("dashboard").Parse(dashboardHTML))

func DashboardHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	dashboardTemplate.Execute(w, nil)
}

