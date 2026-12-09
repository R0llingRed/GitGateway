package dlp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"gitgateway/internal/model"
)

// WebhookPayload is sent asynchronously when an alert meets the configured threshold.
type WebhookPayload struct {
	Event     string          `json:"event"`
	Timestamp string          `json:"timestamp"`
	Severity  string          `json:"severity"`
	Title     string          `json:"title"`
	TargetURL string          `json:"target_url"`
	Employee  string          `json:"employee"`
	DeviceID  string          `json:"device_id"`
	AuditID   int64           `json:"audit_id"`
	AlertID   int64           `json:"alert_id"`
	Findings  []model.Finding `json:"findings"`
}

// SendWebhook dispatches an HTTP POST JSON notification if enabled and severity meets min_severity.
func SendWebhook(settings model.WebhookSettings, alert *model.Alert) {
	if !settings.Enabled || settings.URL == "" || alert == nil {
		return
	}
	if SeverityRank(alert.Severity) < SeverityRank(settings.MinSeverity) {
		return
	}
	payload := WebhookPayload{
		Event:     "gitgateway.exfiltration_alert",
		Timestamp: alert.CreatedAt.Format(time.RFC3339),
		Severity:  alert.Severity,
		Title:     alert.Title,
		TargetURL: alert.TargetURL,
		Employee:  alert.Employee,
		DeviceID:  alert.DeviceID,
		AuditID:   alert.AuditID,
		AlertID:   alert.ID,
		Findings:  alert.Findings,
	}
	go func() {
		_ = postJSON(settings.URL, payload)
	}()
}

// SendTestWebhook sends a synchronous test notification to verify webhook connectivity.
func SendTestWebhook(url string) error {
	if url == "" {
		return fmt.Errorf("webhook URL is empty")
	}
	payload := WebhookPayload{
		Event:     "gitgateway.test_notification",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Severity:  model.RiskHigh,
		Title:     "GitGateway 测试告警通知",
		TargetURL: "https://github.com/example/test-repo.git",
		Employee:  "secops-test",
		DeviceID:  "GATEWAY-CONSOLE",
		Findings: []model.Finding{
			{
				RuleName: "Webhook 连通性测试",
				Category: model.CatAnomaly,
				Severity: model.RiskHigh,
				Target:   "test",
				Evidence: "GitGateway Webhook integration verified",
			},
		},
	}
	return postJSON(url, payload)
}

func postJSON(url string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}
