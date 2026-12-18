package audit

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"gitgateway/internal/dlp"
	"gitgateway/internal/gitpack"
	"gitgateway/internal/model"
	"gitgateway/internal/store"
)

// Pipeline unifies packfile parsing, DLP/fingerprint evaluation, SQLite storage, and webhook alerts.
type Pipeline struct {
	store  *store.Store
	engine *dlp.Engine
}

// NewPipeline creates a unified audit pipeline.
func NewPipeline(st *store.Store, eng *dlp.Engine) *Pipeline {
	return &Pipeline{
		store:  st,
		engine: eng,
	}
}

// PushInput describes raw captured bytes and identity metadata from a Git push channel.
type PushInput struct {
	Protocol       string
	ClientIP       string
	DeviceID       string
	Employee       string
	RemoteUser     string
	TargetHost     string
	RepoPath       string
	TargetURL      string
	Action         string
	DurationMs     int64
	UpstreamStatus string
	Blocked        bool
	TamperEvidence string
	ExtraFindings  []model.Finding
	ContentGzipped bool
	RawPayload     []byte
	Truncated      bool
}

// RecordGitPush parses a receive-pack payload, runs DLP evaluation, saves to SQLite, and fires alerts.
func (p *Pipeline) RecordGitPush(in PushInput) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[audit] recovered panic during push inspection: %v", r)
		}
	}()

	payload := in.RawPayload
	if in.ContentGzipped && len(payload) > 0 {
		if gr, err := gzip.NewReader(bytes.NewReader(payload)); err == nil {
			if uncomp, err := io.ReadAll(io.LimitReader(gr, 128*1024*1024)); err == nil {
				payload = uncomp
			}
			_ = gr.Close()
		}
	}

	var parsed *gitpack.ParsedPush
	var parseErr error
	if len(payload) > 0 {
		parsed, parseErr = gitpack.ParseReceivePack(bytes.NewReader(payload))
	}

	rules, _ := p.store.ListDLPRules()
	fps, _ := p.store.ListFingerprints()
	whitelists, _ := p.store.ListWhitelists()

	eval := p.engine.Evaluate(in.TargetHost, in.RepoPath, in.TargetURL, parsed, rules, fps, whitelists)

	if len(in.ExtraFindings) > 0 {
		eval.Findings = append(in.ExtraFindings, eval.Findings...)
	}
	if in.TamperEvidence != "" {
		eval.Findings = append(eval.Findings, model.Finding{
			RuleName: "终端防绕过篡改尝试",
			Category: model.CatAnomaly,
			Severity: model.RiskCritical,
			Target:   in.DeviceID,
			Evidence: "Git 客户端试图覆盖代理或 SSL 配置: " + in.TamperEvidence,
		})
	}
	if in.Blocked {
		eval.RiskLevel = model.RiskCritical
		if eval.RiskScore < 95 {
			eval.RiskScore = 95
		}
	}
	for _, f := range eval.Findings {
		if dlp.SeverityRank(f.Severity) > dlp.SeverityRank(eval.RiskLevel) {
			eval.RiskLevel = f.Severity
		}
	}

	if in.Truncated {
		truncEvidence := fmt.Sprintf("推送包超过单次内存解包上限 (%d bytes)，已放行并仅按截断前内容留证", len(in.RawPayload))
		if in.Blocked || strings.EqualFold(in.UpstreamStatus, "BLOCKED") {
			truncEvidence = fmt.Sprintf("推送包超过单次内存解包上限 (%d bytes)，已阻断并仅按截断前内容留证", len(in.RawPayload))
		}
		eval.Findings = append(eval.Findings, model.Finding{
			RuleName: "大体积推送审计缓冲区截断",
			Category: model.CatAnomaly,
			Severity: model.RiskLow,
			Target:   in.TargetURL,
			Evidence: truncEvidence,
		})
	}
	if parseErr != nil {
		eval.Findings = append(eval.Findings, model.Finding{
			RuleName: "Packfile 解包异常降级记录",
			Category: model.CatAnomaly,
			Severity: model.RiskLow,
			Target:   in.TargetURL,
			Evidence: parseErr.Error(),
		})
	}

	ev := &model.PushAuditEvent{
		CreatedAt:      time.Now().UTC(),
		Protocol:       in.Protocol,
		ClientIP:       in.ClientIP,
		DeviceID:       fallbackStr(in.DeviceID, "unknown-device"),
		Employee:       fallbackStr(in.Employee, inferEmployee(in.DeviceID, parsed)),
		RemoteUser:     in.RemoteUser,
		TargetHost:     in.TargetHost,
		RepoPath:       in.RepoPath,
		TargetURL:      in.TargetURL,
		Action:         fallbackStr(in.Action, "git-receive-pack"),
		PackBytes:      int64(len(in.RawPayload)),
		DurationMs:     in.DurationMs,
		UpstreamStatus: in.UpstreamStatus,
		Blocked:        in.Blocked,
		RiskLevel:      eval.RiskLevel,
		RiskScore:      eval.RiskScore,
		Findings:       eval.Findings,
	}

	if parsed != nil {
		ev.RefUpdates = parsed.RefUpdates
		ev.Commits = parsed.Commits
		ev.Files = parsed.Files
		ev.CommitCount = len(parsed.Commits)
		ev.FileCount = len(parsed.Files)
		if parsed.PackBytes > 0 {
			ev.PackBytes = parsed.PackBytes
		}
	}

	ev.Summary = buildPushSummary(ev)

	var alert *model.Alert
	if dlp.SeverityRank(ev.RiskLevel) >= dlp.SeverityRank(model.RiskMedium) {
		alert = &model.Alert{
			CreatedAt: ev.CreatedAt,
			Severity:  ev.RiskLevel,
			Title:     buildAlertTitle(ev),
			TargetURL: ev.TargetURL,
			Employee:  ev.Employee,
			DeviceID:  ev.DeviceID,
			Findings:  ev.Findings,
			Status:    model.AlertOpen,
		}
	}

	if err := p.store.CreateAudit(ev, alert); err != nil {
		log.Printf("[audit] failed to persist push audit: %v", err)
		return
	}

	if alert != nil {
		if ws, err := p.store.GetWebhookSettings(); err == nil {
			dlp.SendWebhook(ws, alert)
		}
	}
}

// RecordLFSUpload records a Git LFS batch upload event.
func (p *Pipeline) RecordLFSUpload(protocol, clientIP, deviceID, employee, remoteUser, host, repoPath, targetURL string, objectCount int, totalBytes int64, durationMs int64, upstreamStatus string) {
	findings := []model.Finding{
		{
			RuleName: "Git LFS 大文件外部上传",
			Category: model.CatAnomaly,
			Severity: model.RiskMedium,
			Target:   targetURL,
			Evidence: fmt.Sprintf("批量上传 %d 个 LFS 对象，总大小 %d bytes", objectCount, totalBytes),
		},
	}
	risk := model.RiskMedium
	score := 45
	if totalBytes >= 50*1024*1024 {
		findings[0].Severity = model.RiskHigh
		risk = model.RiskHigh
		score = 75
	}

	now := time.Now().UTC()
	ev := &model.PushAuditEvent{
		CreatedAt:      now,
		Protocol:       protocol,
		ClientIP:       clientIP,
		DeviceID:       fallbackStr(deviceID, "unknown-device"),
		Employee:       fallbackStr(employee, "unknown"),
		RemoteUser:     remoteUser,
		TargetHost:     host,
		RepoPath:       repoPath,
		TargetURL:      targetURL,
		Action:         "lfs-upload",
		FileCount:      objectCount,
		PackBytes:      totalBytes,
		DurationMs:     durationMs,
		UpstreamStatus: upstreamStatus,
		RiskLevel:      risk,
		RiskScore:      score,
		Summary:        fmt.Sprintf("Git LFS 上传 %d 个对象 (%d bytes) 至 %s", objectCount, totalBytes, targetURL),
		Findings:       findings,
	}
	alert := &model.Alert{
		CreatedAt: now,
		Severity:  risk,
		Title:     fmt.Sprintf("检测到外部 Git LFS 文件上传: %s", targetURL),
		TargetURL: targetURL,
		Employee:  ev.Employee,
		DeviceID:  ev.DeviceID,
		Findings:  findings,
		Status:    model.AlertOpen,
	}
	if err := p.store.CreateAudit(ev, alert); err == nil {
		if ws, err := p.store.GetWebhookSettings(); err == nil {
			dlp.SendWebhook(ws, alert)
		}
	}
}

// RecordAnomaly records a protocol evasion event such as SSH-over-443.
func (p *Pipeline) RecordAnomaly(protocol, action, clientIP, deviceID, employee, targetHost, title, evidence, severity string) {
	p.RecordAnomalyWithStatus(protocol, action, clientIP, deviceID, employee, targetHost, title, evidence, severity, false, "passthrough")
}

// RecordAnomalyWithStatus records a protocol evasion event with explicit block and upstream status metadata.
func (p *Pipeline) RecordAnomalyWithStatus(protocol, action, clientIP, deviceID, employee, targetHost, title, evidence, severity string, blocked bool, upstreamStatus string) {
	now := time.Now().UTC()
	findings := []model.Finding{
		{
			RuleName: title,
			Category: model.CatAnomaly,
			Severity: severity,
			Target:   targetHost,
			Evidence: evidence,
		},
	}
	if upstreamStatus == "" {
		if blocked {
			upstreamStatus = "BLOCKED"
		} else {
			upstreamStatus = "passthrough"
		}
	}
	ev := &model.PushAuditEvent{
		CreatedAt:      now,
		Protocol:       protocol,
		ClientIP:       clientIP,
		DeviceID:       fallbackStr(deviceID, "unknown-device"),
		Employee:       fallbackStr(employee, "unknown"),
		TargetHost:     targetHost,
		TargetURL:      targetHost,
		Action:         action,
		UpstreamStatus: upstreamStatus,
		Blocked:        blocked,
		RiskLevel:      severity,
		RiskScore:      dlp.SeverityRank(severity) * 25,
		Summary:        title + ": " + evidence,
		Findings:       findings,
	}
	alert := &model.Alert{
		CreatedAt: now,
		Severity:  severity,
		Title:     title,
		TargetURL: targetHost,
		Employee:  ev.Employee,
		DeviceID:  ev.DeviceID,
		Findings:  findings,
		Status:    model.AlertOpen,
	}
	if err := p.store.CreateAudit(ev, alert); err == nil {
		if ws, err := p.store.GetWebhookSettings(); err == nil {
			dlp.SendWebhook(ws, alert)
		}
	}
}

func inferEmployee(deviceID string, parsed *gitpack.ParsedPush) string {
	if deviceID != "" {
		if idx := strings.LastIndex(deviceID, "/"); idx >= 0 && idx+1 < len(deviceID) {
			return deviceID[idx+1:]
		}
	}
	if parsed != nil && len(parsed.Commits) > 0 && parsed.Commits[0].AuthorEmail != "" {
		return parsed.Commits[0].AuthorEmail
	}
	return "unknown"
}

func fallbackStr(val, fb string) string {
	if strings.TrimSpace(val) == "" {
		return fb
	}
	return val
}

func buildPushSummary(ev *model.PushAuditEvent) string {
	prefix := ""
	if ev.Blocked || ev.UpstreamStatus == "BLOCKED" {
		prefix = "[已拦截] "
	}
	if len(ev.RefUpdates) > 0 {
		return fmt.Sprintf("%s[%s] 推送 %d 个 Commit、%d 个文件至 %s (%s)",
			prefix, ev.Protocol, ev.CommitCount, ev.FileCount, ev.TargetURL, ev.RefUpdates[0].RefName)
	}
	return fmt.Sprintf("%s[%s] 推送 %d 个 Commit、%d 个文件至 %s",
		prefix, ev.Protocol, ev.CommitCount, ev.FileCount, ev.TargetURL)
}

func buildAlertTitle(ev *model.PushAuditEvent) string {
	if len(ev.Findings) > 0 {
		return fmt.Sprintf("[%s] %s (%s)", ev.Protocol, ev.Findings[0].RuleName, ev.TargetURL)
	}
	return fmt.Sprintf("[%s] 外部代码外传告警: %s", ev.Protocol, ev.TargetURL)
}
