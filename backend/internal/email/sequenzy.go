package email

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"
)

const defaultSequenzyBaseURL = "https://api.sequenzy.com"

// SequenzyService delivers transactional emails via Sequenzy's HTTP API.
type SequenzyService struct {
	apiKey         string
	fromEmail      string
	fromName       string
	appName        string
	baseURL        string
	frontendURL    string
	getConfig      func(string) string
	httpClient     *http.Client
	baseRetryDelay time.Duration
}

var _ Service = (*SequenzyService)(nil)
var _ Service = (*ResendService)(nil)

type sequenzySendRequest struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
	From    string `json:"from,omitempty"`
}

type sequenzySendResponse struct {
	Success     bool   `json:"success"`
	EmailSendID string `json:"emailSendId"`
	Error       string `json:"error"`
}

func NewSequenzyService(apiKey, fromEmail, fromName, appName, frontendURL string, getConfig func(string) string) *SequenzyService {
	return &SequenzyService{
		apiKey:         apiKey,
		fromEmail:      fromEmail,
		fromName:       fromName,
		appName:        appName,
		baseURL:        defaultSequenzyBaseURL,
		frontendURL:    frontendURL,
		getConfig:      getConfig,
		httpClient:     &http.Client{Timeout: 30 * time.Second},
		baseRetryDelay: 500 * time.Millisecond,
	}
}

func (s *SequenzyService) templates() templateHelper {
	return templateHelper{
		appName:     s.appName,
		frontendURL: s.frontendURL,
		getConfig:   s.getConfig,
		send:        s.SendEmail,
	}
}

func (s *SequenzyService) SendEmail(to, subject, html string) error {
	reqBody := sequenzySendRequest{
		To:      to,
		Subject: subject,
		Body:    html,
		From:    formatFromAddress(s.fromName, s.fromEmail),
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("failed to marshal Sequenzy email request: %w", err)
	}

	endpoint := strings.TrimRight(s.baseURL, "/") + "/api/v1/transactional/send"
	const maxRetries = 3
	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(math.Pow(2, float64(attempt))) * s.baseRetryDelay
			time.Sleep(backoff)
			slog.Warn("email retry attempt", "provider", "Sequenzy", "attempt", attempt+1, "maxRetries", maxRetries, "to", to)
		}

		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewBuffer(jsonBody))
		if err != nil {
			return fmt.Errorf("failed to create Sequenzy request: %w", err)
		}

		req.Header.Set("Authorization", "Bearer "+s.apiKey)
		req.Header.Set("Content-Type", "application/json")

		resp, err := s.httpClient.Do(req)
		if err != nil {
			if attempt < maxRetries-1 {
				slog.Warn("email network error, will retry", "provider", "Sequenzy", "error", err)
				continue
			}
			return fmt.Errorf("failed to send email via Sequenzy after %d attempts: %w", maxRetries, err)
		}

		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		var apiResp sequenzySendResponse
		_ = json.Unmarshal(body, &apiResp)

		if (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated) && apiResp.Error == "" {
			slog.Info("email sent successfully", "provider", "Sequenzy", "to", to)
			return nil
		}

		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt < maxRetries-1 {
			slog.Warn("email API transient error, will retry", "provider", "Sequenzy", "status", resp.StatusCode, "body", string(body))
			continue
		}

		slog.Error("email API error", "provider", "Sequenzy", "status", resp.StatusCode, "body", string(body))
		if apiResp.Error != "" {
			return fmt.Errorf("Sequenzy API returned status %d: %s", resp.StatusCode, apiResp.Error)
		}
		return fmt.Errorf("Sequenzy API returned status %d", resp.StatusCode)
	}
	return fmt.Errorf("Sequenzy email send failed after %d attempts", maxRetries)
}

func (s *SequenzyService) SendVerificationEmail(to, displayName, token string) error {
	return s.templates().sendVerificationEmail(to, displayName, token)
}

func (s *SequenzyService) SendPasswordResetEmail(to, displayName, token string) error {
	return s.templates().sendPasswordResetEmail(to, displayName, token)
}

func (s *SequenzyService) SendMagicLinkEmail(to, displayName, token string) error {
	return s.templates().sendMagicLinkEmail(to, displayName, token)
}

func (s *SequenzyService) SendInvitationEmail(to, inviterName, tenantName, token string) error {
	return s.templates().sendInvitationEmail(to, inviterName, tenantName, token)
}
