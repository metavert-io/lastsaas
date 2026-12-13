package email

import (
	"bytes"
	"fmt"
	"html/template"
	"log/slog"
	"strings"
)

// Service is the email delivery contract implemented by email providers
// (Resend, Sequenzy).
type Service interface {
	SendEmail(to, subject, html string) error
	SendVerificationEmail(to, displayName, token string) error
	SendPasswordResetEmail(to, displayName, token string) error
	SendMagicLinkEmail(to, displayName, token string) error
	SendInvitationEmail(to, inviterName, tenantName, token string) error
}

// NewService selects and constructs an email Service from configuration.
// When provider is empty, Resend is chosen if resendAPIKey is set (preserving
// backwards compatibility), otherwise Sequenzy is chosen if sequenzyAPIKey is set.
func NewService(provider, resendAPIKey, sequenzyAPIKey, fromEmail, fromName, appName, frontendURL string, getConfig func(string) string) (Service, string, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "auto":
		if resendAPIKey != "" {
			return NewResendService(resendAPIKey, fromEmail, fromName, appName, frontendURL, getConfig), "Resend", nil
		}
		if sequenzyAPIKey != "" {
			return NewSequenzyService(sequenzyAPIKey, fromEmail, fromName, appName, frontendURL, getConfig), "Sequenzy", nil
		}
		return nil, "", nil
	case "resend":
		if resendAPIKey == "" {
			return nil, "", nil
		}
		return NewResendService(resendAPIKey, fromEmail, fromName, appName, frontendURL, getConfig), "Resend", nil
	case "sequenzy":
		if sequenzyAPIKey == "" {
			return nil, "", nil
		}
		return NewSequenzyService(sequenzyAPIKey, fromEmail, fromName, appName, frontendURL, getConfig), "Sequenzy", nil
	default:
		return nil, "", fmt.Errorf("unsupported email provider %q (valid values: resend, sequenzy)", provider)
	}
}

func formatFromAddress(fromName, fromEmail string) string {
	if fromName == "" {
		return fromEmail
	}
	return fmt.Sprintf("%s <%s>", fromName, fromEmail)
}

type templateHelper struct {
	appName     string
	frontendURL string
	getConfig   func(string) string
	send        func(to, subject, html string) error
}

func (h templateHelper) resolveAppName() string {
	if h.getConfig != nil {
		if name := h.getConfig("app.name"); name != "" {
			return name
		}
	}
	return h.appName
}

func (h templateHelper) executeTemplate(configKey string, data map[string]string, fallback string) string {
	tmplStr := ""
	if h.getConfig != nil {
		tmplStr = h.getConfig(configKey)
	}
	if tmplStr == "" {
		tmplStr = fallback
	}

	t, err := template.New(configKey).Parse(tmplStr)
	if err != nil {
		slog.Error("email: failed to parse template, using fallback", "template", configKey, "error", err)
		return fallback
	}

	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		slog.Error("email: failed to execute template, using fallback", "template", configKey, "error", err)
		return fallback
	}
	return buf.String()
}

func (h templateHelper) sendVerificationEmail(to, displayName, token string) error {
	verifyURL := fmt.Sprintf("%s/verify-email?token=%s", h.frontendURL, token)
	appName := h.resolveAppName()

	data := map[string]string{
		"AppName":     appName,
		"DisplayName": displayName,
		"VerifyURL":   verifyURL,
	}

	subject := h.executeTemplate("email.verification.subject", data,
		fmt.Sprintf("Verify your %s account", appName))

	fallbackBody := `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background-color: #f8fafc; color: #1e293b; margin: 0; padding: 40px 20px;">
    <div style="max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 40px;">
        <h1 style="color: #0f172a; margin: 0 0 8px 0; font-size: 24px;">{{.AppName}}</h1>
        <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 20px 0;">
        <h2 style="color: #1e293b; margin-bottom: 16px;">Verify Your Email</h2>
        <p style="color: #475569; line-height: 1.6;">Hi {{.DisplayName}},</p>
        <p style="color: #475569; line-height: 1.6;">Thanks for signing up! Please verify your email address by clicking the button below:</p>
        <div style="text-align: center; margin: 30px 0;">
            <a href="{{.VerifyURL}}" style="display: inline-block; background: #2563eb; color: white; text-decoration: none; padding: 14px 32px; border-radius: 8px; font-weight: 600; font-size: 16px;">Verify Email Address</a>
        </div>
        <p style="color: #94a3b8; font-size: 14px;">If you didn't create an account, you can safely ignore this email.</p>
        <p style="color: #94a3b8; font-size: 14px;">This link will expire in 24 hours.</p>
    </div>
</body>
</html>`

	return h.send(to, subject, h.executeTemplate("email.verification.body", data, fallbackBody))
}

func (h templateHelper) sendPasswordResetEmail(to, displayName, token string) error {
	resetURL := fmt.Sprintf("%s/reset-password?token=%s", h.frontendURL, token)
	appName := h.resolveAppName()

	data := map[string]string{
		"AppName":     appName,
		"DisplayName": displayName,
		"ResetURL":    resetURL,
	}

	subject := h.executeTemplate("email.password_reset.subject", data,
		fmt.Sprintf("Reset your %s password", appName))

	fallbackBody := `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background-color: #f8fafc; color: #1e293b; margin: 0; padding: 40px 20px;">
    <div style="max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 40px;">
        <h1 style="color: #0f172a; margin: 0 0 8px 0; font-size: 24px;">{{.AppName}}</h1>
        <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 20px 0;">
        <h2 style="color: #1e293b; margin-bottom: 16px;">Reset Your Password</h2>
        <p style="color: #475569; line-height: 1.6;">Hi {{.DisplayName}},</p>
        <p style="color: #475569; line-height: 1.6;">We received a request to reset your password. Click the button below to choose a new password:</p>
        <div style="text-align: center; margin: 30px 0;">
            <a href="{{.ResetURL}}" style="display: inline-block; background: #2563eb; color: white; text-decoration: none; padding: 14px 32px; border-radius: 8px; font-weight: 600; font-size: 16px;">Reset Password</a>
        </div>
        <p style="color: #94a3b8; font-size: 14px;">If you didn't request a password reset, you can safely ignore this email.</p>
        <p style="color: #94a3b8; font-size: 14px;">This link will expire in 1 hour.</p>
    </div>
</body>
</html>`

	return h.send(to, subject, h.executeTemplate("email.password_reset.body", data, fallbackBody))
}

func (h templateHelper) sendMagicLinkEmail(to, displayName, token string) error {
	magicLinkURL := fmt.Sprintf("%s/auth/magic-link?token=%s", h.frontendURL, token)
	appName := h.resolveAppName()

	data := map[string]string{
		"AppName":      appName,
		"DisplayName":  displayName,
		"MagicLinkURL": magicLinkURL,
	}

	subject := h.executeTemplate("email.magic_link.subject", data,
		fmt.Sprintf("Sign in to %s", appName))

	fallbackBody := `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background-color: #f8fafc; color: #1e293b; margin: 0; padding: 40px 20px;">
    <div style="max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 40px;">
        <h1 style="color: #0f172a; margin: 0 0 8px 0; font-size: 24px;">{{.AppName}}</h1>
        <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 20px 0;">
        <h2 style="color: #1e293b; margin-bottom: 16px;">Sign In</h2>
        <p style="color: #475569; line-height: 1.6;">Hi {{.DisplayName}},</p>
        <p style="color: #475569; line-height: 1.6;">Click the button below to sign in to your account:</p>
        <div style="text-align: center; margin: 30px 0;">
            <a href="{{.MagicLinkURL}}" style="display: inline-block; background: #2563eb; color: white; text-decoration: none; padding: 14px 32px; border-radius: 8px; font-weight: 600; font-size: 16px;">Sign In</a>
        </div>
        <p style="color: #94a3b8; font-size: 14px;">If you didn't request this link, you can safely ignore this email.</p>
        <p style="color: #94a3b8; font-size: 14px;">This link will expire in 15 minutes.</p>
    </div>
</body>
</html>`

	return h.send(to, subject, h.executeTemplate("email.magic_link.body", data, fallbackBody))
}

func (h templateHelper) sendInvitationEmail(to, inviterName, tenantName, token string) error {
	inviteURL := fmt.Sprintf("%s/signup?invitation=%s", h.frontendURL, token)
	appName := h.resolveAppName()

	data := map[string]string{
		"AppName":     appName,
		"InviterName": inviterName,
		"TenantName":  tenantName,
		"InviteURL":   inviteURL,
	}

	subject := h.executeTemplate("email.invitation.subject", data,
		fmt.Sprintf("You've been invited to %s", tenantName))

	fallbackBody := `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background-color: #f8fafc; color: #1e293b; margin: 0; padding: 40px 20px;">
    <div style="max-width: 600px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 40px;">
        <h1 style="color: #0f172a; margin: 0 0 8px 0; font-size: 24px;">{{.AppName}}</h1>
        <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 20px 0;">
        <h2 style="color: #1e293b; margin-bottom: 16px;">You've Been Invited</h2>
        <p style="color: #475569; line-height: 1.6;">{{.InviterName}} has invited you to join <strong>{{.TenantName}}</strong>.</p>
        <div style="text-align: center; margin: 30px 0;">
            <a href="{{.InviteURL}}" style="display: inline-block; background: #2563eb; color: white; text-decoration: none; padding: 14px 32px; border-radius: 8px; font-weight: 600; font-size: 16px;">Accept Invitation</a>
        </div>
        <p style="color: #94a3b8; font-size: 14px;">This invitation will expire in 7 days.</p>
    </div>
</body>
</html>`

	return h.send(to, subject, h.executeTemplate("email.invitation.body", data, fallbackBody))
}
