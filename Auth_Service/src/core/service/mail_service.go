package service

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"auth/pkg"

	"go.uber.org/zap"
)

type SMTPMailConfig struct {
	Host               string
	Port               int
	Username           string
	Password           string
	FromEmail          string
	FromName           string
	FrontendBaseURL    string
	UseTLS             bool
	UseStartTLS        bool
	InsecureSkipVerify bool
	Timeout            time.Duration
}

type SMTPMailService struct {
	cfg    SMTPMailConfig
	logger *zap.Logger
}

// NewSMTPMailService создаёт SMTP-отправитель после проверки адреса сервера, порта,
// отправителя и базового URL интерфейса. При неположительном Timeout использует десять секунд.
func NewSMTPMailService(cfg SMTPMailConfig, logger *zap.Logger) (*SMTPMailService, error) {

	if cfg.Host == "" {
		return nil, fmt.Errorf("mail_service: host is empty")
	}

	if cfg.Port <= 0 {
		return nil, fmt.Errorf("mail_service: invalid port")
	}

	if cfg.FromEmail == "" {
		return nil, fmt.Errorf("mail_service: from email is empty")
	}

	if cfg.FrontendBaseURL == "" {
		return nil, fmt.Errorf("mail_service: frontend base url is empty")
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}

	return &SMTPMailService{
		cfg:    cfg,
		logger: logger,
	}, nil
}

// SendVerificationEmail формирует текстовое и HTML-письмо со ссылкой /verify-email
// и переданным токеном, затем отправляет его через SMTP.
func (s *SMTPMailService) SendVerificationEmail(ctx context.Context, toEmail string, token string) error {
	logger := s.logger.With(pkg.RequestIDField(ctx))

	logger.Info("send verification email")

	verifyURL, err := s.buildURL(ctx, "/verify-email", map[string]string{
		"token": token,
	})

	if err != nil {
		logger.Error("build verification email url", pkg.ErrorClassField(err))
		return fmt.Errorf("mail_service: SendVerificationEmail(): build url: %w", err)
	}

	subject := "Подтверждение электронной почты"

	textBody := fmt.Sprintf(
		"Подтверди свою электронную почту, перейдя по ссылке:\n\n%s\n\nЕсли ты не запрашивал это письмо, просто проигнорируй его.",
		verifyURL,
	)

	htmlBody := fmt.Sprintf(`
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Подтверждение почты</title>
</head>
<body>
  <p>Подтверди свою электронную почту, нажав на кнопку ниже.</p>
  <p><a href="%s" target="_blank" rel="noopener noreferrer">Подтвердить почту</a></p>
  <p>Если кнопка не работает, открой ссылку вручную:</p>
  <p>%s</p>
  <p>Если ты не запрашивал это письмо, просто проигнорируй его.</p>
</body>
</html>`, verifyURL, verifyURL)

	logger.Info("send verification email successfully")

	return s.send(ctx, []string{toEmail}, subject, textBody, htmlBody)
}

// SendPasswordResetEmail отправляет текстовую и HTML-версии письма со ссылкой
// /reset-password и токеном сброса. Ошибки построения ссылки и SMTP возвращает вызывающему.
func (s *SMTPMailService) SendPasswordResetEmail(ctx context.Context, toEmail string, token string) error {
	logger := s.logger.With(pkg.RequestIDField(ctx))

	logger.Info("send password reset email")

	resetURL, err := s.buildURL(ctx, "/reset-password", map[string]string{
		"token": token,
	})

	if err != nil {
		logger.Error("build reset password email url", pkg.ErrorClassField(err))
		return fmt.Errorf("mail_service: SendPasswordResetEmail(): build url: %w", err)
	}

	subject := "Сброс пароля"

	textBody := fmt.Sprintf(
		"Чтобы сбросить пароль, перейди по ссылке:\n\n%s\n\nЕсли ты не запрашивал сброс пароля, просто проигнорируй это письмо.",
		resetURL,
	)

	htmlBody := fmt.Sprintf(`
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <title>Сброс пароля</title>
</head>
<body>
  <p>Чтобы сбросить пароль, нажми на кнопку ниже.</p>
  <p><a href="%s" target="_blank" rel="noopener noreferrer">Сбросить пароль</a></p>
  <p>Если кнопка не работает, открой ссылку вручную:</p>
  <p>%s</p>
  <p>Если ты не запрашивал сброс пароля, просто проигнорируй это письмо.</p>
</body>
</html>`, resetURL, resetURL)

	logger.Info("send password reset email successfully")

	return s.send(ctx, []string{toEmail}, subject, textBody, htmlBody)
}

// buildURL дополняет FrontendBaseURL путём и URL-кодированными параметрами.
// Существующие параметры сохраняет; одноимённые значения заменяет переданными.
func (s *SMTPMailService) buildURL(ctx context.Context, path string, params map[string]string) (string, error) {
	logger := s.logger.With(pkg.RequestIDField(ctx))

	logger.Info("build url")

	base, err := url.Parse(strings.TrimRight(s.cfg.FrontendBaseURL, "/"))

	if err != nil {
		logger.Error("build url", pkg.ErrorClassField(err))
		return "", fmt.Errorf("invalid frontend base url: %w", err)
	}

	base.Path = strings.TrimRight(base.Path, "/") + path

	q := base.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	base.RawQuery = q.Encode()

	logger.Info("build url successfully")

	return base.String(), nil
}

// send собирает MIME-сообщение и передаёт его SMTP-серверу.
// Возвращает ошибку с указанием этапа сборки или отправки.
func (s *SMTPMailService) send(ctx context.Context, to []string, subject string, textBody string, htmlBody string) error {
	logger := s.logger.With(pkg.RequestIDField(ctx))

	logger.Info("send email")

	msg, err := s.buildMessage(to, subject, textBody, htmlBody)

	if err != nil {
		return fmt.Errorf("mail_service: send(): build message: %w", err)
	}

	if err := s.sendSMTP(ctx, to, msg); err != nil {
		return fmt.Errorf("mail_service: send(): smtp send failed: %w", err)
	}

	logger.Info("send email successfully")

	return nil
}

// buildMessage собирает multipart/alternative с текстом и HTML в UTF-8.
// Кодирует тему и отображаемое имя отправителя MIME Q-кодированием; сеть не использует.
func (s *SMTPMailService) buildMessage(to []string, subject string, textBody string, htmlBody string) ([]byte, error) {

	boundary := fmt.Sprintf("mixed_%d", time.Now().UnixNano())

	fromHeader := s.cfg.FromEmail

	if s.cfg.FromName != "" {
		fromHeader = fmt.Sprintf("%s <%s>", mime.QEncoding.Encode("UTF-8", s.cfg.FromName), s.cfg.FromEmail)
	}

	subjectHeader := mime.QEncoding.Encode("UTF-8", subject)

	var sb strings.Builder

	fmt.Fprintf(&sb, "From: %s\r\n", fromHeader)
	fmt.Fprintf(&sb, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&sb, "Subject: %s\r\n", subjectHeader)
	sb.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&sb, "Content-Type: multipart/alternative; boundary=%q\r\n", boundary)
	sb.WriteString("\r\n")

	fmt.Fprintf(&sb, "--%s\r\n", boundary)
	sb.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	sb.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	sb.WriteString("\r\n")
	sb.WriteString(textBody)
	sb.WriteString("\r\n")

	fmt.Fprintf(&sb, "--%s\r\n", boundary)
	sb.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	sb.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	sb.WriteString("\r\n")
	sb.WriteString(htmlBody)
	sb.WriteString("\r\n")

	fmt.Fprintf(&sb, "--%s--\r\n", boundary)

	return []byte(sb.String()), nil
}

// sendSMTP устанавливает SMTP-соединение, при настройке включает TLS или STARTTLS,
// выполняет аутентификацию и отправляет сообщение каждому адресату. Закрывает соединение;
// при требуемом, но недоступном STARTTLS возвращает ошибку.
func (s *SMTPMailService) sendSMTP(ctx context.Context, to []string, msg []byte) error {
	logger := s.logger.With(pkg.RequestIDField(ctx))

	logger.Info(" sendSMTP")

	addr := fmt.Sprintf("%s:%d", s.cfg.Host, s.cfg.Port)

	dialer := &net.Dialer{
		Timeout: s.cfg.Timeout,
	}

	var conn net.Conn
	var err error

	if s.cfg.UseTLS {
		tlsConfig := &tls.Config{
			ServerName:         s.cfg.Host,
			InsecureSkipVerify: s.cfg.InsecureSkipVerify,
		}

		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsConfig)

		if err != nil {
			logger.Warn("smtp send failed", zap.String("stage", "tls dial"), pkg.ErrorClassField(err))
			return fmt.Errorf("tls dial: %w", err)
		}

	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)

		if err != nil {
			logger.Warn("smtp send failed", zap.String("stage", "dial"), pkg.ErrorClassField(err))
			return fmt.Errorf("dial: %w", err)
		}

	}

	client, err := smtp.NewClient(conn, s.cfg.Host)

	if err != nil {
		_ = conn.Close()
		logger.Warn("smtp send failed", zap.String("stage", "new smtp client"), pkg.ErrorClassField(err))
		return fmt.Errorf("new smtp client: %w", err)
	}

	defer func() {
		_ = client.Close()
	}()

	if !s.cfg.UseTLS && s.cfg.UseStartTLS {
		ok, _ := client.Extension("STARTTLS")

		if !ok {
			logger.Warn("smtp send failed: no STARTTLS")
			return errors.New("smtp server does not support STARTTLS")
		}

		tlsConfig := &tls.Config{
			ServerName:         s.cfg.Host,
			InsecureSkipVerify: s.cfg.InsecureSkipVerify,
		}

		if err = client.StartTLS(tlsConfig); err != nil {
			logger.Warn("smtp send failed", zap.String("stage", "starttls"), pkg.ErrorClassField(err))
			return fmt.Errorf("starttls: %w", err)
		}

	}

	if s.cfg.Username != "" {
		auth := smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)

		if err = client.Auth(auth); err != nil {
			logger.Warn("smtp send failed", zap.String("stage", "smtp auth"), pkg.ErrorClassField(err))
			return fmt.Errorf("smtp auth: %w", err)
		}

	}

	if err = client.Mail(s.cfg.FromEmail); err != nil {
		logger.Warn("smtp send failed", zap.String("stage", "smtp mail from"), pkg.ErrorClassField(err))
		return fmt.Errorf("smtp mail from: %w", err)
	}

	for _, recipient := range to {

		if err = client.Rcpt(recipient); err != nil {
			logger.Warn("smtp send failed", zap.String("stage", "smtp rcpt to"), pkg.ErrorClassField(err))
			return fmt.Errorf("smtp rcpt to: %w", err)
		}

	}

	w, err := client.Data()

	if err != nil {
		logger.Warn("smtp send failed", zap.String("stage", "smtp data"), pkg.ErrorClassField(err))
		return fmt.Errorf("smtp data: %w", err)
	}

	if _, err = w.Write(msg); err != nil {
		_ = w.Close()
		logger.Warn("smtp send failed", zap.String("stage", "smtp write message"), pkg.ErrorClassField(err))
		return fmt.Errorf("smtp write message: %w", err)
	}

	if err = w.Close(); err != nil {
		logger.Warn("smtp send failed", zap.String("stage", "smtp close writer"), pkg.ErrorClassField(err))
		return fmt.Errorf("smtp close writer: %w", err)
	}

	if err = client.Quit(); err != nil {
		logger.Warn("smtp send failed", zap.String("stage", "smtp quit"), pkg.ErrorClassField(err))
		return fmt.Errorf("smtp quit: %w", err)
	}

	return nil
}
