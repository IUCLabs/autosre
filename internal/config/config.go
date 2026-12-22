// Package config loads autosre configuration from a YAML file with
// environment overrides.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// EnvPrefix namespaces every autosre environment variable, including the
// database ones golib's pg.DSNFromEnv reads (AUTOSRE_DATABASE_URL, AUTOSRE_DBHOST, ...).
const EnvPrefix = "AUTOSRE_"

// Config is the fully resolved configuration. Database credentials are not
// part of it: they come from the environment only, so they never sit in a
// ConfigMap.
type Config struct {
	ListenAddr      string        `yaml:"listen_addr"`
	LogLevel        string        `yaml:"log_level"`
	LogFormat       string        `yaml:"log_format"`
	ShutdownDelay   time.Duration `yaml:"shutdown_delay"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`

	// WebhookToken is the Alertmanager webhook bearer token; env only, empty disables the webhook.
	WebhookToken        string        `yaml:"-"`
	WebhookMaxBodyBytes int64         `yaml:"webhook_max_body_bytes"`
	AlertmanagerURLs    []string      `yaml:"alertmanager_urls"`
	PollInterval        time.Duration `yaml:"poll_interval"`
	PollTimeout         time.Duration `yaml:"poll_timeout"`
	PollReceiver        string        `yaml:"poll_receiver"`

	// IncidentCooldown is how long after a resolve a refire reopens the same incident; 0 never reopens.
	IncidentCooldown time.Duration `yaml:"incident_cooldown"`
	IncidentInterval time.Duration `yaml:"incident_interval"`
}

// minWebhookTokenLen rejects guessable tokens.
const minWebhookTokenLen = 16

// minDuration catches unit typos such as 30ns or 30ms meant as seconds.
const minDuration = time.Second

// Default returns the configuration used when neither file nor environment
// sets a field.
func Default() Config {
	return Config{
		ListenAddr:      ":8080",
		LogLevel:        "info",
		LogFormat:       "json",
		ShutdownDelay:   5 * time.Second,
		ShutdownTimeout: 30 * time.Second,

		WebhookMaxBodyBytes: 4 << 20,
		PollInterval:        time.Minute,
		PollTimeout:         10 * time.Second,

		IncidentCooldown: 30 * time.Minute,
		IncidentInterval: 10 * time.Second,
	}
}

// Load reads path (skipped when empty), then applies environment overrides
// from lookup, then validates. lookup is os.LookupEnv outside tests.
func Load(path string, lookup func(string) (string, bool)) (Config, error) {
	cfg := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config: %w", err)
		}
		if err := decode(b, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	if err := applyEnv(&cfg, lookup); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decode rejects unknown keys so a typo in the ConfigMap fails startup
// instead of being silently ignored.
func decode(b []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func applyEnv(cfg *Config, lookup func(string) (string, bool)) error {
	if v, ok := lookup(EnvPrefix + "LISTEN_ADDR"); ok && v != "" {
		cfg.ListenAddr = v
	}
	if v, ok := lookup(EnvPrefix + "LOG_LEVEL"); ok && v != "" {
		cfg.LogLevel = v
	}
	if v, ok := lookup(EnvPrefix + "LOG_FORMAT"); ok && v != "" {
		cfg.LogFormat = v
	}
	if v, ok := lookup(EnvPrefix + "WEBHOOK_TOKEN"); ok {
		cfg.WebhookToken = strings.TrimSpace(v)
	}
	if v, ok := lookup(EnvPrefix + "WEBHOOK_MAX_BODY_BYTES"); ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid %sWEBHOOK_MAX_BODY_BYTES: %w", EnvPrefix, err)
		}
		cfg.WebhookMaxBodyBytes = n
	}
	if v, ok := lookup(EnvPrefix + "ALERTMANAGER_URLS"); ok && v != "" {
		cfg.AlertmanagerURLs = nil
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				cfg.AlertmanagerURLs = append(cfg.AlertmanagerURLs, u)
			}
		}
	}
	if v, ok := lookup(EnvPrefix + "POLL_RECEIVER"); ok && v != "" {
		cfg.PollReceiver = v
	}
	for name, dst := range map[string]*time.Duration{
		"SHUTDOWN_DELAY":    &cfg.ShutdownDelay,
		"SHUTDOWN_TIMEOUT":  &cfg.ShutdownTimeout,
		"POLL_INTERVAL":     &cfg.PollInterval,
		"POLL_TIMEOUT":      &cfg.PollTimeout,
		"INCIDENT_COOLDOWN": &cfg.IncidentCooldown,
		"INCIDENT_INTERVAL": &cfg.IncidentInterval,
	} {
		if err := envDuration(lookup, name, dst); err != nil {
			return err
		}
	}
	return nil
}

func envDuration(lookup func(string) (string, bool), name string, dst *time.Duration) error {
	v, ok := lookup(EnvPrefix + name)
	if !ok || v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("invalid %s%s: %w", EnvPrefix, name, err)
	}
	*dst = d
	return nil
}

// Validate reports the first invalid field.
func (c Config) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen_addr must not be empty")
	}
	if _, err := c.SlogLevel(); err != nil {
		return err
	}
	switch c.LogFormat {
	case "json", "text":
	default:
		return fmt.Errorf("log_format must be json or text, got %q", c.LogFormat)
	}
	if c.ShutdownDelay != 0 && c.ShutdownDelay < minDuration {
		return fmt.Errorf("shutdown_delay must be 0 or at least %s, got %s", minDuration, c.ShutdownDelay)
	}
	if c.ShutdownTimeout < minDuration {
		return fmt.Errorf("shutdown_timeout must be at least %s, got %s", minDuration, c.ShutdownTimeout)
	}
	if err := c.validateInbox(); err != nil {
		return err
	}
	return c.validateIncidents()
}

// maxIncidentCooldown catches unit slips such as 30h meant as 30m, which would fold unrelated outages into one incident.
const maxIncidentCooldown = 7 * 24 * time.Hour

func (c Config) validateIncidents() error {
	if c.IncidentCooldown != 0 && (c.IncidentCooldown < minDuration || c.IncidentCooldown > maxIncidentCooldown) {
		return fmt.Errorf("incident_cooldown must be 0 or between %s and %s, got %s", minDuration, maxIncidentCooldown, c.IncidentCooldown)
	}
	if c.IncidentInterval < minDuration {
		return fmt.Errorf("incident_interval must be at least %s, got %s", minDuration, c.IncidentInterval)
	}
	return nil
}

func (c Config) validateInbox() error {
	if c.WebhookToken != "" && len(c.WebhookToken) < minWebhookTokenLen {
		return fmt.Errorf("%sWEBHOOK_TOKEN must be at least %d characters", EnvPrefix, minWebhookTokenLen)
	}
	if c.WebhookMaxBodyBytes < 1024 {
		return fmt.Errorf("webhook_max_body_bytes must be at least 1024, got %d", c.WebhookMaxBodyBytes)
	}
	for i, raw := range c.AlertmanagerURLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.User != nil {
			return fmt.Errorf("alertmanager_urls[%d] must be an http(s) base URL without query or credentials", i)
		}
	}
	if c.PollInterval < minDuration {
		return fmt.Errorf("poll_interval must be at least %s, got %s", minDuration, c.PollInterval)
	}
	if c.PollTimeout < minDuration || c.PollTimeout > c.PollInterval {
		return fmt.Errorf("poll_timeout must be between %s and poll_interval, got %s", minDuration, c.PollTimeout)
	}
	if _, err := regexp.Compile(c.PollReceiver); err != nil {
		return fmt.Errorf("poll_receiver is not a valid regexp: %w", err)
	}
	return nil
}

// SlogLevel parses LogLevel.
func (c Config) SlogLevel() (slog.Level, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(strings.ToLower(c.LogLevel))); err != nil {
		return 0, fmt.Errorf("log_level must be debug, info, warn or error, got %q", c.LogLevel)
	}
	return l, nil
}

// Logger builds the process logger described by the config.
func (c Config) Logger(w io.Writer) (*slog.Logger, error) {
	level, err := c.SlogLevel()
	if err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{Level: level}
	if c.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(w, opts)), nil
	}
	return slog.New(slog.NewJSONHandler(w, opts)), nil
}
