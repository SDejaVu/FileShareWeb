package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

type Share struct {
	Name  string   `json:"name"`
	Path  string   `json:"path"`
	Users []string `json:"users,omitempty"` // пусто — открыта всем без пароля
}

type Config struct {
	Title         string   `json:"title"`
	PublicAddr    string   `json:"public_addr"`
	AdminAddr     string   `json:"admin_addr"`
	AdminUser     string   `json:"admin_user"`
	AdminPassHash string   `json:"admin_pass_hash"`
	Shares        []Share  `json:"shares"`
	HistoryDays   int      `json:"history_days"`
	IdleMinutes   int      `json:"idle_minutes"`
	AllowNets     []string `json:"allow_nets"`
	DenyNets      []string `json:"deny_nets"`
	ShowHidden    bool     `json:"show_hidden"`
	HideLocked    bool     `json:"hide_locked"` // не показывать закрытые папки анонимам
	Users         []User   `json:"users"`

	TranscodeOff       bool   `json:"transcode_off"`
	TranscodeEncoder   string `json:"transcode_encoder"`    // auto | libx264 | h264_nvenc | h264_qsv | h264_amf
	TranscodeMaxHeight int    `json:"transcode_max_height"` // 720 | 1080 | 1440 | 100000 (исходное)
	TranscodeMax       int    `json:"transcode_max"`        // одновременных перекодирований
	FFmpegPath         string `json:"ffmpeg_path"`
	Secret             string `json:"secret"`

	HTTPS HTTPSConfig `json:"https"`
}

// HTTPSConfig — HTTPS через встроенный Caddy с сертификатом Let's Encrypt.
type HTTPSConfig struct {
	Enabled   bool   `json:"enabled"`
	Domain    string `json:"domain"`
	Email     string `json:"email"`
	HTTPPort  int    `json:"http_port"`  // для проверки Let's Encrypt и редиректа на https (обычно 80)
	HTTPSPort int    `json:"https_port"` // обычно 443
}

func defaultConfig() Config {
	c := Config{}
	c.normalize()
	return c
}

func (c *Config) normalize() {
	if c.Title == "" {
		c.Title = "Файловый архив"
	}
	if c.PublicAddr == "" {
		c.PublicAddr = ":8080"
	}
	if c.AdminAddr == "" {
		c.AdminAddr = "127.0.0.1:8090"
	}
	if c.AdminUser == "" {
		c.AdminUser = "admin"
	}
	if c.HistoryDays <= 0 {
		c.HistoryDays = 180
	}
	if c.IdleMinutes <= 0 {
		c.IdleMinutes = 10
	}
	if c.Shares == nil {
		c.Shares = []Share{}
	}
	if c.AllowNets == nil {
		c.AllowNets = []string{}
	}
	if c.DenyNets == nil {
		c.DenyNets = []string{}
	}
	if c.TranscodeEncoder == "" {
		c.TranscodeEncoder = "auto"
	}
	if c.TranscodeMaxHeight <= 0 {
		c.TranscodeMaxHeight = 1080
	}
	if c.TranscodeMax <= 0 {
		c.TranscodeMax = 3
	}
	if c.Users == nil {
		c.Users = []User{}
	}
	if c.Secret == "" {
		c.Secret = newSecret()
	}
	c.HTTPS.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.HTTPS.Domain), "."))
	c.HTTPS.Email = strings.TrimSpace(c.HTTPS.Email)
	if c.HTTPS.HTTPPort <= 0 {
		c.HTTPS.HTTPPort = 80
	}
	if c.HTTPS.HTTPSPort <= 0 {
		c.HTTPS.HTTPSPort = 443
	}
}

func dataDir() string {
	if d := os.Getenv("FILESHARE_DATA"); d != "" {
		return d
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, "FileShareWeb")
	}
	exe, _ := os.Executable()
	return filepath.Join(filepath.Dir(exe), "data")
}

func loadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c := defaultConfig()
		return c, saveConfig(path, c)
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("ошибка в %s: %w", path, err)
	}
	hadSecret := c.Secret != ""
	c.normalize()
	if !hadSecret {
		saveConfig(path, c)
	}
	return c, nil
}

func saveConfig(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// --- пароли (PBKDF2-SHA256) ---

const pbkdfIter = 120000

func hashPassword(p string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	k, _ := pbkdf2.Key(sha256.New, p, salt, pbkdfIter, 32)
	return fmt.Sprintf("pbkdf2$%d$%s$%s", pbkdfIter,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k))
}

func checkPassword(hash, p string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	k, err := pbkdf2.Key(sha256.New, p, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(k, want) == 1
}

// readPasswordFile понимает UTF-8 и UTF-16LE (с BOM, так пишет NSIS).
func readPasswordFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var s string
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		s = string(utf16.Decode(u))
	} else {
		s = strings.TrimPrefix(string(b), "\xEF\xBB\xBF")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// --- сети ---

func parseNets(list []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			ip := net.ParseIP(s)
			if ip == nil {
				return nil, fmt.Errorf("неверный адрес: %s", s)
			}
			if ip.To4() != nil {
				s += "/32"
			} else {
				s += "/128"
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("неверная подсеть: %s", s)
		}
		out = append(out, n)
	}
	return out, nil
}

func validateAddr(a string) error {
	_, p, err := net.SplitHostPort(a)
	if err != nil {
		return fmt.Errorf("неверный адрес %q", a)
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("неверный порт в %q", a)
	}
	return nil
}

func portOf(a string) string {
	_, p, _ := net.SplitHostPort(a)
	return p
}

func isLoopbackAddr(a string) bool {
	h, _, _ := net.SplitHostPort(a)
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
