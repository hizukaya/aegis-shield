package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

//go:embed dashboard.html
var dashboardHTML string

const (
	APP_VERSION    = "2.1 Ultimate Pro"
	LICENSE_SECRET = "AEGIS_PONGSAKORN_SECRET_2026_V1"
	BACKUP_FILE    = "dns_backup.json"
	LICENSE_FILE   = "license.key"
	CUSTOM_WL_FILE = "data/whitelist.txt"
	CUSTOM_BL_FILE = "data/blacklist.txt"
	REWRITES_FILE  = "data/rewrites.json"
	SETTINGS_FILE  = "data/settings.json"
	HOSTS_FILE     = "data/hosts.txt"
)

// ==================== DATA STRUCTURES ====================

type DNSBackupRecord struct {
	InterfaceIndex int      `json:"index"`
	InterfaceName  string   `json:"name"`
	IsDHCP         bool     `json:"is_dhcp"`
	OriginalDNS    []string `json:"original_dns"`
}

type QueryLog struct {
	Time       string `json:"time"`
	Domain     string `json:"domain"`
	QType      string `json:"type"`
	Status     string `json:"status"` // "BLOCKED", "ALLOWED", "CACHED", "SAFESEARCH", "REWRITE"
	DurationMs int64  `json:"duration_ms"`
	Reason     string `json:"reason,omitempty"`
}

type CacheItem struct {
	Msg       *dns.Msg
	ExpiresAt time.Time
}

type CategoryState struct {
	Malware   bool `json:"malware"`
	Gambling  bool `json:"gambling"`
	Adult     bool `json:"adult"`
	Telemetry bool `json:"telemetry"`
	Crypto    bool `json:"crypto"`
}

type AppSettings struct {
	CurrentPreset      string `json:"current_preset"`       // "standard", "gaming", "family", "stealth"
	UpstreamMode       string `json:"upstream_mode"`        // "doh" or "udp"
	SelectedDoH        string `json:"selected_doh"`         // "cloudflare", "google", "quad9", "adguard"
	ParallelMode       bool   `json:"parallel_mode"`        // race fastest responder
	SafeSearch         bool   `json:"safesearch"`           // force safe search
	BlocklistSourceURL string `json:"blocklist_source_url"` // online hosts list URL
	LastHostsUpdate    string `json:"last_hosts_update"`
}

type TopBlockedItem struct {
	Domain string `json:"domain"`
	Count  uint64 `json:"count"`
}

type BenchmarkResult struct {
	Name      string `json:"name"`
	Endpoint  string `json:"endpoint"`
	Type      string `json:"type"` // "DoH" or "UDP"
	LatencyMs int64  `json:"latency_ms"`
	Status    string `json:"status"` // "online" or "timeout"
}

// ==================== GLOBAL STATE ====================

var (
	// Statistics
	totalQueries      atomic.Uint64
	blockedQueries    atomic.Uint64
	cachedQueries     atomic.Uint64
	safeSearchQueries atomic.Uint64
	rewriteQueries    atomic.Uint64
	startTime         = time.Now()

	// Protection State
	isProtectionPaused atomic.Bool
	pauseMutex         sync.Mutex
	pauseUntilTime     time.Time

	// License State
	licenseMutex sync.RWMutex
	isPremium    = false
	licenseOwner = ""
	licenseKey   = ""

	// Settings State
	settingsMutex sync.RWMutex
	currentSettings = AppSettings{
		CurrentPreset:      "standard",
		UpstreamMode:       "doh",
		SelectedDoH:        "cloudflare",
		ParallelMode:       true,
		SafeSearch:         true,
		BlocklistSourceURL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		LastHostsUpdate:    "เริ่มต้นระบบ",
	}

	// Top Blocked Domains Tracker
	topBlockedMutex   sync.RWMutex
	topBlockedDomains = make(map[string]uint64)

	// Domain Rules
	rulesMutex      sync.RWMutex
	blockedDomains  = make(map[string]bool)
	customBlacklist = make(map[string]bool)
	customWhitelist = make(map[string]bool)

	// Local DNS Rewrites
	rewritesMutex sync.RWMutex
	localRewrites = make(map[string]string)

	// Category Filtering
	categoryMutex sync.RWMutex
	categories    = CategoryState{
		Malware:   true,
		Gambling:  false,
		Adult:     false,
		Telemetry: true,
		Crypto:    true,
	}

	// In-memory DNS Cache
	cacheMutex sync.RWMutex
	dnsCache   = make(map[string]*CacheItem)

	// In-memory Query Logs (ring buffer of last 100 queries)
	logMutex  sync.RWMutex
	queryLogs = make([]QueryLog, 0, 100)

	// Network backup
	networkMutex sync.Mutex
	savedBackups []DNSBackupRecord

	// Upstream DNS servers (Traditional UDP/TCP)
	upstreamDNS = []string{"1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	dnsClient   = &dns.Client{
		Timeout: 2 * time.Second,
	}

	// Hardcoded Bootstrap IPs for DoH endpoints to eliminate recursive DNS deadlocks
	bootstrapIPs = map[string][]string{
		"cloudflare-dns.com":   {"1.1.1.1", "1.0.0.1"},
		"dns.google":           {"8.8.8.8", "8.8.4.4"},
		"dns.quad9.net":        {"9.9.9.9", "149.112.112.112"},
		"dns.adguard-dns.com":  {"94.140.14.14", "94.140.15.15"},
	}

	dohEndpoints = map[string]string{
		"cloudflare": "https://cloudflare-dns.com/dns-query",
		"google":     "https://dns.google/dns-query",
		"quad9":      "https://dns.quad9.net/dns-query",
		"adguard":    "https://dns.adguard-dns.com/dns-query",
	}

	// Custom HTTP Client for DoH with Bootstrap DNS IP Resolution
	dohHttpClient = createDoHHttpClient()
)

// createDoHHttpClient builds an optimized HTTP/2 client that connects directly to bootstrap IPs
func createDoHHttpClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   2 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err == nil {
				if ips, ok := bootstrapIPs[host]; ok && len(ips) > 0 {
					// Use direct bootstrap IP (bypasses local DNS interception)
					return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0], port))
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: false},
	}

	return &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
	}
}

// ==================== LOGGING UTILITY ====================

func addQueryLog(domain, qtype, status, reason string, durMs int64) {
	logMutex.Lock()
	defer logMutex.Unlock()

	item := QueryLog{
		Time:       time.Now().Format("15:04:05"),
		Domain:     domain,
		QType:      qtype,
		Status:     status,
		DurationMs: durMs,
		Reason:     reason,
	}

	if len(queryLogs) >= 100 {
		queryLogs = queryLogs[1:]
	}
	queryLogs = append(queryLogs, item)
}

func recordBlockedDomain(domain string) {
	topBlockedMutex.Lock()
	defer topBlockedMutex.Unlock()
	topBlockedDomains[domain]++
}

func getTopBlocked(limit int) []TopBlockedItem {
	topBlockedMutex.RLock()
	defer topBlockedMutex.RUnlock()

	items := make([]TopBlockedItem, 0, len(topBlockedDomains))
	for d, c := range topBlockedDomains {
		items = append(items, TopBlockedItem{Domain: d, Count: c})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Count > items[j].Count
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}

// ==================== LICENSE SYSTEM ====================

func GenerateLicenseKey(customerName string) string {
	safeName := strings.ToUpper(strings.TrimSpace(customerName))
	safeName = strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, safeName)
	if len(safeName) == 0 {
		safeName = "USER"
	}
	if len(safeName) > 12 {
		safeName = safeName[:12]
	}

	saltBytes := make([]byte, 4)
	rand.Read(saltBytes)
	salt := strings.ToUpper(hex.EncodeToString(saltBytes))

	payload := fmt.Sprintf("AEGIS-PRO-%s-%s", safeName, salt)
	hasher := sha256.New()
	hasher.Write([]byte(payload + ":" + LICENSE_SECRET))
	fullHash := strings.ToUpper(hex.EncodeToString(hasher.Sum(nil)))
	sig := fullHash[:12]

	return fmt.Sprintf("%s-%s", payload, sig)
}

func VerifyLicenseKey(key string) (bool, string) {
	key = strings.ToUpper(strings.TrimSpace(key))
	parts := strings.Split(key, "-")
	if len(parts) != 5 || parts[0] != "AEGIS" || parts[1] != "PRO" {
		return false, ""
	}

	customer := parts[2]
	salt := parts[3]
	givenSig := parts[4]

	payload := fmt.Sprintf("AEGIS-PRO-%s-%s", customer, salt)
	hasher := sha256.New()
	hasher.Write([]byte(payload + ":" + LICENSE_SECRET))
	fullHash := strings.ToUpper(hex.EncodeToString(hasher.Sum(nil)))
	expectedSig := fullHash[:12]

	if givenSig == expectedSig {
		return true, customer
	}
	return false, ""
}

func loadLicense() {
	licenseMutex.Lock()
	defer licenseMutex.Unlock()

	data, err := os.ReadFile(LICENSE_FILE)
	if err != nil {
		isPremium = false
		licenseOwner = ""
		licenseKey = ""
		return
	}

	rawKey := strings.TrimSpace(string(data))
	valid, owner := VerifyLicenseKey(rawKey)
	if valid {
		isPremium = true
		licenseOwner = owner
		licenseKey = rawKey
		log.Printf("🌟 License Premium Active: Owner = %s\n", owner)
	} else {
		isPremium = false
		licenseOwner = ""
		licenseKey = ""
	}
}

// ==================== SETTINGS & CONFIG ====================

func loadSettings() {
	settingsMutex.Lock()
	defer settingsMutex.Unlock()

	data, err := os.ReadFile(SETTINGS_FILE)
	if err == nil {
		var s AppSettings
		if err := json.Unmarshal(data, &s); err == nil {
			if s.UpstreamMode == "" {
				s.UpstreamMode = "doh"
			}
			if s.SelectedDoH == "" {
				s.SelectedDoH = "cloudflare"
			}
			if s.CurrentPreset == "" {
				s.CurrentPreset = "standard"
			}
			currentSettings = s
			log.Println("⚙️ โหลดการตั้งค่าสำเร็จ (Upstream:", s.UpstreamMode, "| DoH:", s.SelectedDoH, "| SafeSearch:", s.SafeSearch, ")")
			return
		}
	}
	saveSettingsLocked()
}

func saveSettingsLocked() {
	os.MkdirAll("data", 0755)
	data, _ := json.MarshalIndent(currentSettings, "", "  ")
	os.WriteFile(SETTINGS_FILE, data, 0644)
}

func saveSettings() {
	settingsMutex.Lock()
	defer settingsMutex.Unlock()
	saveSettingsLocked()
}

// ==================== RULES & LOCAL REWRITES ====================

func loadBlocklist(path string) int {
	f, err := os.Open(path)
	if err != nil {
		log.Println("⚠️ ไม่พบไฟล์ blocklist หลัก:", err)
		return 0
	}
	defer f.Close()

	rulesMutex.Lock()
	defer rulesMutex.Unlock()

	newBlocked := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		domain := ""
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
			domain = fields[1]
		} else if len(fields) == 1 && !strings.Contains(fields[0], " ") {
			domain = fields[0]
		}

		domain = strings.ToLower(strings.TrimSuffix(domain, "."))
		if domain != "" && domain != "localhost" && domain != "broadcasthost" && domain != "local" && !strings.Contains(domain, "::") {
			newBlocked[domain] = true
			count++
		}
	}
	blockedDomains = newBlocked
	log.Printf("✅ โหลด Blocklist สำเร็จ: %d โดเมน\n", count)
	return count
}

func loadCustomRules() {
	rulesMutex.Lock()
	defer rulesMutex.Unlock()

	// Whitelist
	if f, err := os.Open(CUSTOM_WL_FILE); err == nil {
		s := bufio.NewScanner(f)
		for s.Scan() {
			d := strings.ToLower(strings.TrimSpace(s.Text()))
			if d != "" && !strings.HasPrefix(d, "#") {
				customWhitelist[d] = true
			}
		}
		f.Close()
	}

	// Blacklist
	if f, err := os.Open(CUSTOM_BL_FILE); err == nil {
		s := bufio.NewScanner(f)
		for s.Scan() {
			d := strings.ToLower(strings.TrimSpace(s.Text()))
			if d != "" && !strings.HasPrefix(d, "#") {
				customBlacklist[d] = true
			}
		}
		f.Close()
	}

	// Local Rewrites
	rewritesMutex.Lock()
	defer rewritesMutex.Unlock()
	if data, err := os.ReadFile(REWRITES_FILE); err == nil {
		json.Unmarshal(data, &localRewrites)
	}
}

func saveCustomRules() {
	rulesMutex.RLock()
	defer rulesMutex.RUnlock()

	os.MkdirAll("data", 0755)

	if f, err := os.Create(CUSTOM_WL_FILE); err == nil {
		for d := range customWhitelist {
			f.WriteString(d + "\n")
		}
		f.Close()
	}

	if f, err := os.Create(CUSTOM_BL_FILE); err == nil {
		for d := range customBlacklist {
			f.WriteString(d + "\n")
		}
		f.Close()
	}

	rewritesMutex.RLock()
	rwData, _ := json.MarshalIndent(localRewrites, "", "  ")
	rewritesMutex.RUnlock()
	os.WriteFile(REWRITES_FILE, rwData, 0644)
}

// Category heuristics
func matchesCategory(domain string) (bool, string) {
	categoryMutex.RLock()
	defer categoryMutex.RUnlock()

	if categories.Gambling {
		gamblingKeywords := []string{"bet", "casino", "slot", "baccarat", "ufabet", "sbobet", "w88", "fun88", "poker", "lotto", "pgslot", "joker123"}
		for _, kw := range gamblingKeywords {
			if strings.Contains(domain, kw) {
				return true, "การพนัน (Gambling)"
			}
		}
	}

	if categories.Adult {
		adultKeywords := []string{"porn", "xxx", "xvideos", "xnxx", "pornhub", "onlyfans", "sex", "erotic", "jav", "redtube"}
		for _, kw := range adultKeywords {
			if strings.Contains(domain, kw) {
				return true, "เนื้อหาผู้ใหญ่ (Adult 18+)"
			}
		}
	}

	if categories.Telemetry {
		telemetryKeywords := []string{"telemetry", "vortex.data.microsoft.com", "browser.pipe.aria.microsoft.com", "diagnostics", "crashlytics", "app-measurement.com"}
		for _, kw := range telemetryKeywords {
			if strings.Contains(domain, kw) {
				return true, "ตัวติดตามระบบ (Telemetry)"
			}
		}
	}

	if categories.Crypto {
		cryptoKeywords := []string{"coinhive", "coin-hive", "cryptoloot", "minr", "coinimp", "jsecoin", "webminer"}
		for _, kw := range cryptoKeywords {
			if strings.Contains(domain, kw) {
				return true, "สคริปต์ขุดเหรียญ (Crypto Miner)"
			}
		}
	}

	return false, ""
}

// Check if domain is blocked
func checkBlocked(name string) (bool, string) {
	if isProtectionPaused.Load() {
		pauseMutex.Lock()
		if time.Now().After(pauseUntilTime) {
			isProtectionPaused.Store(false)
		} else {
			pauseMutex.Unlock()
			return false, ""
		}
		pauseMutex.Unlock()
	}

	n := strings.ToLower(strings.TrimSuffix(name, "."))

	rulesMutex.RLock()
	defer rulesMutex.RUnlock()

	// 1. Whitelist has top priority (always allow)
	temp := n
	for {
		if customWhitelist[temp] {
			return false, ""
		}
		idx := strings.Index(temp, ".")
		if idx < 0 {
			break
		}
		temp = temp[idx+1:]
	}

	// 2. Custom Blacklist has second priority
	temp = n
	for {
		if customBlacklist[temp] {
			return true, "บัญชีดำส่วนตัว (Custom Blacklist)"
		}
		idx := strings.Index(temp, ".")
		if idx < 0 {
			break
		}
		temp = temp[idx+1:]
	}

	// 3. Category matching (Pro tier)
	if isPremium {
		if matched, reason := matchesCategory(n); matched {
			return true, reason
		}
	}

	// 4. StevenBlack hosts list
	temp = n
	for {
		if blockedDomains[temp] {
			return true, "โฆษณา/ตัวติดตาม (StevenBlack Hosts)"
		}
		idx := strings.Index(temp, ".")
		if idx < 0 {
			break
		}
		temp = temp[idx+1:]
	}

	return false, ""
}

// ==================== SAFESEARCH & REWRITES ====================

func isGoogleDomain(n string) bool {
	if n == "google.com" || strings.HasSuffix(n, ".google.com") {
		return true
	}
	// Country-code Google domains (e.g., google.co.th, google.co.uk)
	if strings.HasPrefix(n, "google.") || strings.Contains(n, ".google.") {
		return true
	}
	return false
}

func isYouTubeDomain(n string) bool {
	ytList := []string{
		"youtube.com", "www.youtube.com", "m.youtube.com",
		"youtubei.googleapis.com", "youtube-nocookie.com",
	}
	for _, yt := range ytList {
		if n == yt || strings.HasSuffix(n, "."+yt) {
			return true
		}
	}
	return false
}

// checkSafeSearch inspects and rewrites search queries to strict SafeSearch IPs
func checkSafeSearch(name string, qtype uint16) (*dns.Msg, bool) {
	settingsMutex.RLock()
	enabled := currentSettings.SafeSearch
	settingsMutex.RUnlock()

	if !enabled {
		return nil, false
	}

	n := strings.ToLower(strings.TrimSuffix(name, "."))

	// 1. Google SafeSearch (forcesafesearch.google.com -> 216.239.38.120)
	if isGoogleDomain(n) {
		msg := new(dns.Msg)
		msg.Authoritative = true
		msg.RecursionAvailable = true
		if qtype == dns.TypeA {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("216.239.38.120"),
			})
			return msg, true
		} else if qtype == dns.TypeAAAA {
			msg.Answer = append(msg.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
				AAAA: net.ParseIP("2001:4860:4806::78"),
			})
			return msg, true
		}
	}

	// 2. YouTube SafeSearch (restrict.youtube.com -> 216.239.38.119)
	if isYouTubeDomain(n) {
		msg := new(dns.Msg)
		msg.Authoritative = true
		msg.RecursionAvailable = true
		if qtype == dns.TypeA {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("216.239.38.119"),
			})
			return msg, true
		} else if qtype == dns.TypeAAAA {
			msg.Answer = append(msg.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
				AAAA: net.ParseIP("2001:4860:4806::77"),
			})
			return msg, true
		}
	}

	// 3. Bing SafeSearch (strict.bing.com -> 204.79.197.220)
	if n == "bing.com" || strings.HasSuffix(n, ".bing.com") {
		msg := new(dns.Msg)
		msg.Authoritative = true
		msg.RecursionAvailable = true
		if qtype == dns.TypeA {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("204.79.197.220"),
			})
			return msg, true
		}
	}

	// 4. DuckDuckGo SafeSearch (safe.duckduckgo.com -> 52.142.124.215)
	if n == "duckduckgo.com" || strings.HasSuffix(n, ".duckduckgo.com") {
		msg := new(dns.Msg)
		msg.Authoritative = true
		msg.RecursionAvailable = true
		if qtype == dns.TypeA {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("52.142.124.215"),
			})
			return msg, true
		}
	}

	return nil, false
}

// checkLocalRewrite checks custom local mappings
func checkLocalRewrite(name string, qtype uint16) (*dns.Msg, bool) {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	rewritesMutex.RLock()
	targetIP, exists := localRewrites[n]
	rewritesMutex.RUnlock()

	if !exists {
		return nil, false
	}

	ip := net.ParseIP(targetIP)
	if ip == nil {
		return nil, false
	}

	msg := new(dns.Msg)
	msg.Authoritative = true
	msg.RecursionAvailable = true

	if ip.To4() != nil && qtype == dns.TypeA {
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   ip.To4(),
		})
		return msg, true
	} else if ip.To16() != nil && qtype == dns.TypeAAAA {
		msg.Answer = append(msg.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: ip.To16(),
		})
		return msg, true
	}

	return nil, false
}

// ==================== DNS CACHE ====================

func getFromCache(key string) *dns.Msg {
	cacheMutex.RLock()
	defer cacheMutex.RUnlock()

	item, exists := dnsCache[key]
	if !exists {
		return nil
	}
	if time.Now().After(item.ExpiresAt) {
		return nil
	}
	return item.Msg.Copy()
}

func storeInCache(key string, msg *dns.Msg) {
	if msg == nil || len(msg.Answer) == 0 {
		return
	}
	minTTL := uint32(300)
	for _, ans := range msg.Answer {
		if ans.Header().Ttl < minTTL && ans.Header().Ttl > 5 {
			minTTL = ans.Header().Ttl
		}
	}
	if minTTL > 3600 {
		minTTL = 3600
	}

	cacheMutex.Lock()
	defer cacheMutex.Unlock()

	if len(dnsCache) > 5000 {
		dnsCache = make(map[string]*CacheItem)
	}

	dnsCache[key] = &CacheItem{
		Msg:       msg.Copy(),
		ExpiresAt: time.Now().Add(time.Duration(minTTL) * time.Second),
	}
}

func flushDNSCache() {
	cacheMutex.Lock()
	dnsCache = make(map[string]*CacheItem)
	cacheMutex.Unlock()

	exec.Command("powershell", "-NoProfile", "-Command", "Clear-DnsClientCache").Run()
	log.Println("🧹 DNS Cache flushed successfully.")
}

// ==================== UPSTREAM RESOLVERS (DoH & UDP) ====================

// queryDoH sends wireformat DNS query over HTTPS
func queryDoH(r *dns.Msg, dohURL string) (*dns.Msg, error) {
	wire, err := r.Pack()
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", dohURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := dohHttpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH error HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	respMsg := new(dns.Msg)
	if err := respMsg.Unpack(body); err != nil {
		return nil, err
	}
	return respMsg, nil
}

// forwardQuery handles parallel or single upstream resolution
func forwardQuery(r *dns.Msg) (*dns.Msg, string, error) {
	settingsMutex.RLock()
	mode := currentSettings.UpstreamMode
	provider := currentSettings.SelectedDoH
	parallel := currentSettings.ParallelMode
	settingsMutex.RUnlock()

	if mode == "doh" {
		targetURL, exists := dohEndpoints[provider]
		if !exists {
			targetURL = dohEndpoints["cloudflare"]
			provider = "cloudflare"
		}

		if parallel {
			// Query multiple DoH providers concurrently, return fastest responder
			type dohResult struct {
				msg *dns.Msg
				src string
				err error
			}
			candidates := []struct {
				name string
				url  string
			}{
				{"Cloudflare DoH", dohEndpoints["cloudflare"]},
				{"Google DoH", dohEndpoints["google"]},
				{"Quad9 DoH", dohEndpoints["quad9"]},
			}

			ch := make(chan dohResult, len(candidates))
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			for _, c := range candidates {
				go func(name, endpoint string) {
					m, err := queryDoH(r, endpoint)
					select {
					case ch <- dohResult{msg: m, src: name, err: err}:
					case <-ctx.Done():
					}
				}(c.name, c.url)
			}

			for i := 0; i < len(candidates); i++ {
				select {
				case res := <-ch:
					if res.err == nil && res.msg != nil {
						return res.msg, res.src, nil
					}
				case <-ctx.Done():
					break
				}
			}
			// Fallback to single DoH query
		}

		// Single DoH Query
		msg, err := queryDoH(r, targetURL)
		if err == nil && msg != nil {
			return msg, "DoH (" + strings.ToUpper(provider) + ")", nil
		}
	}

	// Traditional UDP DNS fallback with parallel or sequence
	for _, server := range upstreamDNS {
		resp, _, err := dnsClient.Exchange(r, server)
		if err == nil && resp != nil {
			return resp, "DNS (" + server + ")", nil
		}
	}

	return nil, "", fmt.Errorf("all upstream DNS failed")
}

// ==================== DNS QUERY HANDLER ====================

func handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	totalQueries.Add(1)

	if len(r.Question) == 0 {
		dns.HandleFailed(w, r)
		return
	}

	q := r.Question[0]
	qName := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	qTypeStr := dns.TypeToString[q.Qtype]

	// 1. Check Local Rewrites
	if rewriteMsg, matched := checkLocalRewrite(qName, q.Qtype); matched {
		rewriteQueries.Add(1)
		rewriteMsg.SetReply(r)
		w.WriteMsg(rewriteMsg)
		dur := time.Since(start).Milliseconds()
		addQueryLog(qName, qTypeStr, "REWRITE", "Local DNS Rewrite", dur)
		return
	}

	// 2. Check SafeSearch
	if safeMsg, matched := checkSafeSearch(qName, q.Qtype); matched {
		safeSearchQueries.Add(1)
		safeMsg.SetReply(r)
		w.WriteMsg(safeMsg)
		dur := time.Since(start).Milliseconds()
		addQueryLog(qName, qTypeStr, "SAFESEARCH", "บังคับค้นหาปลอดภัย (SafeSearch)", dur)
		return
	}

	// 3. Check Blocklist
	if blocked, reason := checkBlocked(qName); blocked {
		blockedQueries.Add(1)
		recordBlockedDomain(qName)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.RecursionAvailable = true

		switch q.Qtype {
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4zero,
			})
		case dns.TypeAAAA:
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.IPv6zero,
			})
		default:
		}

		w.WriteMsg(m)
		dur := time.Since(start).Milliseconds()
		addQueryLog(qName, qTypeStr, "BLOCKED", reason, dur)
		return
	}

	// 4. In-Memory DNS Cache
	cacheKey := fmt.Sprintf("%s:%d", qName, q.Qtype)
	if cached := getFromCache(cacheKey); cached != nil {
		cachedQueries.Add(1)
		cached.Id = r.Id
		w.WriteMsg(cached)
		dur := time.Since(start).Milliseconds()
		addQueryLog(qName, qTypeStr, "CACHED", "Smart In-Memory Cache", dur)
		return
	}

	// 5. Forward to Upstream (DoH or Fast UDP)
	resp, source, err := forwardQuery(r)
	if err != nil || resp == nil {
		dns.HandleFailed(w, r)
		return
	}

	resp.Id = r.Id
	if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
		storeInCache(cacheKey, resp)
	}

	w.WriteMsg(resp)
	dur := time.Since(start).Milliseconds()
	addQueryLog(qName, qTypeStr, "ALLOWED", source, dur)
}

// ==================== BULLETPROOF NETWORK CONTROLLER (BUG FIX) ====================

func isAdmin() bool {
	_, err := os.Open("\\\\.\\PHYSICALDRIVE0")
	return err == nil
}

func runPowerShell(command string) (string, error) {
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func backupAndSetDNS() error {
	networkMutex.Lock()
	defer networkMutex.Unlock()

	log.Println("🔍 กำลังตรวจสอบและสำรองค่า DNS ของการ์ดแลน (Smart Validation)...")

	// Read existing backup if present (e.g. from previous run or sudden crash)
	existingBackupMap := make(map[int]DNSBackupRecord)
	if data, err := os.ReadFile(BACKUP_FILE); err == nil {
		var oldRecords []DNSBackupRecord
		if json.Unmarshal(data, &oldRecords) == nil {
			for _, rec := range oldRecords {
				existingBackupMap[rec.InterfaceIndex] = rec
			}
		}
	}

	psDetectCmd := `Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
		$idx = $_.InterfaceIndex
		$name = $_.Name
		$dns = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4
		$addrs = if ($dns.ServerAddresses) { $dns.ServerAddresses -join ',' } else { '' }
		$ipConf = Get-NetIPConfiguration -InterfaceIndex $idx -ErrorAction SilentlyContinue
		$isDhcp = 'true'
		if ($ipConf -and $ipConf.DnsServer) {
			if ($ipConf.DnsServer.Provisioning -eq 1 -or $ipConf.DnsServer.Provisioning -eq 'Static') {
				$isDhcp = 'false'
			}
		}
		"$idx|$name|$isDhcp|$addrs"
	}`

	out, err := runPowerShell(psDetectCmd)
	if err != nil {
		return fmt.Errorf("PowerShell error detecting network adapters: %v\n%s", err, out)
	}

	lines := strings.Split(strings.TrimSpace(out), "\n")
	var records []DNSBackupRecord

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 4)
		if len(parts) < 3 {
			continue
		}

		var idx int
		fmt.Sscanf(parts[0], "%d", &idx)
		if idx <= 0 {
			continue
		}

		name := parts[1]
		isDhcp := parts[2] == "true"
		var originalDNS []string
		if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
			rawDNS := strings.Split(strings.TrimSpace(parts[3]), ",")
			for _, d := range rawDNS {
				d = strings.TrimSpace(d)
				// CRITICAL FIX: Ignore 127.0.0.1 and ::1 from ever being saved as "original DNS"!
				if d != "" && d != "127.0.0.1" && d != "::1" && d != "localhost" {
					originalDNS = append(originalDNS, d)
				}
			}
		}

		// If current DNS was only 127.0.0.1 (previous crash), restore from existing backup
		if len(originalDNS) == 0 {
			if old, found := existingBackupMap[idx]; found && len(old.OriginalDNS) > 0 {
				originalDNS = old.OriginalDNS
				isDhcp = old.IsDHCP
				log.Printf("ℹ️ ตรวจพบประวัติเดิมของการ์ดแลน [%s]: กู้คืนค่าเดิม %v\n", name, originalDNS)
			} else {
				isDhcp = true
			}
		}

		records = append(records, DNSBackupRecord{
			InterfaceIndex: idx,
			InterfaceName:  name,
			IsDHCP:         isDhcp,
			OriginalDNS:    originalDNS,
		})
	}

	if len(records) == 0 {
		log.Println("⚠️ ไม่พบการ์ดแลนที่เชื่อมต่ออินเทอร์เน็ต (Status = Up)")
		return nil
	}

	savedBackups = records

	// Save clean backup to disk
	backupJSON, _ := json.MarshalIndent(records, "", "  ")
	os.WriteFile(BACKUP_FILE, backupJSON, 0644)

	// Set DNS to 127.0.0.1 on all active interfaces
	for _, rec := range records {
		setCmd := fmt.Sprintf(`Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @("127.0.0.1", "1.1.1.1")`, rec.InterfaceIndex)
		if _, err := runPowerShell(setCmd); err != nil {
			log.Printf("⚠️ ตั้งค่า DNS ไม่สำเร็จสำหรับ [%s]: %v\n", rec.InterfaceName, err)
		} else {
			log.Printf("✅ ตั้งค่า DNS เป็น 127.0.0.1 สำเร็จ: [%s]\n", rec.InterfaceName)
		}
	}

	runPowerShell("Clear-DnsClientCache")
	return nil
}

func restoreDNS() {
	networkMutex.Lock()
	defer networkMutex.Unlock()

	log.Println("🔄 กำลังคืนค่า DNS เดิมของระบบ...")

	records := savedBackups
	if len(records) == 0 {
		if data, err := os.ReadFile(BACKUP_FILE); err == nil {
			json.Unmarshal(data, &records)
		}
	}

	if len(records) > 0 {
		for _, rec := range records {
			// Clean loopback addresses from restoration
			var cleanDNS []string
			for _, d := range rec.OriginalDNS {
				if d != "127.0.0.1" && d != "::1" && d != "localhost" {
					cleanDNS = append(cleanDNS, d)
				}
			}

			if rec.IsDHCP || len(cleanDNS) == 0 {
				resetCmd := fmt.Sprintf(`Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses`, rec.InterfaceIndex)
				runPowerShell(resetCmd)
				log.Printf("✅ คืนค่า DNS เป็น DHCP (อัตโนมัติ) สำเร็จ: [%s]\n", rec.InterfaceName)
			} else {
				psArray := `@("` + strings.Join(cleanDNS, `", "`) + `")`
				setCmd := fmt.Sprintf(`Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses %s`, rec.InterfaceIndex, psArray)
				runPowerShell(setCmd)
				log.Printf("✅ คืนค่า DNS Static เดิม %v สำเร็จ: [%s]\n", cleanDNS, rec.InterfaceName)
			}
		}
	} else {
		runPowerShell(`Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses }`)
	}

	runPowerShell("Clear-DnsClientCache")
	os.Remove(BACKUP_FILE)
	log.Println("🎉 คืนค่า DNS ทั้งหมดเรียบร้อยแล้ว!")
}

func openBrowser(url string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "windows":
		cmd = "cmd"
		args = []string{"/c", "start", url}
	case "darwin":
		cmd = "open"
		args = []string{url}
	default:
		cmd = "xdg-open"
		args = []string{url}
	}
	exec.Command(cmd, args...).Start()
}

// ==================== BLOCKLIST ONLINE UPDATER ====================

func updateBlocklistFromURL(targetURL string) (int, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(targetURL)
	if err != nil {
		return 0, fmt.Errorf("ไม่สามารถดาวน์โหลดได้: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("ดาวน์โหลดล้มเหลว HTTP %d", resp.StatusCode)
	}

	os.MkdirAll("data", 0755)
	tempFile := filepath.Join("data", "hosts_download.tmp")
	out, err := os.Create(tempFile)
	if err != nil {
		return 0, err
	}

	_, err = io.Copy(out, resp.Body)
	out.Close()
	if err != nil {
		os.Remove(tempFile)
		return 0, err
	}

	// Verify and count valid domains
	count := loadBlocklist(tempFile)
	if count < 1000 {
		os.Remove(tempFile)
		return 0, fmt.Errorf("ไฟล์ที่ดาวน์โหลดมีข้อมูลโดเมนน้อยเกินไป (%d โดเมน) ยกเลิกการอัปเดต", count)
	}

	// Overwrite data/hosts.txt
	os.Remove(HOSTS_FILE)
	os.Rename(tempFile, HOSTS_FILE)

	// Update settings
	settingsMutex.Lock()
	currentSettings.LastHostsUpdate = time.Now().Format("02/01/2006 15:04")
	saveSettingsLocked()
	settingsMutex.Unlock()

	flushDNSCache()
	return count, nil
}

// ==================== REST API & WEB CONTROLLER ====================

func setupWebRoutes() http.Handler {
	mux := http.NewServeMux()

	// 1. Dashboard UI
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(dashboardHTML))
	})

	// 2. Real-time Stats API
	mux.HandleFunc("/api/stats", func(w http.ResponseWriter, r *http.Request) {
		rulesMutex.RLock()
		blCount := len(blockedDomains)
		customBLCount := len(customBlacklist)
		customWLCount := len(customWhitelist)
		rulesMutex.RUnlock()

		rewritesMutex.RLock()
		rewritesCount := len(localRewrites)
		rewritesMutex.RUnlock()

		cacheMutex.RLock()
		cacheSize := len(dnsCache)
		cacheMutex.RUnlock()

		licenseMutex.RLock()
		prem := isPremium
		owner := licenseOwner
		licenseMutex.RUnlock()

		categoryMutex.RLock()
		catCopy := categories
		categoryMutex.RUnlock()

		settingsMutex.RLock()
		settingsCopy := currentSettings
		settingsMutex.RUnlock()

		t := totalQueries.Load()
		b := blockedQueries.Load()
		c := cachedQueries.Load()
		s := safeSearchQueries.Load()
		rw := rewriteQueries.Load()

		blockRate := 0.0
		if t > 0 {
			blockRate = float64(b) / float64(t) * 100.0
		}

		uptimeSec := int64(time.Since(startTime).Seconds())

		top5 := getTopBlocked(5)
		bandwidthSavedMB := float64(b) * 0.128 // ~128 KB per blocked tracker/ad
		timeSavedSec := float64(b) * 0.22      // ~0.22 seconds load time saved

		data := map[string]interface{}{
			"version":            APP_VERSION,
			"queries":            t,
			"blocked":            b,
			"cached":             c,
			"safesearch_hits":    s,
			"rewrites_hits":      rw,
			"block_rate":         fmt.Sprintf("%.1f", blockRate),
			"bandwidth_saved_mb": fmt.Sprintf("%.2f", bandwidthSavedMB),
			"time_saved_sec":     fmt.Sprintf("%.1f", timeSavedSec),
			"top_blocked":        top5,
			"preset":             settingsCopy.CurrentPreset,
			"domains_count":      blCount,
			"custom_bl_count":    customBLCount,
			"custom_wl_count":    customWLCount,
			"rewrites_count":     rewritesCount,
			"cache_size":         cacheSize,
			"premium":            prem,
			"license_owner":      owner,
			"is_paused":          isProtectionPaused.Load(),
			"uptime_seconds":     uptimeSec,
			"categories":         catCopy,
			"settings":           settingsCopy,
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(data)
	})

	// 3. Query Logs API
	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		logMutex.RLock()
		logsCopy := make([]QueryLog, len(queryLogs))
		copy(logsCopy, queryLogs)
		logMutex.RUnlock()

		for i, j := 0, len(logsCopy)-1; i < j; i, j = i+1, j-1 {
			logsCopy[i], logsCopy[j] = logsCopy[j], logsCopy[i]
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(logsCopy)
	})

	// 4. Pause / Resume Protection
	mux.HandleFunc("/api/pause", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			Action  string `json:"action"`
			Minutes int    `json:"minutes"`
		}
		json.NewDecoder(r.Body).Decode(&req)

		pauseMutex.Lock()
		if req.Action == "pause" {
			mins := req.Minutes
			if mins <= 0 {
				mins = 5
			}
			pauseUntilTime = time.Now().Add(time.Duration(mins) * time.Minute)
			isProtectionPaused.Store(true)
			log.Printf("⏸️ พักการป้องกันเป็นเวลา %d นาที\n", mins)
		} else {
			isProtectionPaused.Store(false)
			log.Println("▶️ เริ่มต้นการป้องกันใหม่เรียบร้อยแล้ว")
		}
		pauseMutex.Unlock()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success":   true,
			"is_paused": isProtectionPaused.Load(),
		})
	})

	// 5. Preset Mode Switcher (Standard, Gaming, Family, Stealth)
	mux.HandleFunc("/api/preset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			Preset string `json:"preset"`
		}
		json.NewDecoder(r.Body).Decode(&req)

		settingsMutex.Lock()
		categoryMutex.Lock()
		switch req.Preset {
		case "gaming":
			currentSettings.CurrentPreset = "gaming"
			currentSettings.UpstreamMode = "doh"
			currentSettings.SelectedDoH = "cloudflare"
			currentSettings.ParallelMode = true
			currentSettings.SafeSearch = false
			categories = CategoryState{Malware: true, Gambling: false, Adult: false, Telemetry: false, Crypto: false}
		case "family":
			currentSettings.CurrentPreset = "family"
			currentSettings.UpstreamMode = "doh"
			currentSettings.SelectedDoH = "cloudflare"
			currentSettings.ParallelMode = true
			currentSettings.SafeSearch = true
			categories = CategoryState{Malware: true, Gambling: true, Adult: true, Telemetry: true, Crypto: true}
		case "stealth":
			currentSettings.CurrentPreset = "stealth"
			currentSettings.UpstreamMode = "doh"
			currentSettings.SelectedDoH = "quad9"
			currentSettings.ParallelMode = true
			currentSettings.SafeSearch = true
			categories = CategoryState{Malware: true, Gambling: false, Adult: false, Telemetry: true, Crypto: true}
		default:
			req.Preset = "standard"
			currentSettings.CurrentPreset = "standard"
			currentSettings.UpstreamMode = "doh"
			currentSettings.SelectedDoH = "cloudflare"
			currentSettings.ParallelMode = true
			currentSettings.SafeSearch = true
			categories = CategoryState{Malware: true, Gambling: false, Adult: false, Telemetry: true, Crypto: true}
		}
		saveSettingsLocked()
		categoryMutex.Unlock()
		settingsMutex.Unlock()

		flushDNSCache()
		log.Printf("🎮 เปลี่ยนโหมดการทำงานเป็น: %s\n", strings.ToUpper(req.Preset))

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"preset":  req.Preset,
			"message": fmt.Sprintf("เปลี่ยนโหมดเป็น %s เรียบร้อยแล้ว!", strings.ToUpper(req.Preset)),
		})
	})

	// 5. Settings API (DoH, SafeSearch, Parallel)
	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodGet {
			settingsMutex.RLock()
			s := currentSettings
			settingsMutex.RUnlock()
			json.NewEncoder(w).Encode(s)
			return
		}

		if r.Method == http.MethodPost {
			var req AppSettings
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "message": "Invalid settings payload"})
				return
			}

			settingsMutex.Lock()
			if req.UpstreamMode != "" {
				currentSettings.UpstreamMode = req.UpstreamMode
			}
			if req.SelectedDoH != "" {
				currentSettings.SelectedDoH = req.SelectedDoH
			}
			currentSettings.ParallelMode = req.ParallelMode
			currentSettings.SafeSearch = req.SafeSearch
			if req.BlocklistSourceURL != "" {
				currentSettings.BlocklistSourceURL = req.BlocklistSourceURL
			}
			saveSettingsLocked()
			settingsMutex.Unlock()

			flushDNSCache()
			log.Println("⚙️ อัปเดตการตั้งค่าสำเร็จ (DoH:", req.SelectedDoH, "| SafeSearch:", req.SafeSearch, ")")
			json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "settings": currentSettings})
			return
		}
	})

	// 6. Online Blocklist Update API
	mux.HandleFunc("/api/blocklist/update", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		settingsMutex.RLock()
		targetURL := currentSettings.BlocklistSourceURL
		settingsMutex.RUnlock()

		var req struct {
			URL string `json:"url"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.URL != "" {
			targetURL = req.URL
		}

		w.Header().Set("Content-Type", "application/json")
		log.Printf("📥 กำลังดาวน์โหลด Blocklist ใหม่จาก: %s\n", targetURL)
		count, err := updateBlocklistFromURL(targetURL)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"message": err.Error(),
			})
			return
		}

		json.NewEncoder(w).Encode(map[string]interface{}{
			"success":      true,
			"domain_count": count,
			"updated_at":   time.Now().Format("02/01/2006 15:04"),
			"message":      fmt.Sprintf("อัปเดต Blocklist สำเร็จ! โหลดแล้ว %d โดเมน", count),
		})
	})

	// 7. Local Rewrites Management API
	mux.HandleFunc("/api/rewrites", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodGet {
			rewritesMutex.RLock()
			rwCopy := make(map[string]string)
			for k, v := range localRewrites {
				rwCopy[k] = v
			}
			rewritesMutex.RUnlock()
			json.NewEncoder(w).Encode(rwCopy)
			return
		}

		if r.Method == http.MethodPost {
			var req struct {
				Action string `json:"action"` // "add", "remove"
				Domain string `json:"domain"`
				IP     string `json:"ip"`
			}
			json.NewDecoder(r.Body).Decode(&req)

			domain := strings.ToLower(strings.TrimSpace(req.Domain))
			domain = strings.TrimPrefix(domain, "http://")
			domain = strings.TrimPrefix(domain, "https://")
			domain = strings.Split(domain, "/")[0]
			domain = strings.TrimSuffix(domain, ".")

			if domain == "" {
				json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "message": "Domain is required"})
				return
			}

			rewritesMutex.Lock()
			if req.Action == "add" {
				if net.ParseIP(strings.TrimSpace(req.IP)) == nil {
					rewritesMutex.Unlock()
					json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "message": "ที่อยู่ IP ไม่ถูกต้อง"})
					return
				}
				localRewrites[domain] = strings.TrimSpace(req.IP)
			} else {
				delete(localRewrites, domain)
			}
			rewritesMutex.Unlock()

			saveCustomRules()
			flushDNSCache()
			json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "domain": domain})
			return
		}
	})

	// 8. DNS Latency Benchmark API
	mux.HandleFunc("/api/benchmark", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		testMsg := new(dns.Msg)
		testMsg.SetQuestion("cloudflare.com.", dns.TypeA)

		results := make([]BenchmarkResult, 0)

		// 1. Cloudflare DoH
		t1 := time.Now()
		_, err1 := queryDoH(testMsg, dohEndpoints["cloudflare"])
		d1 := time.Since(t1).Milliseconds()
		s1 := "online"
		if err1 != nil {
			s1 = "timeout"
			d1 = 999
		}
		results = append(results, BenchmarkResult{Name: "Cloudflare (DoH)", Endpoint: "https://cloudflare-dns.com", Type: "DoH", LatencyMs: d1, Status: s1})

		// 2. Google DoH
		t2 := time.Now()
		_, err2 := queryDoH(testMsg, dohEndpoints["google"])
		d2 := time.Since(t2).Milliseconds()
		s2 := "online"
		if err2 != nil {
			s2 = "timeout"
			d2 = 999
		}
		results = append(results, BenchmarkResult{Name: "Google (DoH)", Endpoint: "https://dns.google", Type: "DoH", LatencyMs: d2, Status: s2})

		// 3. Quad9 DoH
		t3 := time.Now()
		_, err3 := queryDoH(testMsg, dohEndpoints["quad9"])
		d3 := time.Since(t3).Milliseconds()
		s3 := "online"
		if err3 != nil {
			s3 = "timeout"
			d3 = 999
		}
		results = append(results, BenchmarkResult{Name: "Quad9 (DoH)", Endpoint: "https://dns.quad9.net", Type: "DoH", LatencyMs: d3, Status: s3})

		// 4. AdGuard DoH
		t4 := time.Now()
		_, err4 := queryDoH(testMsg, dohEndpoints["adguard"])
		d4 := time.Since(t4).Milliseconds()
		s4 := "online"
		if err4 != nil {
			s4 = "timeout"
			d4 = 999
		}
		results = append(results, BenchmarkResult{Name: "AdGuard (DoH)", Endpoint: "https://dns.adguard-dns.com", Type: "DoH", LatencyMs: d4, Status: s4})

		// 5. Standard Cloudflare UDP
		t5 := time.Now()
		_, _, err5 := dnsClient.Exchange(testMsg, "1.1.1.1:53")
		d5 := time.Since(t5).Milliseconds()
		s5 := "online"
		if err5 != nil {
			s5 = "timeout"
			d5 = 999
		}
		results = append(results, BenchmarkResult{Name: "Cloudflare (UDP 53)", Endpoint: "1.1.1.1:53", Type: "UDP", LatencyMs: d5, Status: s5})

		// 6. Standard Google UDP
		t6 := time.Now()
		_, _, err6 := dnsClient.Exchange(testMsg, "8.8.8.8:53")
		d6 := time.Since(t6).Milliseconds()
		s6 := "online"
		if err6 != nil {
			s6 = "timeout"
			d6 = 999
		}
		results = append(results, BenchmarkResult{Name: "Google (UDP 53)", Endpoint: "8.8.8.8:53", Type: "UDP", LatencyMs: d6, Status: s6})

		// Sort by latency
		sort.Slice(results, func(i, j int) bool {
			return results[i].LatencyMs < results[j].LatencyMs
		})

		json.NewEncoder(w).Encode(results)
	})

	// 9. Export / Import Rules API
	mux.HandleFunc("/api/rules/export", func(w http.ResponseWriter, r *http.Request) {
		rulesMutex.RLock()
		wl := make([]string, 0, len(customWhitelist))
		for d := range customWhitelist {
			wl = append(wl, d)
		}
		bl := make([]string, 0, len(customBlacklist))
		for d := range customBlacklist {
			bl = append(bl, d)
		}
		rulesMutex.RUnlock()

		rewritesMutex.RLock()
		rw := localRewrites
		rewritesMutex.RUnlock()

		categoryMutex.RLock()
		cat := categories
		categoryMutex.RUnlock()

		exportData := map[string]interface{}{
			"version":    APP_VERSION,
			"exported":   time.Now().Format("2006-01-02 15:04:05"),
			"whitelist":  wl,
			"blacklist":  bl,
			"rewrites":   rw,
			"categories": cat,
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=aegis_rules_backup.json")
		json.NewEncoder(w).Encode(exportData)
	})

	mux.HandleFunc("/api/rules/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			Whitelist  []string          `json:"whitelist"`
			Blacklist  []string          `json:"blacklist"`
			Rewrites   map[string]string `json:"rewrites"`
			Categories *CategoryState    `json:"categories"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid JSON payload", http.StatusBadRequest)
			return
		}

		rulesMutex.Lock()
		for _, d := range req.Whitelist {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" {
				customWhitelist[d] = true
				delete(customBlacklist, d)
			}
		}
		for _, d := range req.Blacklist {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" {
				customBlacklist[d] = true
				delete(customWhitelist, d)
			}
		}
		rulesMutex.Unlock()

		if req.Rewrites != nil {
			rewritesMutex.Lock()
			for k, v := range req.Rewrites {
				if net.ParseIP(v) != nil {
					localRewrites[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
				}
			}
			rewritesMutex.Unlock()
		}

		if req.Categories != nil {
			categoryMutex.Lock()
			categories = *req.Categories
			categoryMutex.Unlock()
		}

		saveCustomRules()
		flushDNSCache()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"message": "นำเข้าข้อมูลกฎสำเร็จเรียบร้อยแล้ว!",
		})
	})

	// 10. Activate License Key
	mux.HandleFunc("/api/activate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			Key string `json:"key"`
		}
		json.NewDecoder(r.Body).Decode(&req)

		valid, owner := VerifyLicenseKey(req.Key)
		w.Header().Set("Content-Type", "application/json")
		if !valid {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"message": "รหัส License Key ไม่ถูกต้อง กรุณาตรวจสอบอีกครั้ง",
			})
			return
		}

		os.WriteFile(LICENSE_FILE, []byte(strings.TrimSpace(req.Key)), 0644)

		licenseMutex.Lock()
		isPremium = true
		licenseOwner = owner
		licenseKey = req.Key
		licenseMutex.Unlock()

		log.Printf("🎉 ปลดล็อก Premium สำเร็จ! ขอบคุณคุณ %s\n", owner)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"owner":   owner,
			"message": fmt.Sprintf("เปิดใช้งานเวอร์ชัน Premium สำเร็จสำหรับคุณ %s!", owner),
		})
	})

	// 11. Custom Rules Management (Add/Remove Whitelist/Blacklist)
	mux.HandleFunc("/api/rules", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodGet {
			rulesMutex.RLock()
			wl := make([]string, 0, len(customWhitelist))
			for d := range customWhitelist {
				wl = append(wl, d)
			}
			bl := make([]string, 0, len(customBlacklist))
			for d := range customBlacklist {
				bl = append(bl, d)
			}
			rulesMutex.RUnlock()

			json.NewEncoder(w).Encode(map[string]interface{}{
				"whitelist": wl,
				"blacklist": bl,
			})
			return
		}

		if r.Method == http.MethodPost {
			var req struct {
				Action string `json:"action"`
				List   string `json:"list"`
				Domain string `json:"domain"`
			}
			json.NewDecoder(r.Body).Decode(&req)

			domain := strings.ToLower(strings.TrimSpace(req.Domain))
			domain = strings.TrimPrefix(domain, "http://")
			domain = strings.TrimPrefix(domain, "https://")
			domain = strings.Split(domain, "/")[0]
			domain = strings.TrimSuffix(domain, ".")

			if domain == "" {
				json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "message": "Domain is required"})
				return
			}

			rulesMutex.Lock()
			if req.List == "whitelist" {
				if req.Action == "add" {
					customWhitelist[domain] = true
					delete(customBlacklist, domain)
				} else {
					delete(customWhitelist, domain)
				}
			} else {
				if req.Action == "add" {
					customBlacklist[domain] = true
					delete(customWhitelist, domain)
				} else {
					delete(customBlacklist, domain)
				}
			}
			rulesMutex.Unlock()

			saveCustomRules()
			flushDNSCache()

			json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "domain": domain})
			return
		}
	})

	// 12. Toggle Categories (Pro)
	mux.HandleFunc("/api/categories", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		licenseMutex.RLock()
		prem := isPremium
		licenseMutex.RUnlock()

		if !prem {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"message": "ฟีเจอร์นี้สำหรับผู้ใช้ Premium เท่านั้น",
			})
			return
		}

		var req CategoryState
		json.NewDecoder(r.Body).Decode(&req)

		categoryMutex.Lock()
		categories = req
		categoryMutex.Unlock()

		flushDNSCache()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success":    true,
			"categories": categories,
		})
	})

	// 13. Flush Cache API
	mux.HandleFunc("/api/flush", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		flushDNSCache()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"success": true})
	})

	// 14. Graceful Shutdown from Dashboard
	mux.HandleFunc("/api/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"message": "กำลังคืนค่า DNS และปิดโปรแกรม...",
		})

		go func() {
			time.Sleep(500 * time.Millisecond)
			log.Println("🛑 ได้รับคำสั่งปิดระบบจาก Web Dashboard...")
			restoreDNS()
			os.Exit(0)
		}()
	})

	return mux
}

// ==================== MAIN ENTRYPOINT ====================

func main() {
	restoreFlag := flag.Bool("restore", false, "คืนค่า DNS ทั้งหมดกลับสู่ปกติแล้วออกจากโปรแกรม")
	keygenFlag := flag.String("keygen", "", "สร้าง License Key สำหรับชื่อลูกค้าที่ระบุ")
	noBrowserFlag := flag.Bool("no-browser", false, "ไม่เปิดเบราว์เซอร์อัตโนมัติ")
	webPort := flag.Int("port", 8899, "Web Dashboard Port")
	dnsPort := flag.Int("dns-port", 53, "DNS Server Port")
	flag.Parse()

	// 1. Keygen CLI Mode
	if *keygenFlag != "" {
		key := GenerateLicenseKey(*keygenFlag)
		fmt.Println("==================================================")
		fmt.Printf("  AEGIS Shield %s - Pro License Key Generator\n", APP_VERSION)
		fmt.Println("==================================================")
		fmt.Printf("ลูกค้า (Customer):   %s\n", *keygenFlag)
		fmt.Printf("รหัสคีย์ (License Key): %s\n", key)
		fmt.Println("==================================================")
		return
	}

	// 2. Emergency Restore CLI Mode
	if *restoreFlag {
		fmt.Println("==================================================")
		fmt.Printf("  AEGIS Shield %s - Emergency DNS Restore\n", APP_VERSION)
		fmt.Println("==================================================")
		restoreDNS()
		fmt.Println("คืนค่าการตั้งค่า DNS ของการ์ดแลนทั้งหมดเสร็จสมบูรณ์!")
		return
	}

	// 3. Admin Check
	if !isAdmin() {
		log.Println("❌ กรุณารันโปรแกรมนี้ในฐานะ Administrator (คลิกขวา -> Run as administrator)")
		exec.Command("cmd", "/c", "msg * โปรดรัน AEGIS Shield ในฐานะ Administrator! (Run as administrator)").Run()
		os.Exit(1)
	}

	// 4. Load Rules, Settings & License
	loadBlocklist(HOSTS_FILE)
	loadCustomRules()
	loadSettings()
	loadLicense()

	// 5. Automatic Smart DNS Backup & Redirection
	if err := backupAndSetDNS(); err != nil {
		log.Printf("⚠️ มีข้อผิดพลาดในการตั้งค่า DNS: %v\n", err)
	}

	// 6. Graceful Shutdown Handler (Ctrl+C, SIGTERM)
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		log.Println("\n🛑 กำลังปิดระบบและคืนค่าเครือข่าย...")
		restoreDNS()
		os.Exit(0)
	}()

	// 7. Start Web Dashboard HTTP Server
	dashboardAddr := fmt.Sprintf("127.0.0.1:%d", *webPort)
	webHandler := setupWebRoutes()
	go func() {
		log.Printf("📊 Dashboard เปิดอยู่ที่: http://%s\n", dashboardAddr)
		if err := http.ListenAndServe(dashboardAddr, webHandler); err != nil {
			log.Printf("⚠️ Web Server error: %v\n", err)
		}
	}()

	// 8. Open Web Browser
	if !*noBrowserFlag {
		go func() {
			time.Sleep(800 * time.Millisecond)
			openBrowser(fmt.Sprintf("http://%s", dashboardAddr))
		}()
	}

	// 9. Start Core DNS Server (UDP and TCP)
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", *dnsPort)
	for _, proto := range []string{"udp", "tcp"} {
		srv := &dns.Server{
			Addr:    dnsAddr,
			Net:     proto,
			Handler: dns.HandlerFunc(handleDNS),
		}
		go func(s *dns.Server, protocol string) {
			log.Printf("🛡️ AEGIS DNS Listener เริ่มทำงาน (%s บน %s)...\n", protocol, s.Addr)
			if err := s.ListenAndServe(); err != nil {
				log.Printf("⚠️ DNS Server (%s) ผิดพลาด: %v\n", protocol, err)
			}
		}(srv, proto)
	}

	log.Printf("🛡️ AEGIS Shield %s เริ่มทำงานสมบูรณ์แล้ว!\n", APP_VERSION)

	select {}
}
