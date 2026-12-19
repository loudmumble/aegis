package ingest

import (
	"bufio"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/loudmumble/aegis/internal/events"
)

// combinedLog matches Apache/nginx common and combined log format lines.
var combinedLog = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?`)

// ReadWebLog parses Apache/nginx access logs (common or combined format).
// serverHost names the web server, since access logs do not record it.
func ReadWebLog(r io.Reader, serverHost string) (*events.Set, int, error) {
	set := &events.Set{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	skipped := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := combinedLog.FindStringSubmatch(line)
		if m == nil {
			skipped++
			continue
		}
		t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
		if err != nil {
			skipped++
			continue
		}
		status, _ := strconv.Atoi(m[5])
		size, _ := strconv.ParseInt(m[6], 10, 64)
		set.HTTP = append(set.HTTP, events.HTTP{
			TS: float64(t.UnixNano()) / 1e9, OrigH: m[1], RespH: serverHost, RespP: 80,
			Method: m[3], URI: m[4], Status: status, RespLen: size, UserAgent: m[8], Host: serverHost,
		})
	}
	return set, skipped, sc.Err()
}

var (
	authSyslog  = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (\S+) (\S+?)(?:\[\d+\])?: (.*)$`)
	authISO     = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\S+) (\S+) (\S+?)(?:\[\d+\])?: (.*)$`)
	authAccept  = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`)
	authFailed  = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port \d+`)
	authInvalid = regexp.MustCompile(`^Invalid user (\S*) from (\S+)`)
)

// ReadAuthLog parses sshd lines from syslog-style auth logs
// (/var/log/auth.log, /var/log/secure) in classic or ISO 8601 timestamp
// format. Classic syslog lines carry no year; year supplies it (0 = the
// current year).
func ReadAuthLog(r io.Reader, year int) (*events.Set, int, error) {
	if year == 0 {
		year = time.Now().Year()
	}
	set := &events.Set{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	skipped := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ts time.Time
		var host, prog, msg string
		if m := authISO.FindStringSubmatch(line); m != nil {
			t, err := time.Parse(time.RFC3339Nano, m[1])
			if err != nil {
				skipped++
				continue
			}
			ts, host, prog, msg = t, m[2], m[3], m[4]
		} else if m := authSyslog.FindStringSubmatch(line); m != nil {
			t, err := time.Parse("2006 Jan _2 15:04:05", strconv.Itoa(year)+" "+m[1])
			if err != nil {
				t, err = time.Parse("2006 Jan 2 15:04:05", strconv.Itoa(year)+" "+strings.Join(strings.Fields(m[1]), " "))
				if err != nil {
					skipped++
					continue
				}
			}
			ts, host, prog, msg = t, m[2], m[3], m[4]
		} else {
			skipped++
			continue
		}
		if !strings.HasPrefix(prog, "sshd") {
			continue // other programs: not evidence Aegis uses
		}
		a := events.Auth{TS: float64(ts.UnixNano()) / 1e9, Host: host, Service: "ssh"}
		switch {
		case authAccept.MatchString(msg):
			m := authAccept.FindStringSubmatch(msg)
			a.Method, a.User, a.SrcIP, a.Success = m[1], m[2], m[3], true
		case authFailed.MatchString(msg):
			m := authFailed.FindStringSubmatch(msg)
			a.Method, a.User, a.SrcIP = m[1], m[2], m[3]
		case authInvalid.MatchString(msg):
			m := authInvalid.FindStringSubmatch(msg)
			a.User, a.SrcIP, a.Method = m[1], m[2], "invalid-user"
		default:
			continue
		}
		set.Auth = append(set.Auth, a)
	}
	return set, skipped, sc.Err()
}

// procRecord is the host-mode event format: one JSON object per line, as
// written by a host sensor such as ebpf-sensors' connection tracer. Field
// names follow that tool's documented output; aliases cover common variants.
type procRecord struct {
	TS        json.Number `json:"ts"`
	Timestamp string      `json:"timestamp"`
	PID       int         `json:"pid"`
	Comm      string      `json:"comm"`
	Exe       string      `json:"exe"`
	User      string      `json:"user"`
	Saddr     string      `json:"saddr"`
	SrcIP     string      `json:"src_ip"`
	Daddr     string      `json:"daddr"`
	DstIP     string      `json:"dst_ip"`
	Dport     int         `json:"dport"`
	DstPort   int         `json:"dst_port"`
	Proto     string      `json:"proto"`
	SNI       string      `json:"sni"`
}

// ReadProcEvents parses host-mode JSON lines that tie a connection to the
// process that opened it.
func ReadProcEvents(r io.Reader) (*events.Set, int, error) {
	set := &events.Set{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	skipped := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var p procRecord
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&p); err != nil {
			skipped++
			continue
		}
		ts, _ := p.TS.Float64()
		if ts == 0 && p.Timestamp != "" {
			if t, err := time.Parse(time.RFC3339Nano, p.Timestamp); err == nil {
				ts = float64(t.UnixNano()) / 1e9
			}
		}
		pc := events.ProcConn{TS: ts, PID: p.PID, Comm: p.Comm, Exe: p.Exe, User: p.User,
			LocalH: first(p.Saddr, p.SrcIP), DstIP: first(p.Daddr, p.DstIP), DstP: p.Dport, Proto: strings.ToLower(p.Proto), SNI: strings.ToLower(p.SNI)}
		if pc.DstP == 0 {
			pc.DstP = p.DstPort
		}
		if ts <= 0 || pc.LocalH == "" || pc.DstIP == "" || pc.Comm == "" {
			skipped++
			continue
		}
		if pc.Proto == "" {
			pc.Proto = "tcp"
		}
		set.Proc = append(set.Proc, pc)
	}
	return set, skipped, sc.Err()
}

func first(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
