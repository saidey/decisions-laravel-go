// Package wire defines the version 1 monitoring protocol's JSON shapes.
package wire

import (
	"encoding/json"
	"errors"
	"unicode/utf8"
)

const (
	// MaxRecords is the maximum number of records in a batch.
	MaxRecords = 5000
	// MaxBatchBytes is the client limit on uncompressed JSON.
	MaxBatchBytes = 900 * 1024
	// ServerMaxWireBytes is the server limit on the transmitted body.
	ServerMaxWireBytes = 1024 * 1024
	// MaxRecordBytes is the client limit on an encoded record.
	MaxRecordBytes = 64 * 1024
)

const (
	// TypeException identifies a exception record.
	TypeException = "exception"
	// TypeRequest identifies a request record.
	TypeRequest = "request"
	// TypeJob identifies a job record.
	TypeJob = "job"
	// TypeCommand identifies a command record.
	TypeCommand = "command"
	// TypeTask identifies a task record.
	TypeTask = "task"
	// TypeQuery identifies a query record.
	TypeQuery = "query"
	// TypeCache identifies a cache record.
	TypeCache = "cache"
	// TypeMail identifies a mail record.
	TypeMail = "mail"
	// TypeNotification identifies a notification record.
	TypeNotification = "notification"
	// TypeHTTP identifies a http record.
	TypeHTTP = "http"
	// TypeLog identifies a log record.
	TypeLog = "log"
	// TypeSchedule identifies a schedule record.
	TypeSchedule = "schedule"
	// TypeSecurity identifies a security record.
	TypeSecurity = "security"
)

// Batch is the v1 ingest envelope. V must be 1.
type Batch struct {
	V           int               `json:"v"`
	Environment string            `json:"environment"`
	Deploy      *string           `json:"deploy"`
	Server      string            `json:"server"`
	Records     []json.RawMessage `json:"records"`
}

// Event contains fields common to traced records.
type Event struct {
	T     string  `json:"t"`
	At    float64 `json:"at"`
	Trace string  `json:"trace"`
}

// Timing contains optional request lifecycle correlation fields. PhaseID may be JSON null.
type Timing struct {
	OffsetMS *float64        `json:"offset_ms,omitempty"`
	PhaseID  json.RawMessage `json:"phase_id,omitempty"`
}

// Identity contains the user fields emitted on requests and exceptions.
type Identity struct {
	User      *string         `json:"user"`
	UserName  json.RawMessage `json:"user_name,omitempty"`
	UserEmail json.RawMessage `json:"user_email,omitempty"`
}

// TraceFrame describes one exception stack frame.
type TraceFrame struct {
	File     *string         `json:"file"`
	Line     *int            `json:"line"`
	Function string          `json:"function"`
	InApp    bool            `json:"in_app"`
	Source   json.RawMessage `json:"source,omitempty"`
}

// Exception is an exception record.
type Exception struct {
	Event
	Identity
	Class       string       `json:"class"`
	Message     string       `json:"message"`
	File        string       `json:"file"`
	Line        int          `json:"line"`
	TraceFrames []TraceFrame `json:"trace_frames"`
	Handled     bool         `json:"handled"`
}

// Phase is a measured request lifecycle phase.
type Phase struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	OffsetMS   float64 `json:"offset_ms"`
	DurationMS float64 `json:"duration_ms"`
}

// Request is an inbound request record.
type Request struct {
	Event
	Identity
	Method           string          `json:"method"`
	Route            *string         `json:"route"`
	Path             string          `json:"path"`
	Status           int             `json:"status"`
	Payload          json.RawMessage `json:"payload,omitempty"`
	IP               json.RawMessage `json:"ip,omitempty"`
	UA               json.RawMessage `json:"ua,omitempty"`
	StartedAt        float64         `json:"started_at"`
	MS               float64         `json:"ms"`
	LifecycleTotalMS *float64        `json:"lifecycle_total_ms"`
	Phases           []Phase         `json:"phases"`
}

// Job is a queue job record.
type Job struct {
	Event
	Timing
	MS      float64 `json:"ms"`
	Class   string  `json:"class"`
	Queue   *string `json:"queue"`
	Attempt int     `json:"attempt"`
	Status  string  `json:"status"`
}

// CommandEvent is a console command record, distinct from a feed Command.
type CommandEvent struct {
	Event
	MS   float64 `json:"ms"`
	Name string  `json:"name"`
	Exit int     `json:"exit"`
}

// Task is a scheduled task execution record.
type Task struct {
	Event
	MS      float64 `json:"ms"`
	Command string  `json:"command"`
	Cron    string  `json:"cron"`
	Status  string  `json:"status"`
}

// Query is a database query record.
type Query struct {
	Event
	Timing
	MS             float64 `json:"ms"`
	SQL            string  `json:"sql"`
	Bindings       []any   `json:"bindings,omitempty"`
	Connection     *string `json:"connection"`
	ConnectionType string  `json:"connection_type"`
	File           *string `json:"file"`
	Line           *int    `json:"line"`
}

// Cache is a cache operation record.
type Cache struct {
	Event
	Timing
	MS    float64 `json:"ms"`
	Key   string  `json:"key"`
	Op    string  `json:"op"`
	Store string  `json:"store"`
}

// Mail is a sent-mail record.
type Mail struct {
	Event
	MS      float64 `json:"ms"`
	Class   string  `json:"class"`
	ToCount int     `json:"to_count"`
}

// Notification is a sent-notification record.
type Notification struct {
	Event
	MS      float64 `json:"ms"`
	Class   string  `json:"class"`
	Channel string  `json:"channel"`
}

// HTTP is an outgoing HTTP request record.
type HTTP struct {
	Event
	Timing
	MS     float64 `json:"ms"`
	Method string  `json:"method"`
	Host   *string `json:"host"`
	URL    string  `json:"url"`
	Status int     `json:"status"`
}

// Log is a log record; Context can be an object or array.
type Log struct {
	Event
	Level   string          `json:"level"`
	Channel string          `json:"channel"`
	Message string          `json:"message"`
	Context json.RawMessage `json:"context"`
}

// ScheduleTask describes an entry in a schedule inventory.
type ScheduleTask struct {
	Command  string `json:"command"`
	Cron     string `json:"cron"`
	Timezone string `json:"timezone"`
}

// Schedule is an inventory record and has no trace.
type Schedule struct {
	T     string         `json:"t"`
	At    float64        `json:"at"`
	Tasks []ScheduleTask `json:"tasks"`
}

// SecuritySubject identifies a watched model.
type SecuritySubject struct {
	Class string          `json:"class"`
	Key   json.RawMessage `json:"key"`
}

// SecurityApp describes application posture.
type SecurityApp struct {
	Debug json.RawMessage `json:"debug"`
	Env   json.RawMessage `json:"env"`
}

// SecuritySession describes session posture.
type SecuritySession struct {
	Secure json.RawMessage `json:"secure"`
}

// Security holds common and kind-specific security fields. Raw values preserve nullable and heterogeneous PHP model IDs.
type Security struct {
	Event
	Identity
	Kind           string           `json:"kind"`
	TS             float64          `json:"ts"`
	IP             json.RawMessage  `json:"ip"`
	UA             json.RawMessage  `json:"ua"`
	Guard          json.RawMessage  `json:"guard,omitempty"`
	Identifier     *string          `json:"identifier,omitempty"`
	Route          *string          `json:"route,omitempty"`
	Path           *string          `json:"path,omitempty"`
	Key            *string          `json:"key,omitempty"`
	TokenableID    json.RawMessage  `json:"tokenable_id,omitempty"`
	TokenableType  json.RawMessage  `json:"tokenable_type,omitempty"`
	Name           *string          `json:"name,omitempty"`
	Abilities      *[]string        `json:"abilities,omitempty"`
	Actor          json.RawMessage  `json:"actor,omitempty"`
	Subject        *SecuritySubject `json:"subject,omitempty"`
	Action         *string          `json:"action,omitempty"`
	Changed        *[]string        `json:"changed,omitempty"`
	App            *SecurityApp     `json:"app,omitempty"`
	Session        *SecuritySession `json:"session,omitempty"`
	HTTPSForced    *bool            `json:"https_forced,omitempty"`
	ClientVersion  *string          `json:"client_version,omitempty"`
	PHPVersion     *string          `json:"php_version,omitempty"`
	LaravelVersion *string          `json:"laravel_version,omitempty"`
}

// Block is a feed IP or CIDR entry and its Unix expiry.
type Block struct {
	Value     string `json:"value"`
	ExpiresAt int64  `json:"expires_at"`
}

// Command is a security feed command.
type Command struct {
	ID       string          `json:"id"`
	Type     string          `json:"type"`
	User     json.RawMessage `json:"user"`
	IssuedAt int64           `json:"issued_at"`
}

// Feed contains security blocks and commands.
type Feed struct {
	Blocks   []Block   `json:"blocks"`
	Commands []Command `json:"commands"`
	Refresh  int       `json:"refresh"`
}

// Ack is the outcome of a security command.
type Ack struct {
	Status string `json:"status"`
	Result string `json:"result"`
}

// Validate checks the acknowledgement contract.
func (a Ack) Validate() error {
	if a.Status != "done" && a.Status != "failed" {
		return errors.New("invalid acknowledgement status")
	}
	if !utf8.ValidString(a.Result) || utf8.RuneCountInString(a.Result) == 0 || utf8.RuneCountInString(a.Result) > 255 {
		return errors.New("invalid acknowledgement result")
	}
	return nil
}

// Result contains the ingest response counters.
type Result struct {
	Written int `json:"written"`
	Queued  int `json:"queued"`
	Dropped int `json:"dropped"`
}

const (
	// SecurityLogin identifies the login security kind.
	SecurityLogin = "login"
	// SecurityLoginFailed identifies the login_failed security kind.
	SecurityLoginFailed = "login_failed"
	// SecurityLockout identifies the lockout security kind.
	SecurityLockout = "lockout"
	// SecurityLogout identifies the logout security kind.
	SecurityLogout = "logout"
	// SecurityPasswordReset identifies the password_reset security kind.
	SecurityPasswordReset = "password_reset"
	// SecurityVerified identifies the verified security kind.
	SecurityVerified = "verified"
	// SecurityTwoFactorEnabled identifies the two_factor_enabled security kind.
	SecurityTwoFactorEnabled = "two_factor_enabled"
	// SecurityTwoFactorDisabled identifies the two_factor_disabled security kind.
	SecurityTwoFactorDisabled = "two_factor_disabled"
	// SecurityForbidden identifies the forbidden security kind.
	SecurityForbidden = "forbidden"
	// SecurityCsrf identifies the csrf security kind.
	SecurityCsrf = "csrf"
	// SecurityRateLimited identifies the rate_limited security kind.
	SecurityRateLimited = "rate_limited"
	// SecurityUnauthenticated identifies the unauthenticated security kind.
	SecurityUnauthenticated = "unauthenticated"
	// SecurityProbe identifies the probe security kind.
	SecurityProbe = "probe"
	// SecurityTokenCreated identifies the token_created security kind.
	SecurityTokenCreated = "token_created"
	// SecurityTokenDeleted identifies the token_deleted security kind.
	SecurityTokenDeleted = "token_deleted"
	// SecurityPrivileged identifies the privileged security kind.
	SecurityPrivileged = "privileged"
	// SecurityPosture identifies the posture security kind.
	SecurityPosture = "posture"
)
