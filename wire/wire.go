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
	// V is the protocol version.
	V int `json:"v"`
	// Environment is the environment name.
	Environment string `json:"environment"`
	// Deploy is the deployment identifier.
	Deploy *string `json:"deploy"`
	// Server is the server identifier.
	Server string `json:"server"`
	// Records is the encoded records.
	Records []json.RawMessage `json:"records"`
}

// Event contains fields common to traced records.
type Event struct {
	// T is the record type.
	T string `json:"t"`
	// At is the event timestamp.
	At float64 `json:"at"`
	// Trace is the trace identifier.
	Trace string `json:"trace"`
}

// Timing contains optional request lifecycle correlation fields. PhaseID may be JSON null.
type Timing struct {
	// OffsetMS is the offset in milliseconds.
	OffsetMS *float64 `json:"offset_ms,omitempty"`
	// PhaseID is the lifecycle phase identifier.
	PhaseID json.RawMessage `json:"phase_id,omitempty"`
}

// Identity contains the user fields emitted on requests and exceptions.
type Identity struct {
	// User is the user identifier.
	User *string `json:"user"`
	// UserName is the user name.
	UserName json.RawMessage `json:"user_name,omitempty"`
	// UserEmail is the user email.
	UserEmail json.RawMessage `json:"user_email,omitempty"`
}

// TraceFrame describes one exception stack frame.
type TraceFrame struct {
	// File is the file path.
	File *string `json:"file"`
	// Line is the line number.
	Line *int `json:"line"`
	// Function is the function name.
	Function string `json:"function"`
	// InApp is the whether the frame belongs to the application.
	InApp bool `json:"in_app"`
	// Source is the source context.
	Source json.RawMessage `json:"source,omitempty"`
}

// Exception is an exception record.
type Exception struct {
	Event
	Identity
	// Class is the class name.
	Class string `json:"class"`
	// Message is the message.
	Message string `json:"message"`
	// File is the file path.
	File string `json:"file"`
	// Line is the line number.
	Line int `json:"line"`
	// TraceFrames is the stack frames.
	TraceFrames []TraceFrame `json:"trace_frames"`
	// Handled is the whether the exception was handled.
	Handled bool `json:"handled"`
}

// Phase is a measured request lifecycle phase.
type Phase struct {
	// ID is the identifier.
	ID string `json:"id"`
	// Name is the name.
	Name string `json:"name"`
	// OffsetMS is the offset in milliseconds.
	OffsetMS float64 `json:"offset_ms"`
	// DurationMS is the duration in milliseconds.
	DurationMS float64 `json:"duration_ms"`
}

// Request is an inbound request record.
type Request struct {
	Event
	Identity
	// Method is the HTTP method.
	Method string `json:"method"`
	// Route is the route name.
	Route *string `json:"route"`
	// Path is the request path.
	Path string `json:"path"`
	// Status is the status.
	Status int `json:"status"`
	// Payload is the request payload.
	Payload json.RawMessage `json:"payload,omitempty"`
	// IP is the IP address.
	IP json.RawMessage `json:"ip,omitempty"`
	// UA is the user agent.
	UA json.RawMessage `json:"ua,omitempty"`
	// StartedAt is the start timestamp.
	StartedAt float64 `json:"started_at"`
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// LifecycleTotalMS is the total lifecycle duration in milliseconds.
	LifecycleTotalMS *float64 `json:"lifecycle_total_ms"`
	// Phases is the lifecycle phases.
	Phases []Phase `json:"phases"`
}

// Job is a queue job record.
type Job struct {
	Event
	Timing
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// Class is the class name.
	Class string `json:"class"`
	// Queue is the queue name.
	Queue *string `json:"queue"`
	// Attempt is the attempt number.
	Attempt int `json:"attempt"`
	// Status is the status.
	Status string `json:"status"`
}

// CommandEvent is a console command record, distinct from a feed Command.
type CommandEvent struct {
	Event
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// Name is the name.
	Name string `json:"name"`
	// Exit is the exit code.
	Exit int `json:"exit"`
}

// Task is a scheduled task execution record.
type Task struct {
	Event
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// Command is the command.
	Command string `json:"command"`
	// Cron is the cron expression.
	Cron string `json:"cron"`
	// Status is the status.
	Status string `json:"status"`
}

// Query is a database query record.
type Query struct {
	Event
	Timing
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// SQL is the SQL statement.
	SQL string `json:"sql"`
	// Bindings is the query bindings.
	Bindings []any `json:"bindings,omitempty"`
	// Connection is the connection name.
	Connection *string `json:"connection"`
	// ConnectionType is the connection type.
	ConnectionType string `json:"connection_type"`
	// File is the file path.
	File *string `json:"file"`
	// Line is the line number.
	Line *int `json:"line"`
}

// Cache is a cache operation record.
type Cache struct {
	Event
	Timing
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// Key is the key.
	Key string `json:"key"`
	// Op is the operation.
	Op string `json:"op"`
	// Store is the cache store.
	Store string `json:"store"`
}

// Mail is a sent-mail record.
type Mail struct {
	Event
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// Class is the class name.
	Class string `json:"class"`
	// ToCount is the recipient count.
	ToCount int `json:"to_count"`
}

// Notification is a sent-notification record.
type Notification struct {
	Event
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// Class is the class name.
	Class string `json:"class"`
	// Channel is the channel.
	Channel string `json:"channel"`
}

// HTTP is an outgoing HTTP request record.
type HTTP struct {
	Event
	Timing
	// MS is the duration in milliseconds.
	MS float64 `json:"ms"`
	// Method is the HTTP method.
	Method string `json:"method"`
	// Host is the host.
	Host *string `json:"host"`
	// URL is the URL.
	URL string `json:"url"`
	// Status is the status.
	Status int `json:"status"`
}

// Log is a log record; Context can be an object or array.
type Log struct {
	Event
	// Level is the log level.
	Level string `json:"level"`
	// Channel is the channel.
	Channel string `json:"channel"`
	// Message is the message.
	Message string `json:"message"`
	// Context is the log context.
	Context json.RawMessage `json:"context"`
}

// ScheduleTask describes an entry in a schedule inventory.
type ScheduleTask struct {
	// Command is the command.
	Command string `json:"command"`
	// Cron is the cron expression.
	Cron string `json:"cron"`
	// Timezone is the timezone.
	Timezone string `json:"timezone"`
}

// Schedule is an inventory record and has no trace.
type Schedule struct {
	// T is the record type.
	T string `json:"t"`
	// At is the event timestamp.
	At float64 `json:"at"`
	// Tasks is the scheduled tasks.
	Tasks []ScheduleTask `json:"tasks"`
}

// SecuritySubject identifies a watched model.
type SecuritySubject struct {
	// Class is the class name.
	Class string `json:"class"`
	// Key is the key.
	Key json.RawMessage `json:"key"`
}

// SecurityApp describes application posture.
type SecurityApp struct {
	// Debug is the debug setting.
	Debug json.RawMessage `json:"debug"`
	// Env is the application environment.
	Env json.RawMessage `json:"env"`
}

// SecuritySession describes session posture.
type SecuritySession struct {
	// Secure is the secure session setting.
	Secure json.RawMessage `json:"secure"`
}

// Security holds common and kind-specific security fields. Raw values preserve nullable and heterogeneous PHP model IDs.
type Security struct {
	Event
	Identity
	// Kind is the security event kind.
	Kind string `json:"kind"`
	// TS is the event timestamp.
	TS float64 `json:"ts"`
	// IP is the IP address.
	IP json.RawMessage `json:"ip"`
	// UA is the user agent.
	UA json.RawMessage `json:"ua"`
	// Guard is the authentication guard.
	Guard json.RawMessage `json:"guard,omitempty"`
	// Identifier is the subject identifier.
	Identifier *string `json:"identifier,omitempty"`
	// Route is the route name.
	Route *string `json:"route,omitempty"`
	// Path is the request path.
	Path *string `json:"path,omitempty"`
	// Key is the key.
	Key *string `json:"key,omitempty"`
	// TokenableID is the token owner identifier.
	TokenableID json.RawMessage `json:"tokenable_id,omitempty"`
	// TokenableType is the token owner type.
	TokenableType json.RawMessage `json:"tokenable_type,omitempty"`
	// Name is the name.
	Name *string `json:"name,omitempty"`
	// Abilities is the token abilities.
	Abilities *[]string `json:"abilities,omitempty"`
	// Actor is the actor identifier.
	Actor json.RawMessage `json:"actor,omitempty"`
	// Subject is the security subject.
	Subject *SecuritySubject `json:"subject,omitempty"`
	// Action is the action.
	Action *string `json:"action,omitempty"`
	// Changed is the changed fields.
	Changed *[]string `json:"changed,omitempty"`
	// App is the application posture.
	App *SecurityApp `json:"app,omitempty"`
	// Session is the session posture.
	Session *SecuritySession `json:"session,omitempty"`
	// HTTPSForced is the whether HTTPS is forced.
	HTTPSForced *bool `json:"https_forced,omitempty"`
	// ClientVersion is the client version.
	ClientVersion *string `json:"client_version,omitempty"`
	// PHPVersion is the PHP version.
	PHPVersion *string `json:"php_version,omitempty"`
	// LaravelVersion is the Laravel version.
	LaravelVersion *string `json:"laravel_version,omitempty"`
}

// Block is a feed IP or CIDR entry and its Unix expiry.
type Block struct {
	// Value is the blocked IP address or CIDR.
	Value string `json:"value"`
	// ExpiresAt is the Unix expiry.
	ExpiresAt int64 `json:"expires_at"`
}

// Command is a security feed command.
type Command struct {
	// ID is the identifier.
	ID string `json:"id"`
	// Type is the command type.
	Type string `json:"type"`
	// User is the user identifier.
	User json.RawMessage `json:"user"`
	// IssuedAt is the Unix issue time.
	IssuedAt int64 `json:"issued_at"`
}

// Feed contains security blocks and commands.
type Feed struct {
	// Blocks is the blocked addresses.
	Blocks []Block `json:"blocks"`
	// Commands is the security commands.
	Commands []Command `json:"commands"`
	// Refresh is the refresh interval.
	Refresh int `json:"refresh"`
}

// Ack is the outcome of a security command.
type Ack struct {
	// Status is the status.
	Status string `json:"status"`
	// Result is the acknowledgement result.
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
	// Written is the number written.
	Written int `json:"written"`
	// Queued is the number queued.
	Queued int `json:"queued"`
	// Dropped is the number dropped.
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
