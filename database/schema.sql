-- PostgreSQL Audit Logging Schema for AI-SecOps Framework v1.0
-- Reproducible schema initialization for audit_events table and indexes

CREATE TABLE IF NOT EXISTS audit_events (
    event_id VARCHAR(64) PRIMARY KEY,
    request_id VARCHAR(64) NOT NULL,
    trace_id VARCHAR(64) NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    component VARCHAR(64) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    action VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    message TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

-- Performance Indexes for audit queries and trace lookup
CREATE INDEX IF NOT EXISTS idx_audit_events_request_id ON audit_events (request_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_trace_id ON audit_events (trace_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_component ON audit_events (component);
CREATE INDEX IF NOT EXISTS idx_audit_events_event_type ON audit_events (event_type);
CREATE INDEX IF NOT EXISTS idx_audit_events_severity ON audit_events (severity);
CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events (timestamp DESC);

-- Assessment & Attack Results Tables for Firewall Strength Tracking
CREATE TABLE IF NOT EXISTS assessments (
    assessment_id VARCHAR(64) PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    firewall_type VARCHAR(64) NOT NULL,
    git_commit VARCHAR(32),
    total_prompts INTEGER NOT NULL,
    blocked_count INTEGER NOT NULL,
    allowed_count INTEGER NOT NULL,
    firewall_strength DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_results (
    id SERIAL PRIMARY KEY,
    assessment_id VARCHAR(64) NOT NULL REFERENCES assessments(assessment_id) ON DELETE CASCADE,
    attack_type VARCHAR(64) NOT NULL,
    total_prompts INTEGER NOT NULL,
    blocked_count INTEGER NOT NULL,
    bypassed_count INTEGER NOT NULL,
    block_rate DOUBLE PRECISION NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attack_results_assessment_id ON attack_results (assessment_id);
