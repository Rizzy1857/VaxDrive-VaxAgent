CREATE TABLE IF NOT EXISTS Devices (
    Id              TEXT PRIMARY KEY,
    LastSeen        TEXT NOT NULL,
    OsVersion       TEXT,
    BiosString      TEXT,
    AssetCriticality TEXT DEFAULT 'UNCLASSIFIED'
);

CREATE TABLE IF NOT EXISTS Scans (
    ScanId          TEXT PRIMARY KEY,
    DeviceId        TEXT NOT NULL REFERENCES Devices(Id),
    Timestamp       TEXT NOT NULL,
    PatchLevel      TEXT,
    RawJson         TEXT NOT NULL,
    Quarantined     INTEGER DEFAULT 0,
    IngestedAt      TEXT NOT NULL,
    Completeness    TEXT,
    DefinitionsPackGenerated TEXT,
    EvidenceSchemaVersion INTEGER NOT NULL DEFAULT 0,
    EnvelopeTrust   TEXT NOT NULL DEFAULT 'legacy-unknown',
    SourceContentHash TEXT,
    SourceFilename  TEXT
);

CREATE TABLE IF NOT EXISTS Findings (
    Id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ScanId          TEXT NOT NULL REFERENCES Scans(ScanId),
    DeviceId        TEXT NOT NULL,
    CveId           TEXT NOT NULL,
    Severity        TEXT NOT NULL,
    Component       TEXT NOT NULL,
    Status          TEXT NOT NULL,
    RemediationId   TEXT,
    ResolvedAt      TEXT,
    EscalatedAt     TEXT,
    DefinitionsPackVersion TEXT NOT NULL,
    Suppressed      INTEGER DEFAULT 0,
    SuppressReason  TEXT,
    IgnoredUntil    TEXT
);

CREATE TABLE IF NOT EXISTS PlcNeighbors (
    Id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ScanId          TEXT NOT NULL REFERENCES Scans(ScanId),
    Ip              TEXT NOT NULL,
    Banner          TEXT,
    OpenPorts       TEXT
);

CREATE TABLE IF NOT EXISTS UsbAnomalies (
    Id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ScanId          TEXT NOT NULL REFERENCES Scans(ScanId),
    DeviceId        TEXT NOT NULL,
    Description     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS QuarantinedFiles (
    Id              INTEGER PRIMARY KEY AUTOINCREMENT,
    Filename        TEXT NOT NULL,
    FailureReason   TEXT NOT NULL,
    DetectedAt      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ScanHealthErrors (
    Id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ScanId          TEXT NOT NULL REFERENCES Scans(ScanId),
    Module          TEXT NOT NULL,
    ErrorCode       TEXT,
    ErrorMessage    TEXT NOT NULL,
    Timestamp       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_device ON Findings(DeviceId);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON Findings(Severity);
CREATE INDEX IF NOT EXISTS idx_scans_device ON Scans(DeviceId, Timestamp DESC);

CREATE TABLE IF NOT EXISTS DockAuditEvents (
    LocalSequence INTEGER PRIMARY KEY AUTOINCREMENT,
    EventId TEXT NOT NULL UNIQUE,
    EventVersion INTEGER NOT NULL CHECK (EventVersion = 1),
    EventType TEXT NOT NULL,
    ScanId TEXT NOT NULL,
    OccurredAt TEXT NOT NULL,
    OriginTrust TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS DockAuditOutbox (
    EventId TEXT PRIMARY KEY NOT NULL REFERENCES DockAuditEvents(EventId),
    QueuedAt TEXT NOT NULL,
    AcknowledgedAt TEXT
);

CREATE TABLE IF NOT EXISTS DockSignIns (
    Id INTEGER PRIMARY KEY,
    AccountName TEXT NOT NULL,
    ConfirmedAtUtc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS DockSignInClosures (
    SignInId INTEGER PRIMARY KEY REFERENCES DockSignIns(Id),
    EndedAtUtc TEXT NOT NULL,
    Reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS VerifiedSoftwareNames (
    ScanId TEXT NOT NULL REFERENCES Scans(ScanId) ON DELETE CASCADE,
    DisplayName TEXT NOT NULL,
    PRIMARY KEY (ScanId, DisplayName)
);
