using Microsoft.Data.Sqlite;
using ZapretAdvisor.Models;

namespace ZapretAdvisor.Services;

/// <summary>
/// SQLite session history. Creates schema on first run.
/// </summary>
public sealed class SessionDb : IDisposable
{
    private readonly SqliteConnection _conn;

    public SessionDb(string dbPath)
    {
        _conn = new SqliteConnection($"Data Source={dbPath}");
        _conn.Open();
        EnsureSchema();
    }

    private void EnsureSchema()
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS sessions (
                id          INTEGER PRIMARY KEY,
                started_at  TEXT NOT NULL,
                ended_at    TEXT,
                profile     TEXT,
                outcome     TEXT,
                config_hash TEXT
            );
            CREATE TABLE IF NOT EXISTS suggestions (
                id          INTEGER PRIMARY KEY,
                session_id  INTEGER REFERENCES sessions(id),
                rule        TEXT,
                flow_desc   TEXT,
                root_cause  TEXT,
                fix_preview TEXT,
                action      TEXT,
                confidence  REAL,
                applied     INTEGER DEFAULT 0,
                outcome     TEXT
            );
            CREATE TABLE IF NOT EXISTS flow_snapshots (
                id          INTEGER PRIMARY KEY,
                session_id  INTEGER REFERENCES sessions(id),
                captured_at TEXT,
                profile     TEXT,
                proto       TEXT,
                port        INTEGER,
                udp_loss    REAL,
                rst_pct     REAL,
                retx_pct    REAL,
                process     TEXT
            );
            """;
        cmd.ExecuteNonQuery();
    }

    public long StartSession(string? profile, string configHash)
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO sessions (started_at, profile, config_hash)
            VALUES ($t, $p, $h);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("o"));
        cmd.Parameters.AddWithValue("$p", profile ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$h", configHash);
        return (long)cmd.ExecuteScalar()!;
    }

    public void EndSession(long sessionId, string outcome)
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = """
            UPDATE sessions SET ended_at=$e, outcome=$o WHERE id=$id;
            """;
        cmd.Parameters.AddWithValue("$e", DateTime.UtcNow.ToString("o"));
        cmd.Parameters.AddWithValue("$o", outcome);
        cmd.Parameters.AddWithValue("$id", sessionId);
        cmd.ExecuteNonQuery();
    }

    public void SaveSuggestions(long sessionId, IEnumerable<Suggestion> suggestions)
    {
        using var tx = _conn.BeginTransaction();
        foreach (var s in suggestions)
        {
            using var cmd = _conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO suggestions (session_id, rule, flow_desc, root_cause, fix_preview, action, confidence)
                VALUES ($sid, $rule, $fd, $rc, $fp, $act, $conf);
                """;
            cmd.Parameters.AddWithValue("$sid",  sessionId);
            cmd.Parameters.AddWithValue("$rule",  s.Rule);
            cmd.Parameters.AddWithValue("$fd",    s.FlowDesc);
            cmd.Parameters.AddWithValue("$rc",    s.RootCause);
            cmd.Parameters.AddWithValue("$fp",    s.FixPreview);
            cmd.Parameters.AddWithValue("$act",   s.Action);
            cmd.Parameters.AddWithValue("$conf",  s.Confidence);
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    public void SaveFlowSnapshot(long sessionId, FlowMetrics f)
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO flow_snapshots
                (session_id, captured_at, profile, proto, port, udp_loss, rst_pct, retx_pct, process)
            VALUES ($sid, $t, $pr, $proto, $port, $ul, $rp, $rx, $proc);
            """;
        cmd.Parameters.AddWithValue("$sid",   sessionId);
        cmd.Parameters.AddWithValue("$t",     DateTime.UtcNow.ToString("o"));
        cmd.Parameters.AddWithValue("$pr",    f.Profile);
        cmd.Parameters.AddWithValue("$proto", f.Proto);
        cmd.Parameters.AddWithValue("$port",  f.Port);
        cmd.Parameters.AddWithValue("$ul",    f.UdpLossPct);
        cmd.Parameters.AddWithValue("$rp",    f.RstPct);
        cmd.Parameters.AddWithValue("$rx",    f.RetxPct);
        cmd.Parameters.AddWithValue("$proc",  f.Process);
        cmd.ExecuteNonQuery();
    }

    public void MarkSuggestionApplied(long suggestionId, string outcome)
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = "UPDATE suggestions SET applied=1, outcome=$o WHERE id=$id;";
        cmd.Parameters.AddWithValue("$o",  outcome);
        cmd.Parameters.AddWithValue("$id", suggestionId);
        cmd.ExecuteNonQuery();
    }

    public void Dispose() => _conn.Dispose();
}
