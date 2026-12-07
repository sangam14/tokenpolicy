use tp_telemetry::{AuditEvent, TelemetrySink, TelemetryVerdict};

#[test]
fn records_verdicts_and_snapshots_accurately() {
    let sink = TelemetrySink::new();
    sink.record(AuditEvent {
        request_id: "req-1".into(),
        verdict: TelemetryVerdict::Allow,
        token_count: 10,
        detector_score: 0.1,
        findings_count: 0,
    });
    sink.record(AuditEvent {
        request_id: "req-2".into(),
        verdict: TelemetryVerdict::Block,
        token_count: 25,
        detector_score: 0.95,
        findings_count: 2,
    });
    let snap = sink.snapshot();
    assert_eq!(snap.total_requests, 2);
    assert_eq!(snap.allow_count, 1);
    assert_eq!(snap.block_count, 1);
    assert_eq!(snap.total_tokens, 35);
    assert_eq!(sink.recent_events().len(), 2);
}
