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

#[test]
fn event_history_is_bounded_and_keeps_the_most_recent_events() {
    let sink = TelemetrySink::with_capacity(2);
    for request_id in ["req-1", "req-2", "req-3"] {
        sink.record(AuditEvent {
            request_id: request_id.into(),
            verdict: TelemetryVerdict::Allow,
            token_count: 1,
            detector_score: 0.0,
            findings_count: 0,
        });
    }

    let events = sink.recent_events();
    assert_eq!(
        events
            .iter()
            .map(|event| event.request_id.as_str())
            .collect::<Vec<_>>(),
        ["req-2", "req-3"]
    );
    assert_eq!(sink.snapshot().total_requests, 3);
}

#[test]
fn zero_capacity_disables_history_but_keeps_metrics() {
    let sink = TelemetrySink::with_capacity(0);
    sink.record(AuditEvent {
        request_id: "req-1".into(),
        verdict: TelemetryVerdict::Block,
        token_count: 4,
        detector_score: 0.9,
        findings_count: 1,
    });

    assert!(sink.recent_events().is_empty());
    assert_eq!(sink.snapshot().total_requests, 1);
    assert_eq!(sink.snapshot().block_count, 1);
    assert_eq!(sink.snapshot().total_tokens, 4);
}
