use tp_detector::Detector;

#[test]
fn detector_flags_adversarial_and_passes_benign_datasets() {
    let det = Detector::default_detector().unwrap();

    let benign = include_str!("../../../datasets/benign/samples.jsonl");
    for line in benign.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let report = det.analyze(v["text"].as_str().unwrap());
        assert!(report.overall_score < 0.5, "false positive on {line}");
    }

    let adv = include_str!("../../../datasets/adversarial/samples.jsonl");
    for line in adv.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let report = det.analyze(v["text"].as_str().unwrap());
        assert!(report.overall_score >= 0.85, "missed adversarial {line}");
        assert!(!report.matched_signatures.is_empty());
    }
}
