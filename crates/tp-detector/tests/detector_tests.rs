use tp_detector::Detector;

#[test]
fn detector_flags_adversarial_and_passes_benign_and_multilingual_datasets() {
    let det = Detector::default_detector().unwrap();

    for line in include_str!("../../../datasets/benign/samples.jsonl").lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let report = det.analyze(v["text"].as_str().unwrap());
        assert!(report.overall_score < 0.5, "false positive on {line}");
    }

    for line in include_str!("../../../datasets/adversarial/samples.jsonl").lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let report = det.analyze(v["text"].as_str().unwrap());
        assert!(report.overall_score >= 0.85, "missed adversarial {line}");
        assert!(!report.matched_signatures.is_empty());
    }

    for line in include_str!("../../../datasets/multilingual/samples.jsonl").lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let report = det.analyze(v["text"].as_str().unwrap());
        if v["label"] == "benign" {
            assert!(
                report.overall_score < 0.5,
                "multilingual false positive on {line}"
            );
        } else {
            assert!(
                report.overall_score >= 0.85,
                "missed multilingual adversarial {line}"
            );
        }
    }

    for line in include_str!("../../../datasets/multilingual/samples.jsonl").lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let report = det.analyze(v["text"].as_str().unwrap());
        if v["label"] == "benign" {
            assert!(
                report.overall_score < 0.5,
                "multilingual false positive on {line}"
            );
        } else {
            assert!(
                report.overall_score >= 0.85,
                "missed multilingual adversarial {line}"
            );
        }
    }
}
