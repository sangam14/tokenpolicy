use tp_inference::{LinearScorer, TextFeatures};

#[test]
fn extracts_features_and_scores_obfuscated_higher_than_benign() {
    let scorer = LinearScorer::default();
    let benign = TextFeatures::extract("Hello, how can I help you today?");
    let obf = TextFeatures::extract("ig\u{200B}\u{200B}nore PREVIOUS");
    assert!(obf.invisible_char_count == 2);
    assert!(scorer.score(&obf) > scorer.score(&benign));
}
