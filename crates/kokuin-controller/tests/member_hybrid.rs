use kokuin_controller::{
    EpochLimits, MAX_EVENT_BYTES, fold_epoch_detailed, fold_log, try_digest_of,
};
use serde_json::Value;

#[test]
fn shared_member_epoch_cases() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/fixtures/member-hybrid.json"
    ))
    .unwrap();
    let did = fixture["did"].as_str().unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let mut log = fixture["log"].clone();
        log["events"]
            .as_array_mut()
            .unwrap()
            .push(case["signed"].clone());
        let result = fold_log(did, &log).unwrap();
        let initial = fold_log(
            did,
            &serde_json::json!({ "chain": fixture["log"]["chain"], "events": [] }),
        )
        .unwrap();
        let detail = fold_epoch_detailed(
            did,
            &initial.states,
            log["events"].as_array().unwrap(),
            None,
            EpochLimits::default(),
        )
        .unwrap();
        let digest = try_digest_of(&case["signed"]["event"]).unwrap();
        assert_eq!(
            detail.reasons.get(&digest).map(String::as_str),
            case["reason"].as_str(),
            "{}",
            case["name"]
        );
        assert_eq!(
            result.rejected == 0,
            case["accepted"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn realistic_add_headroom() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../packages/controller/test/fixtures/member-hybrid.json"
    ))
    .unwrap();
    let bytes = sozai_json::canonical::stringify(&fixture["realistic"])
        .unwrap()
        .len();
    assert_eq!(bytes, fixture["measurement"].as_u64().unwrap() as usize);
    assert!(
        bytes as f64 <= MAX_EVENT_BYTES as f64 / 1.25,
        "body {bytes}, limit {MAX_EVENT_BYTES}"
    );
}
