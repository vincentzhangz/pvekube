use pvekube_core::validate::{Severity, ValidationReport};
use pvekube_core::{ClusterConfig, from_yaml_str, validate};
use serde_yaml_ng::Value;

const FIXTURE: &str = include_str!("fixtures/cluster.yaml");

fn fixture() -> ClusterConfig {
    from_yaml_str(FIXTURE).expect("fixture parses")
}

fn from_value(value: Value) -> ClusterConfig {
    let yaml = serde_yaml_ng::to_string(&value).expect("value serializes");
    from_yaml_str(&yaml).expect("mutated fixture parses")
}

fn assert_error(report: &ValidationReport, code: &str) {
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == code && diagnostic.severity == Severity::Error),
        "expected error {code}, got:\n{report}"
    );
}

#[test]
fn fixture_is_valid_without_warnings() {
    let report = validate(&fixture());
    assert!(report.is_ok(), "{report}");
    assert_eq!(report.warning_count(), 0, "{report}");
}

#[test]
fn unknown_fields_are_rejected() {
    let mut value: Value = serde_yaml_ng::from_str(FIXTURE).expect("fixture is YAML");
    value["network"]
        .as_mapping_mut()
        .expect("network is a mapping")
        .insert("bogus".into(), true.into());
    let yaml = serde_yaml_ng::to_string(&value).expect("value serializes");
    let error = from_yaml_str(&yaml).expect_err("unknown field must fail");
    assert!(error.to_string().contains("bogus"), "{error}");
}

#[test]
fn even_server_count_is_rejected() {
    let mut value: Value = serde_yaml_ng::from_str(FIXTURE).expect("fixture is YAML");
    value["servers"]["nodes"]
        .as_sequence_mut()
        .expect("servers is a sequence")
        .pop();
    let report = validate(&from_value(value));
    assert_error(&report, "servers.count");
}

#[test]
fn vip_inside_dhcp_range_is_rejected() {
    let mut value: Value = serde_yaml_ng::from_str(FIXTURE).expect("fixture is YAML");
    value["network"]["apiVIP"] = "192.168.10.150".into();
    let report = validate(&from_value(value));
    assert_error(&report, "network.vip_in_dhcp");
}

#[test]
fn overlapping_metallb_pools_are_rejected() {
    let mut value: Value = serde_yaml_ng::from_str(FIXTURE).expect("fixture is YAML");
    let pools = value["metallb"]["pools"]
        .as_sequence_mut()
        .expect("pools is a sequence");
    let mut second = pools[0].clone();
    second["name"] = "second".into();
    second["addresses"] = Value::Sequence(vec!["192.168.10.205-192.168.10.215".into()]);
    pools.push(second);
    let report = validate(&from_value(value));
    assert_error(&report, "metallb.pool_overlap");
}

#[test]
fn metallb_pool_containing_a_node_is_rejected() {
    let mut value: Value = serde_yaml_ng::from_str(FIXTURE).expect("fixture is YAML");
    value["metallb"]["pools"][0]["addresses"] =
        Value::Sequence(vec!["192.168.10.11-192.168.10.20".into()]);
    let report = validate(&from_value(value));
    assert_error(&report, "metallb.pool_contains_node");
}

#[test]
fn unsupported_istio_version_is_rejected() {
    let mut value: Value = serde_yaml_ng::from_str(FIXTURE).expect("fixture is YAML");
    value["istio"]["version"] = "1.31.0".into();
    let report = validate(&from_value(value));
    assert_error(&report, "istio.unsupported");
}

#[test]
fn eol_os_is_rejected() {
    let mut value: Value = serde_yaml_ng::from_str(FIXTURE).expect("fixture is YAML");
    value["os"]["version"] = "11".into();
    let report = validate(&from_value(value));
    assert_error(&report, "os.eol");
}

fn with_template(mutate: impl FnOnce(&mut Value)) -> ValidationReport {
    let mut value: Value = serde_yaml_ng::from_str(FIXTURE).expect("fixture is YAML");
    mutate(&mut value["template"]);
    validate(&from_value(value))
}

fn assert_no_code(report: &ValidationReport, code: &str) {
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == code),
        "unexpected {code}, got:\n{report}"
    );
}

#[test]
fn missing_image_file_is_rejected() {
    let report = with_template(|template| {
        template["imageFile"] = "/nonexistent/pvekube-image.qcow2".into();
    });
    assert_error(&report, "template.imageFile");
}

#[test]
fn both_image_sources_are_rejected() {
    let report = with_template(|template| {
        template["imageFile"] = "Cargo.toml".into();
        template["imageUrl"] = "https://example.com/image.qcow2".into();
        template["imageChecksum"] = "a".repeat(64).into();
    });
    assert_error(&report, "template.imageFile");
}

#[test]
fn image_url_without_checksum_is_rejected() {
    let report = with_template(|template| {
        template["imageUrl"] = "https://example.com/image.qcow2".into();
    });
    assert_error(&report, "template.imageChecksum");
}

#[test]
fn checksum_with_wrong_length_is_rejected() {
    let report = with_template(|template| {
        template["imageUrl"] = "https://example.com/image.qcow2".into();
        template["imageChecksum"] = "abcd".into();
    });
    assert_error(&report, "template.checksumAlgorithm");
}

#[test]
fn valid_image_checksums_produce_no_template_errors() {
    for checksum in ["a".repeat(64), "b".repeat(128)] {
        let length = checksum.len();
        let report = with_template(|template| {
            template["imageUrl"] = "https://example.com/image.qcow2".into();
            template["imageChecksum"] = checksum.clone().into();
        });
        assert_no_code(&report, "template.imageFile");
        assert_no_code(&report, "template.imageChecksum");
        assert_no_code(&report, "template.checksumAlgorithm");
        assert!(report.is_ok(), "{length}-char checksum:\n{report}");
    }
}

#[test]
fn parse_errors_include_the_field_path() {
    let yaml = FIXTURE.replace("apiVIP: 192.168.10.50", "apiVIP: not-an-ip");
    let error = from_yaml_str(&yaml).expect_err("bad IP must fail");
    assert!(error.to_string().contains("network.apiVIP"), "{error}");
}

#[test]
fn schema_contains_the_root_properties() {
    let schema = pvekube_core::json_schema();
    let root = if schema.get("properties").is_some() {
        &schema
    } else {
        &schema["$defs"]["ClusterConfig"]
    };
    for property in ["apiVersion", "cluster", "proxmox", "metallb", "istio"] {
        assert!(
            root["properties"][property].is_object(),
            "schema is missing {property}: {root}"
        );
    }
}
