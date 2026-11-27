use schemars::schema_for;
use serde_json::Value;

use crate::config::ClusterConfig;

pub fn json_schema() -> Value {
    serde_json::to_value(schema_for!(ClusterConfig)).expect("JSON Schema is serializable")
}

pub fn json_schema_pretty() -> String {
    let mut output =
        serde_json::to_string_pretty(&json_schema()).expect("JSON Schema is serializable");
    output.push('\n');
    output
}
