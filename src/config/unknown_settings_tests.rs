//! What happens to settings this version does not know when `.sopsy.yml` is
//! loaded and saved again.

use super::*;
use serde_yaml_ng::Value;

/// A file from a later release, with something new at every level.
const NEWER_FILE: &str = "\
recipients:
- name: Grace Hopper
  public_key: age1grace
  break_glass: false
  laptop: {serial: 7, seen: [2027-01-01, null]}
- name: Ada
  public_key: age1ada
  break_glass: false
  1: one
encrypted_globs: ['*.encrypted']
key_policy:
  allowed: [onchip]
  max_age: 90d
dotenv:
  environment:
    allowlist: [HOME]
    disallowlist: []
    strict: true
  format: !v2 {quotes: single}
agent:
  allow_caching: false
  cache_ttl: 2h
  members:
    Grace Hopper: {cache_ttl: 45m}
zebra: 1.5
apple: [1, -2, 18446744073709551615, '012', \"two\\nlines\", ~, {}]
true: yes
";

fn parse(raw: &str) -> Config {
    Config::from_yaml(raw).unwrap()
}

fn value(raw: &str) -> Value {
    serde_yaml_ng::from_str(raw).unwrap()
}

fn keys(section: &Value) -> Vec<Value> {
    section.as_mapping().unwrap().keys().cloned().collect()
}

#[test]
fn unknown_settings_come_back_equal_at_every_level() {
    let saved = value(&parse(NEWER_FILE).to_yaml().unwrap());
    let mut expected = value(NEWER_FILE);
    // Written by every save when the file has none.
    expected["join_request_ttl"] = "72h".into();
    assert_eq!(saved, expected);
}

#[test]
fn unknown_settings_keep_their_order_after_the_known_ones() {
    let once = parse(NEWER_FILE).to_yaml().unwrap();
    let names: Vec<Value> = keys(&value(&once));
    let last: Vec<Value> = ["agent", "zebra", "apple"]
        .map(Value::from)
        .into_iter()
        .chain([Value::Bool(true)])
        .collect();
    assert!(names.ends_with(&last), "{names:?}");
    assert_eq!(parse(&once).to_yaml().unwrap(), once, "a second save moves");
}

#[test]
fn a_file_without_unknown_settings_is_written_as_before() {
    let mut config = Config::default();
    config.recipients.push(Recipient::new("Ada", "age1ada"));
    assert_eq!(
        config.to_yaml().unwrap(),
        serde_yaml_ng::to_string(&config).unwrap()
    );
    assert!(config.unknown_setting_names().is_empty());
}

#[test]
fn the_checksum_matches_a_file_with_unknown_settings() {
    let dir = assert_fs::TempDir::new().unwrap();
    let config = parse(NEWER_FILE);
    let path = config.save_to_dir(dir.path()).unwrap();
    let mut loaded = Config::load(&path).unwrap();
    assert_eq!(
        loaded.unknown_setting_names(),
        config.unknown_setting_names()
    );
    loaded.recipients.push(Recipient::new("Joan", "age1joan"));
    loaded.save(&path).unwrap();
    assert_eq!(Config::load(&path).unwrap(), loaded);
}

#[test]
fn a_members_unknown_settings_go_with_the_member() {
    let mut config = parse(NEWER_FILE);
    config
        .recipients
        .retain(|member| member.name != "Grace Hopper");
    let saved = config.to_yaml().unwrap();
    assert!(!saved.contains("laptop"), "{saved}");
    assert_eq!(value(&saved)["recipients"][0][1], "one");
}

/// The section itself is gone from what sopsy knows, not from the file.
#[test]
fn unknown_settings_survive_the_section_they_are_in() {
    let mut config = parse(NEWER_FILE);
    config.key_policy = None;
    config.dotenv = None;
    let saved = value(&config.to_yaml().unwrap());
    assert_eq!(saved["key_policy"], value("max_age: 90d"));
    assert_eq!(saved["dotenv"]["environment"], value("strict: true"));
    assert_eq!(saved["dotenv"]["format"], value("!v2 {quotes: single}"));
}

#[test]
fn unknown_settings_are_named_without_their_values() {
    assert_eq!(
        parse(NEWER_FILE).unknown_setting_names(),
        [
            "agent",
            "zebra",
            "apple",
            "true",
            "key_policy.max_age",
            "dotenv.format",
            "dotenv.environment.strict",
            "recipients.Grace Hopper.laptop",
            "recipients.Ada.1",
        ]
    );
    let hostile = parse("\"a\\e[2Jb\": secret\n");
    assert_eq!(hostile.unknown_setting_names(), ["a\\u{1b}[2Jb"]);
}

#[test]
fn an_older_name_for_a_known_setting_is_known() {
    let config = parse("key_policy: {required: [onchip]}\n");
    assert!(config.unknown_setting_names().is_empty());
    assert!(!config.to_yaml().unwrap().contains("required"));
}

/// Saving a file sopsy cannot hold in full would lose part of it.
#[test]
fn a_file_that_cannot_be_kept_whole_is_refused() {
    for raw in [
        "agent: 1\nagent: 2\n",
        "huge: 340282366920938463463374607431768211455\n",
    ] {
        assert!(Config::from_yaml(raw).is_err(), "{raw}");
    }
}
