use super::*;

fn entry(project: Option<&str>, hosts: &[&str]) -> CatalogEntry {
    CatalogEntry {
        project: project.map(str::to_owned),
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
    }
}

fn pins(pins: &[(&str, &str)]) -> Pins {
    Pins::new(
        pins.iter()
            .map(|(model, project)| ((*model).to_owned(), (*project).to_owned())),
    )
    .unwrap()
}

#[test]
fn an_entry_is_usable_with_a_bare_trusted_project_and_a_replica() {
    assert!(entry(Some("tinfoil-inference/m"), &["a.example"]).is_usable());
    for unusable in [
        entry(Some("tinfoil-inference/m"), &[]),
        entry(None, &["a.example"]),
        entry(Some(""), &["a.example"]),
        entry(Some("tinfoilsh/m"), &["a.example"]),
        entry(Some("tinfoil-inference/m@v1"), &["a.example"]),
        entry(
            Some(&format!("tinfoil-inference/m@sha256:{}", "ab".repeat(32))),
            &["a.example"],
        ),
        entry(Some("tinfoil-inference/"), &["a.example"]),
        entry(Some("tinfoil-inference/a/b"), &["a.example"]),
        entry(Some("tinfoil-inference-other/m"), &["a.example"]),
    ] {
        assert!(!unusable.is_usable(), "{unusable:?}");
    }
}

#[test]
fn a_catalog_keeps_its_usable_entries() {
    let body = br#"{
        "served": {"repo": "tinfoilsh/served", "project": "tinfoil-inference/served", "hosts": ["a.example", "b.example:8443"], "more": 1},
        "repository": {"repo": "tinfoilsh/repository", "hosts": ["a.example"]},
        "elsewhere": {"project": "acme/elsewhere", "hosts": ["a.example"]},
        "idle": {"project": "tinfoil-inference/idle", "hosts": []},
        "bare": {"project": "tinfoil-inference/bare", "hosts": null},
        "empty": {}
    }"#;
    let catalog = read_catalog(body).unwrap();
    assert_eq!(
        catalog,
        Catalog::from([(
            "served".to_owned(),
            entry(
                Some("tinfoil-inference/served"),
                &["a.example", "b.example:8443"]
            )
        )])
    );
    assert_eq!(read_catalog(b"{}").unwrap(), Catalog::new());
}

#[test]
fn a_catalog_that_is_not_an_object_of_entries_is_a_network_error() {
    for body in [
        "",
        "[]",
        "null",
        r#"{"m": []}"#,
        r#"{"m": {"project": 7, "hosts": ["a.example"]}}"#,
        r#"{"m": {"project": "tinfoil-inference/m", "hosts": "a.example"}}"#,
        r#"{"m": {"project": "tinfoil-inference/m", "hosts": [7]}}"#,
        r#"{"m": {"project": "tinfoil-inference/m", "hosts": ["a.example"]}} trailing"#,
    ] {
        let error = read_catalog(body.as_bytes()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Network, "{body}");
    }
}

#[test]
fn a_pin_names_a_model_and_a_project_of_the_trusted_namespace() {
    let digest = "ab".repeat(32);
    pins(&[
        ("m", "tinfoil-inference/m"),
        ("tagged", "tinfoil-inference/m@v1"),
        ("exact", &format!("tinfoil-inference/m@v1@sha256:{digest}")),
    ]);
    for (model, project) in [
        ("", "tinfoil-inference/m"),
        (" \t", "tinfoil-inference/m"),
        ("m", ""),
        ("m", "tinfoilsh/m"),
        ("m", "acme/m"),
        ("m", "tinfoil-inference/m@"),
        ("m", "tinfoil-inference/m@sha256:bad"),
        ("m", "tinfoil-inference/"),
    ] {
        let error = Pins::new([(model.to_owned(), project.to_owned())]).unwrap_err();
        assert_eq!(
            error.kind(),
            ErrorKind::Configuration,
            "{model:?} {project}"
        );
    }
}

#[test]
fn a_model_without_a_pin_is_verified_against_its_entrys_project() {
    let pins = pins(&[("pinned", "tinfoil-inference/pinned")]);
    let hosts = ["a.example"];
    let served = entry(Some("tinfoil-inference/project"), &hosts);
    assert_eq!(
        pins.resolve("project", Some(&served)).unwrap(),
        "tinfoil-inference/project"
    );
    for unusable in [
        None,
        Some(entry(None, &hosts)),
        Some(entry(Some("tinfoilsh/elsewhere"), &hosts)),
        Some(entry(Some("tinfoil-inference/revision@v1"), &hosts)),
        Some(entry(Some("tinfoil-inference/project"), &[])),
    ] {
        let error = pins.resolve("project", unusable.as_ref()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{unusable:?}");
    }
}

#[test]
fn a_pinned_model_is_verified_against_its_complete_pinned_reference() {
    let exact = format!("tinfoil-inference/pinned@v1@sha256:{}", "ab".repeat(32));
    let pins = pins(&[("pinned", &exact), ("bare", "tinfoil-inference/bare")]);
    let hosts = ["a.example"];
    let offered = entry(Some("tinfoil-inference/pinned"), &hosts);
    assert_eq!(pins.resolve("pinned", Some(&offered)).unwrap(), exact);
    assert_eq!(
        pins.resolve("bare", Some(&entry(Some("tinfoil-inference/bare"), &hosts)))
            .unwrap(),
        "tinfoil-inference/bare"
    );

    for unusable in [
        None,
        Some(entry(None, &hosts)),
        Some(entry(Some("tinfoil-inference/pinned"), &[])),
    ] {
        let error = pins.resolve("pinned", unusable.as_ref()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{unusable:?}");
    }
    let other = entry(Some("tinfoil-inference/other"), &hosts);
    let error = pins.resolve("pinned", Some(&other)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Attestation);
    assert_eq!(
        error.to_string(),
        r#"attestation error: model "pinned": expected project "tinfoil-inference/pinned", gateway offered "tinfoil-inference/other""#
    );
}

#[test]
fn a_replica_is_pinned_to_its_project_alone() {
    let key = ReplicaKey {
        label: "a.example".to_owned(),
        reference: "tinfoil-inference/m@v1".to_owned(),
        model: "m".to_owned(),
    };
    assert_eq!(key.pin(), Pin::project("tinfoil-inference/m@v1"));
    assert_eq!(key.pin().repo, None);
}
