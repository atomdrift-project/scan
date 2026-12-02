use super::{has_qualifier, without_environment_marker};

#[test]
fn a_qualifier_is_found_by_key_only() {
    assert!(has_qualifier(
        "pkg:pypi/x?version_requirement=%3E%3D1",
        "version_requirement"
    ));
    assert!(has_qualifier(
        "pkg:cargo/x?a=1&version_requirement=2#sub",
        "version_requirement"
    ));
    assert!(!has_qualifier("pkg:pypi/x", "version_requirement"));
    assert!(!has_qualifier(
        "pkg:pypi/x?other=version_requirement=",
        "version_requirement"
    ));
    assert!(!has_qualifier(
        "pkg:pypi/x#version_requirement=1",
        "version_requirement"
    ));
}

/// The condition a PyPI requirement was declared under is not part of the
/// package it names: it goes, wherever it sits, and nothing else does.
#[test]
fn an_environment_marker_is_dropped_from_a_locator() {
    for (with, without) in [
        (
            "pkg:pypi/pandas@3.1.2?environment_marker=extra%20%3D%3D%20%27test%27",
            "pkg:pypi/pandas@3.1.2",
        ),
        (
            "pkg:pypi/lxml?vers=vers:pypi/%3E%3D5&environment_marker=extra%20%3D%3D%20%22all%22",
            "pkg:pypi/lxml?vers=vers:pypi/%3E%3D5",
        ),
        (
            "pkg:pypi/x?environment_marker=a&file_name=x.whl",
            "pkg:pypi/x?file_name=x.whl",
        ),
        (
            "pkg:pypi/x?a=1&environment_marker=b&c=2#sub",
            "pkg:pypi/x?a=1&c=2#sub",
        ),
        ("pkg:pypi/x?environment_marker=a#sub", "pkg:pypi/x#sub"),
    ] {
        assert_eq!(
            without_environment_marker(with).as_deref(),
            Some(without),
            "{with}"
        );
    }
    for untouched in [
        "pkg:pypi/x@1.0",
        "pkg:pypi/x?repository_url=https://mirror.test/?environment_marker_like=1",
        "pkg:pypi/environment_marker=x",
    ] {
        assert_eq!(without_environment_marker(untouched), None, "{untouched}");
    }
}
