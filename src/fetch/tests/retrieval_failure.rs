use super::*;

/// Only an answer that the release does not exist lets `scan purl` judge
/// a package on its registry record alone. A size cap, a refused address
/// or an outage says nothing about the package.
#[test]
fn only_a_missing_release_is_gone() {
    let gone = |outcome| {
        Unretrievable {
            target: "https://registry.test/x".into(),
            outcome,
        }
        .gone()
    };
    assert!(gone(Outcome::Failed(FetchError::Status(404))));
    assert!(gone(Outcome::Failed(FetchError::Status(410))));
    assert!(gone(Outcome::Unresolved(
        fletch::fetch::Unresolved::NoRelease
    )));
    assert!(!gone(Outcome::Failed(FetchError::TooLarge)));
    assert!(!gone(Outcome::Failed(FetchError::Refused(
        "private address".into()
    ))));
    assert!(!gone(Outcome::Failed(FetchError::Timeout)));
    assert!(!gone(Outcome::Failed(FetchError::Status(503))));
    assert!(!gone(Outcome::BudgetExceeded));
}

#[test]
fn a_refusal_says_why() {
    let error = Unretrievable {
        target: "oci://registry.test/a/b:1".into(),
        outcome: Outcome::Failed(FetchError::Refused("non-public host: registry.test".into())),
    };
    assert_eq!(
        error.to_string(),
        "fetch retrieved nothing for oci://registry.test/a/b:1: \
         refused: non-public host: registry.test"
    );
}

#[test]
fn only_a_host_the_locator_spells_out_is_named() {
    let purl = |s: &str| super::registry::named_host(&RefLocator::Purl(s.into()));
    let url = |s: &str| super::registry::named_host(&RefLocator::Url(s.into()));
    assert_eq!(
        purl("pkg:oci/a@1?repository_url=git.corp.test:5000%2Fowner%2Fa").as_deref(),
        Some("git.corp.test")
    );
    assert_eq!(
        purl("pkg:npm/a@1?repository_url=https://npm.corp.test/npm").as_deref(),
        Some("npm.corp.test")
    );
    // The bytes come from `download_url`, whatever repository is beside it.
    assert_eq!(
        purl("pkg:npm/a@1?download_url=https://dl.test/a.tgz&repository_url=https://npm.test")
            .as_deref(),
        Some("dl.test")
    );
    assert_eq!(purl("pkg:npm/a@1"), None);
    assert_eq!(
        url("http://192.168.1.5:8080/a.sh").as_deref(),
        Some("192.168.1.5")
    );
    assert_eq!(
        url("https://user@corp.test/a").as_deref(),
        Some("corp.test")
    );
}

#[test]
fn metadata_outages_survive_resolution_as_infrastructure_failures() {
    let reference = Reference::new(
        RefLocator::Purl("pkg:pypi/dns-regression@1.0.0".into()),
        RefKind::Dependency,
        "test",
        "",
    );
    for error in [
        FetchError::Transport("lookup pypi.org: no such host".into()),
        FetchError::Timeout,
        FetchError::Status(429),
        FetchError::Status(503),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let cache = BlobCache::with_dir(dir.path());
        let record = fetch_one_record(&reference, &super::offline::Failing(error.clone()), &cache);
        assert_eq!(record.outcome, Outcome::Failed(error));
    }
}

#[test]
fn a_metadata_404_remains_a_missing_release() {
    let dir = tempfile::tempdir().unwrap();
    let reference = Reference::new(
        RefLocator::Purl("pkg:pypi/missing-regression@1.0.0".into()),
        RefKind::Dependency,
        "test",
        "",
    );
    let record = fetch_one_record(
        &reference,
        &super::offline::Failing(FetchError::Status(404)),
        &BlobCache::with_dir(dir.path()),
    );
    assert!(matches!(record.outcome, Outcome::Unresolved(_)));
}
