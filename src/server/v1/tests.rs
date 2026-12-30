use super::*;
use crate::model::Level;
use crate::server::decision::V1Finding;
use crate::server::locate::{Answer, Ask, Key, Source, held};

#[tokio::test]
async fn versioned_purl_uses_corpus_even_with_a_clean_local_alias() -> anyhow::Result<()> {
    use super::super::ServerConfig;
    use crate::lookup::Verdict;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let purl = "pkg:pypi/critical-release-choice@1.0.0";
    let clean_sha = "c1".repeat(32);
    let critical_sha = "d2".repeat(32);
    let index = crate::lookup::global().expect("verdict index enabled");
    index.replace(&Verdict {
        sha256: clean_sha.clone(),
        lvl: Level::Clean,
        fpr_policy: None,
        assigned_class: None,
        eng: "local".into(),
        at: "2026-01-02T00:00:00Z".into(),
        purl: Some(purl.into()),
        why: None,
        label: None,
        traits: None,
        traits_at: None,
        hits: Vec::new(),
        drift: None,
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let payload = serde_json::json!({
        "sha256": critical_sha, "purl": purl, "fires_at": 0,
        "engine_version": "corpus", "analyzed_at": "2026-01-01T00:00:00Z", "findings": []
    });
    let corpus = axum::Router::new().route(
        "/v1/lookup",
        axum::routing::get(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            let payload = payload.clone();
            async move { axum::Json(payload) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move { axum::serve(listener, corpus).await });
    let (_router, state) = super::super::assemble(ServerConfig {
        hopper: Some(format!("http://{address}")),
        ..ServerConfig::default()
    })?;
    let key = Key::parse(None, Some(purl), None).expect("valid purl");
    assert!(
        held(index, &key, true).is_none(),
        "one payload cannot stand for its release"
    );
    assert!(
        held(index, &key, false).is_some(),
        "standalone workers retain local lookups"
    );
    let (single, _) = decide(
        state.corpus.as_deref(),
        &key,
        FprSelection::Exact(25),
        false,
    )
    .await;
    assert_eq!(single.fires_at, Level::At(0));
    assert_eq!(single.sha256.as_deref(), Some(critical_sha.as_str()));
    let (Answer::Many(batch), _) = Ask::Many(vec![key.clone(), key])
        .answer(state.corpus.as_ref(), FprSelection::Exact(25), false)
        .await
    else {
        panic!("two keys answer with a list");
    };
    for decision in batch {
        assert_eq!(decision.fires_at, Level::At(0));
        assert_eq!(decision.sha256.as_deref(), Some(critical_sha.as_str()));
    }
    let before = calls.load(Ordering::SeqCst);
    assert!(
        before >= 3,
        "single and batch lookups must reach the corpus"
    );
    let exact = Key::parse(Some(&clean_sha), Some(purl), None).expect("valid keys");
    let (decision, _) = decide(
        state.corpus.as_deref(),
        &exact,
        FprSelection::Exact(25),
        false,
    )
    .await;
    assert_eq!(decision.fires_at, Level::Clean);
    assert_eq!(decision.sha256.as_deref(), Some(clean_sha.as_str()));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        before,
        "digest hits stay artifact-specific"
    );
    task.abort();
    Ok(())
}

/// A pending analysis must send progress before it has an outcome. Use a
/// paused clock and an unpublished flight so neither a fast refusal nor
/// an installed verdict can stand in for the streaming path.
#[tokio::test]
async fn a_pending_analysis_streams_progress_before_its_decision() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use futures_core::Stream as _;
    use std::future::poll_fn;
    use std::pin::Pin;

    let purl = "pkg:npm/stream-fixture@1.0.0";
    let flights = Arc::new(super::super::flight::Flights::default());
    let attachment = flights.join(FlightKey::new(Artifact::Purl(purl.into()), 0, 0));
    let publisher = flights.publisher(attachment.flight());
    let request = V1Analyze {
        request_id: 1,
        started: Instant::now(),
        q: V1Query::parse(None),
        budget: FprSelection::Exact(25),
        follow: RequestFollow {
            policy: crate::fetch::FetchPolicy::default(),
            refresh: false,
            force: false,
        },
        purl: Some((purl.into(), purl.into())),
        url: None,
        path: None,
        origin: None,
    };
    let named = Named::Purl {
        key: purl.into(),
        asked: purl.into(),
    };
    let response =
        tokio::time::timeout(Duration::from_secs(1), answer(&request, attachment, named))
            .await
            .context("a pending analysis did not send headers within one second")?;
    assert_eq!(response.headers()["content-type"], "application/x-ndjson");
    assert_eq!(response.headers()["X-Scan-Follow"], "none");

    let mut body = response.into_body().into_data_stream();
    let progress = tokio::time::timeout(
        Duration::from_secs(5),
        poll_fn(|cx| Pin::new(&mut body).poll_next(cx)),
    )
    .await
    .context("a pending analysis did not send its first progress frame")?
    .context("stream ended before its first progress frame")??;
    let progress: serde_json::Value = serde_json::from_slice(&progress)?;
    assert_eq!(progress["state"], "analyzing");
    assert_eq!(progress["purl"], purl);
    assert!(progress.get("decision").is_none());

    publisher.publish(Outcome::Failed(ApiError::init_failed()));
    let decision = tokio::time::timeout(
        Duration::from_secs(1),
        poll_fn(|cx| Pin::new(&mut body).poll_next(cx)),
    )
    .await
    .context("stream did not send the completed decision")?
    .context("stream ended without a decision")??;
    let decision: serde_json::Value = serde_json::from_slice(&decision)?;
    assert_eq!(decision["decision"], "unavailable");
    assert!(
        tokio::time::timeout(
            Duration::from_secs(1),
            poll_fn(|cx| Pin::new(&mut body).poll_next(cx)),
        )
        .await
        .context("stream did not end after its decision")?
        .is_none()
    );
    Ok(())
}

/// A pending full result streams like a decision and ends with the version 8
/// body, header first, so a caller behind a proxy that cuts idle connections
/// is kept talking for as long as the analysis takes.
#[tokio::test]
async fn a_pending_full_result_streams_progress_then_its_body() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use futures_core::Stream as _;
    use std::future::poll_fn;
    use std::pin::Pin;

    let purl = "pkg:npm/stream-fixture@1.0.0";
    let flights = Arc::new(super::super::flight::Flights::default());
    let attachment = flights.join(FlightKey::new(Artifact::Purl(purl.into()), 0, 0));
    let publisher = flights.publisher(attachment.flight());
    let request = V1Analyze {
        request_id: 1,
        started: Instant::now(),
        q: V1Query::parse(Some("full=1")),
        budget: FprSelection::Exact(25),
        follow: RequestFollow {
            policy: crate::fetch::FetchPolicy::default(),
            refresh: false,
            force: false,
        },
        purl: Some((purl.into(), purl.into())),
        url: None,
        path: None,
        origin: None,
    };
    let named = Named::Purl {
        key: purl.into(),
        asked: purl.into(),
    };
    let response =
        tokio::time::timeout(Duration::from_secs(1), answer(&request, attachment, named))
            .await
            .context("a pending analysis did not send headers within one second")?;
    let mut body = response.into_body().into_data_stream();
    let mut next = async || {
        tokio::time::timeout(
            Duration::from_secs(5),
            poll_fn(|cx| Pin::new(&mut body).poll_next(cx)),
        )
        .await
    };
    let progress = next()
        .await
        .context("no progress frame")?
        .context("ended")??;
    let progress: serde_json::Value = serde_json::from_slice(&progress)?;
    assert_eq!(progress["state"], "analyzing");

    let report: cleave::types::CompactReport = serde_json::from_value(serde_json::json!({
        "rev": "r1",
        "files": [{"id": 0, "path": "x.tgz", "type": "npm", "sha": "a".repeat(64), "size": 1, "traits": []}]
    }))?;
    let result = crate::engine::fixture_result(&"a".repeat(64), &report);
    let expected = result
        .full_body(crate::engine::Members::Kept)
        .context("fixture writes a body")?;
    publisher.publish(Outcome::Report(Box::new(result)));
    let rest = next().await.context("no full result")?.context("ended")??;
    assert_eq!(
        rest.as_ref(),
        expected.as_slice(),
        "the body, whole, ends the stream"
    );
    let header: serde_json::Value =
        serde_json::from_slice(rest.split(|&b| b == b'\n').next().unwrap_or_default())?;
    assert_eq!(header["v"], 8);
    assert!(next().await.context("did not end")?.is_none());
    Ok(())
}

/// A finding says only what is known about it.
///
/// The decision object around it keeps every key at all times; a finding
/// does not, because how much is known about one varies by where it came
/// from. A corpus finding knows the trait and its criticality and nothing
/// else — sending four nulls to say so is most of the object.
#[test]
fn a_finding_omits_what_it_does_not_know() {
    use crate::hopper::Finding;
    let corpus = V1Finding::from_corpus(&Finding {
        id: "intel/feed/malicious".into(),
        crit: 5,
        desc: Some("Cited as malicious by 3 independent sources.".into()),
        ..Default::default()
    });
    let json = serde_json::to_value(&corpus).expect("serialize");
    let obj = json.as_object().expect("object");
    assert!(obj.contains_key("id"), "id is the finding's identity");
    assert!(obj.contains_key("crit"), "crit is always known");
    assert!(obj.contains_key("desc"), "a desc that exists must be sent");
    for absent in ["file", "pkg", "off", "line"] {
        assert!(
            !obj.contains_key(absent),
            "{absent} is unknown here and must be omitted, not null"
        );
    }
    // Never null: absent is how "nothing to say" is spelled in a finding.
    assert!(
        obj.values().all(|v| !v.is_null()),
        "a null survived into a finding: {json}"
    );
}

/// What may answer `/v1/analyze` without spending a slot.
///
/// The rule is "anything that actually answers the question", which is
/// wider than "a measurement of ours" — an operator's call, made because a
/// fast answer from what we already know beats rediscovering it. What stays
/// excluded is what was always excluded: `unanalyzed`, which is the very thing
/// the route exists to fix, and `unavailable`, which is a statement about us
/// rather than about the artifact.
#[test]
fn only_a_real_answer_may_replace_an_analysis() {
    use crate::server::decision::Decision;
    let purl = Some("pkg:npm/left-pad@1.3.0");
    assert!(!V1Decision::unanalyzed(None, purl).is_answerable());
    assert!(!V1Decision::unavailable(None, purl).is_answerable());

    // A decision with no level answers nothing, whatever it is labelled.
    assert!(!V1Decision::empty(Decision::Block, None, purl).is_answerable());

    let measured = |d| {
        let mut v = V1Decision::empty(d, None, purl);
        v.engine_version = Some("2.8.0".into());
        v.fires_at = Level::At(10);
        v
    };
    assert!(measured(Decision::Allow).is_answerable());
    assert!(measured(Decision::Block).is_answerable());
}

/// A derived answer may answer, but must never claim to be a measurement:
/// the absent engine is what stops it being cached as one downstream, and
/// what `?fresh=1` exists to get past.
#[test]
fn a_derived_answer_answers_without_claiming_an_engine() {
    let purl = Some("pkg:npm/left-pad@1.3.0");
    for d in [
        crate::bloom_repo::Decision::Skip,
        crate::bloom_repo::Decision::SightedHostile,
        crate::bloom_repo::Decision::SightedSuspicious,
        crate::bloom_repo::Decision::KnownBad,
    ] {
        let derived = V1Decision::bloom(d, None, purl, 25).expect("answerable");
        assert!(derived.is_answerable(), "{d:?}");
        assert!(!derived.is_verdict(), "{d:?} is not a measurement");
        assert!(derived.engine_version.is_none(), "{d:?}");
        assert!(derived.analyzed_at.is_none(), "{d:?}");
    }
    // No filter had an opinion: nothing to answer with.
    assert!(V1Decision::bloom(crate::bloom_repo::Decision::Unknown, None, purl, 25).is_none());
}

/// `fresh` is opt-in on the same affirmative-only terms as `force`, and is
/// a separate question from it: `force` spends a slot, `fresh` chooses
/// which layer may answer. A caller can want either without the other.
#[test]
fn only_an_affirmative_fresh_bypasses_the_filters() {
    let q = |raw| V1Query::parse(Some(raw));
    assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=1").fresh);
    assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=true").fresh);
    assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=yes").fresh);
    assert!(!q("purl=pkg:npm/left-pad@1.3.0&fresh=0").fresh);
    assert!(!q("purl=pkg:npm/left-pad@1.3.0&fresh=").fresh);
    assert!(!q("purl=pkg:npm/left-pad@1.3.0").fresh);

    // Independent of `force`, in both directions.
    let both = q("purl=pkg:npm/left-pad@1.3.0&fresh=1&force=0");
    assert!(both.fresh && !both.reanalyze);
    let other = q("purl=pkg:npm/left-pad@1.3.0&fresh=0&force=1");
    assert!(!other.fresh && other.reanalyze);
}

/// Asking for the full result says how to answer; only `reanalyze` insists on an
/// analysis.
#[test]
fn asking_for_the_full_result_does_not_force_an_analysis() {
    let q = |raw| V1Query::parse(Some(raw));
    let full = q("purl=pkg:npm/left-pad@1.3.0&full=1");
    assert!(full.full && !full.reanalyze);
    let both = q("purl=pkg:npm/left-pad@1.3.0&full=1&reanalyze=1");
    assert!(both.full && both.reanalyze);
    let not = q("purl=pkg:npm/left-pad@1.3.0&full=0");
    assert!(!not.full && !not.reanalyze);
}

/// The header spelling is an alias, not an override: either opts in, and a
/// proxy that adds the header cannot be defeated by a stale `fresh=0`
/// further down the chain.
#[test]
fn the_fresh_header_is_an_alias_that_only_opts_in() {
    let headers = |value: Option<&str>| {
        let mut h = HeaderMap::new();
        if let Some(v) = value {
            h.insert(
                "x-hopper-fresh",
                HeaderValue::from_str(v).expect("header value"),
            );
        }
        h
    };
    let q = |raw, header| {
        V1Query::parse(Some(raw))
            .with_fresh_header(&headers(header))
            .fresh
    };
    let base = "purl=pkg:npm/left-pad@1.3.0";
    assert!(q(base, Some("1")), "the header alone opts in");
    assert!(q(base, Some("true")));
    assert!(!q(base, Some("0")), "a negative header is not an opt-in");
    assert!(!q(base, None));
    // Neither spelling can opt back out of the other.
    assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=1", Some("0")));
    assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=0", Some("1")));
}

/// Forcing a fresh run is opt-in, and only an affirmative spelling opts in.
/// The expensive reading of an ambiguous value is the one that burns an
/// analysis slot, so anything else leaves the cheap path in place.
#[test]
fn only_an_affirmative_force_spends_a_slot() {
    let q = |raw| V1Query::parse(Some(raw)).reanalyze;
    assert!(q("purl=pkg:npm/left-pad@1.3.0&reanalyze=1"));
    assert!(!q("purl=pkg:npm/left-pad@1.3.0&reanalyze=0"));
    // The older name still works.
    assert!(q("purl=pkg:npm/left-pad@1.3.0&force=1"));
    assert!(q("purl=pkg:npm/left-pad@1.3.0&force=true"));
    assert!(q("purl=pkg:npm/left-pad@1.3.0&force=yes"));
    assert!(!q("purl=pkg:npm/left-pad@1.3.0&force=0"));
    assert!(!q("purl=pkg:npm/left-pad@1.3.0&force=false"));
    assert!(!q("purl=pkg:npm/left-pad@1.3.0&force="));
    assert!(!q("purl=pkg:npm/left-pad@1.3.0"));
}

#[test]
fn refresh_has_one_unambiguous_wire_spelling() {
    let q = |raw: &str| -> bool { V1Query::parse(Some(raw)).refresh };
    assert!(q(
        "sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&refresh=1"
    ));
    for value in ["", "0", "true", "yes", "2"] {
        let raw = format!(
            "sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&refresh={value}"
        );
        assert!(!q(&raw));
    }
}

#[test]
fn refresh_reuses_only_a_classified_verdict_at_the_local_traits_version() {
    use crate::corpus_precheck::same_analyzer;
    let record =
        |json: &str| -> crate::hopper::Record { serde_json::from_str(json).expect("record") };
    let judged = record(r#"{"fires_at":-1,"traits_version":"abc12"}"#);
    assert!(same_analyzer(&judged, Some("abc12")));
    assert!(!same_analyzer(&judged, Some("old00")));
    assert!(!same_analyzer(&judged, None));
    assert!(!same_analyzer(&judged, Some("")));
    assert!(!same_analyzer(&record(r#"{"fires_at":-1}"#), Some("abc12")));
    // Held at our version but never classified: nothing to reuse.
    let unclassified = record(r#"{"fires_at":null,"traits_version":"abc12"}"#);
    assert!(!same_analyzer(&unclassified, Some("abc12")));
}

#[test]
fn follow_policy_repeats_union_and_only_narrows_the_server_default() {
    use crate::fetch::FetchPolicy;

    let configured: FetchPolicy = "all".parse().unwrap();
    let query = V1Query::parse(Some(
        "purl=pkg:npm/app@1.0.0&follow=references&follow=ci-actions",
    ));
    assert_eq!(query.follow, ["references", "ci-actions"]);
    let effective = v1_follow_policy(&query, configured).expect("valid selection");
    assert!(effective.urls && effective.packages && effective.deps && effective.ci);

    // A server configured not to follow references must not be talked into
    // it, and must say so rather than answer a shallower question.
    let dependencies_only: FetchPolicy = "dependencies".parse().unwrap();
    let widen = V1Query::parse(Some("follow=references,dependencies"));
    let refused = v1_follow_policy(&widen, dependencies_only).expect_err("widening refused");
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.code, "follow_not_allowed");
    let within = V1Query::parse(Some("follow=dependencies"));
    let effective = v1_follow_policy(&within, dependencies_only).expect("same policy");
    assert!(effective.deps && !effective.urls && !effective.packages && !effective.ci);

    let narrow = V1Query::parse(Some("follow=none"));
    let effective = v1_follow_policy(&narrow, configured).expect("valid selection");
    assert!(!effective.urls && !effective.packages && !effective.deps && !effective.ci);

    let legacy = V1Query::parse(Some("follow=deps"));
    assert!(v1_follow_policy(&legacy, configured).is_err());
}

/// One shape, whichever route answered and whatever it found.
///
/// A caller writes one parser against nine keys and reads `decision` to
/// know what happened. That only holds if every way of producing a decision
/// produces the same keys — a field present on a lookup and absent on an
/// analysis is a field nobody can rely on, and the difference would show up
/// as an intermittent null rather than as an error.
#[test]
fn every_decision_has_the_same_shape() {
    use crate::hopper::{Finding, Record};
    use crate::lookup::{Hit, Verdict};

    let stored = Verdict {
        sha256: "a".repeat(64),
        lvl: Level::At(3),
        fpr_policy: None,
        assigned_class: None,
        eng: "2.8.0".into(),
        at: "2026-08-01T00:00:00Z".into(),
        purl: Some("pkg:npm/evil@1.0.0".into()),
        why: Some("Reverse shell in postinstall.".into()),
        label: None,
        traits: None,
        traits_at: None,
        drift: None,
        hits: vec![Hit {
            id: "objectives/c2/backdoor".into(),
            crit: 5,
            file: "lib/install.js".into(),
            pkg: String::new(),
            desc: "Spawns bash".into(),
            off: Some(109),
            line: Some(12),
        }],
    };
    let from_corpus = Record {
        sha256: Some("a".repeat(64)),
        purl: Some("pkg:npm/evil@1.0.0".into()),
        fires_at: Level::At(3),
        engine_version: Some("2.8.0".into()),
        traits_version: None,
        analyzed_at: Some("2026-08-01T00:00:00Z".into()),
        reason: Some("Reverse shell in postinstall.".into()),
        findings: vec![Finding {
            id: "objectives/c2/backdoor".into(),
            crit: 5,
            ..Default::default()
        }],
        ..Record::default()
    };

    let shapes = [
        // What /v1/lookup and /v1/analyze both answer with on a hit.
        V1Decision::stored(&stored, Some("pkg:npm/evil@1.0.0"), 25),
        // What a lookup answers with when the corpus knew instead.
        V1Decision::corpus(&from_corpus, None, Some("pkg:npm/evil@1.0.0"), 25),
        V1Decision::unanalyzed(None, Some("pkg:npm/evil@1.0.0")),
        V1Decision::unavailable(None, Some("pkg:npm/evil@1.0.0")),
    ];

    let keys = |d: &V1Decision| -> Vec<String> {
        let v = serde_json::to_value(d).expect("serializes");
        let mut k: Vec<String> = v
            .as_object()
            .expect("an object")
            .keys()
            .map(String::clone)
            .collect();
        k.sort();
        k
    };
    let expected = keys(&shapes[0]);
    assert_eq!(expected.len(), 15, "the shape changed: {expected:?}");
    let core: Vec<String> = expected
        .iter()
        .filter(|k| k.as_str() != "likelihood")
        .cloned()
        .collect();
    assert_eq!(core.len(), 14, "the core shape changed: {core:?}");
    for shape in &shapes {
        assert_eq!(
            serde_json::to_value(shape).expect("serializes")["schema"],
            crate::server::decision::SCHEMA,
            "every decision names its schema"
        );
    }
    assert_eq!(
        keys(&shapes[1]),
        expected,
        "stored and corpus verdicts must share keys"
    );
    for shape in &shapes[2..] {
        assert_eq!(
            keys(shape),
            core,
            "unanalyzed/unavailable decisions omit measurement-only keys"
        );
    }

    // A finding, by contrast, does NOT keep one shape across the two
    // sources, and that is deliberate. The decision object answers a fixed
    // set of questions, so its keys never move; a finding's content depends
    // on where it came from, and the corpus holds no file or offset at all.
    // Sending four nulls to say so is most of the object, so absence is how
    // "nothing to say" is spelled here.
    let finding_keys = |d: &V1Decision| -> Vec<String> {
        let v = serde_json::to_value(d).expect("serializes");
        let mut k: Vec<String> = v["findings"][0]
            .as_object()
            .expect("a finding")
            .keys()
            .map(String::clone)
            .collect();
        k.sort();
        k
    };
    let stored_finding = finding_keys(&shapes[0]);
    let corpus_finding = finding_keys(&shapes[1]);
    assert_eq!(
        corpus_finding,
        ["crit", "id"],
        "a corpus finding must carry only what it knows",
    );
    // Whatever a finding does carry, it is never a null.
    for shape in &shapes[..2] {
        let v = serde_json::to_value(shape).expect("serializes");
        assert!(
            v["findings"][0]
                .as_object()
                .expect("a finding")
                .values()
                .all(|x| !x.is_null()),
            "a null survived into a finding: {}",
            v["findings"][0]
        );
    }
    // The identity and severity are the two a caller may always rely on,
    // whichever side of the index answered.
    for id_or_crit in ["id", "crit"] {
        assert!(
            stored_finding.iter().any(|k| k == id_or_crit)
                && corpus_finding.iter().any(|k| k == id_or_crit),
            "{id_or_crit} must be present on every finding",
        );
    }
}

/// `traits_version` names the analyzer a verdict came from, so a reader can
/// tell its own rules' verdict from another's. It passes through from either
/// side of the index, and an answer that names no analyzer — an index entry
/// written before the revision was recorded, or a corpus record with an empty
/// one — says `null`, never something a reader could mistake for its own.
#[test]
fn traits_version_names_the_analyzer_or_is_null() {
    use crate::hopper::Record;
    use crate::lookup::Verdict;

    let traits =
        |d: &V1Decision| serde_json::to_value(d).expect("serializes")["traits_version"].clone();
    let stored = |traits: Option<&str>| Verdict {
        sha256: "a".repeat(64),
        lvl: Level::At(25),
        fpr_policy: None,
        assigned_class: None,
        eng: "3.0.0".into(),
        at: "2026-11-29T00:00:00Z".into(),
        purl: None,
        why: None,
        label: None,
        traits: traits.map(str::to_owned),
        traits_at: None,
        hits: Vec::new(),
        drift: None,
    };
    let corpus = |traits: Option<&str>| Record {
        sha256: Some("a".repeat(64)),
        fires_at: Level::At(25),
        engine_version: Some("3.0.0".into()),
        traits_version: traits.map(str::to_owned),
        analyzed_at: Some("2026-11-29T00:00:00Z".into()),
        ..Record::default()
    };

    assert_eq!(
        traits(&V1Decision::stored(&stored(Some("e9489")), None, 25)),
        "e9489"
    );
    assert!(traits(&V1Decision::stored(&stored(None), None, 25)).is_null());
    assert_eq!(
        traits(&V1Decision::corpus(&corpus(Some("e9489")), None, None, 25)),
        "e9489"
    );
    assert!(traits(&V1Decision::corpus(&corpus(None), None, None, 25)).is_null());
    assert!(
        traits(&V1Decision::corpus(&corpus(Some("")), None, None, 25)).is_null(),
        "an empty revision names no analyzer"
    );
    assert!(traits(&V1Decision::unanalyzed(Some(&"a".repeat(64)), None)).is_null());

    // How new those rules are passes through from the corpus, and is null
    // wherever the answer does not say.
    let dated = Record {
        traits_at: Some("2026-11-23T08:00:00Z".into()),
        ..corpus(Some("d16ff354d6f1b0e4c5a2f8e7d9c3b1a0f6e5d4c3"))
    };
    let wire =
        serde_json::to_value(V1Decision::corpus(&dated, None, None, 25)).expect("serializes");
    assert_eq!(wire["traits_at"], "2026-11-23T08:00:00Z");
    let wire = serde_json::to_value(V1Decision::corpus(&corpus(None), None, None, 25))
        .expect("serializes");
    assert!(wire["traits_at"].is_null());
    let wire = serde_json::to_value(V1Decision::stored(&stored(Some("e9489")), None, 25))
        .expect("serializes");
    assert!(wire["traits_at"].is_null());

    // An index entry says how new its rules are when the install said.
    let dated = Verdict {
        traits_at: Some("2026-11-23T08:00:00Z".into()),
        ..stored(Some("d16ff354d6f1b0e4c5a2f8e7d9c3b1a0f6e5d4c3"))
    };
    let wire = serde_json::to_value(V1Decision::stored(&dated, None, 25)).expect("serializes");
    assert_eq!(wire["traits_at"], "2026-11-23T08:00:00Z");
}

/// A caller gets an answer about the package they named, spelled the way
/// they named it.
///
/// Found in production: `pkg:pypi/info.gianlucacosta.eos.core@2.0.2` came
/// back answered about `pkg:pypi/info-gianlucacosta-eos-core@2.0.2`. Both
/// name the same project — PEP 503 folds `.` and `_` to `-` — but a caller
/// cannot know that without implementing PEP 503, and a lookup that names
/// fifty packages is matched to its request by this field. Rewriting it
/// breaks that correlation silently, and only for names with a `.` or `_`
/// in them.
#[test]
fn a_decision_is_spelled_the_way_the_caller_asked() {
    use crate::lookup::Verdict;

    let asked = "pkg:pypi/info.gianlucacosta.eos.core@2.0.2";
    let normalized = "pkg:pypi/info-gianlucacosta-eos-core@2.0.2";
    assert_eq!(
        normalize_pkg_purl(asked).as_deref(),
        Ok(normalized),
        "the premise: these two spellings are one package",
    );

    // PEP 503 lowercases as well as folding separators, and that half was
    // sighted separately in production: `pkg:pypi/ImportanceScore@1.2` came
    // back answered about `pkg:pypi/importancescore@1.2`. Same cause, and a
    // caller whose package name has no `.` or `_` in it at all.
    let mixed = "pkg:pypi/ImportanceScore@1.2";
    assert_eq!(
        normalize_pkg_purl(mixed).as_deref(),
        Ok("pkg:pypi/importancescore@1.2"),
        "the premise: case folds too",
    );
    let cased =
        V1Decision::unanalyzed(None, Some("pkg:pypi/importancescore@1.2")).asked_about(Some(mixed));
    assert_eq!(
        serde_json::to_value(&cased).expect("serializes")["purl"],
        mixed,
        "the caller's capitalization was rewritten",
    );

    let stored = Verdict {
        sha256: "a".repeat(64),
        lvl: Level::Clean,
        fpr_policy: None,
        assigned_class: None,
        eng: "2.8.0".into(),
        at: "2026-08-01T00:00:00Z".into(),
        // What the index holds, which is always the normalized key.
        purl: Some(normalized.to_string()),
        why: None,
        label: None,
        traits: None,
        traits_at: None,
        hits: Vec::new(),
        drift: None,
    };

    // Every kind of decision, since a caller correlating a list of fifty
    // gets whichever kind we happen to have.
    let decisions = [
        V1Decision::stored(&stored, Some(normalized), 25).asked_about(Some(asked)),
        V1Decision::unanalyzed(None, Some(normalized)).asked_about(Some(asked)),
        V1Decision::unavailable(None, Some(normalized)).asked_about(Some(asked)),
    ];
    for d in &decisions {
        let v = serde_json::to_value(d).expect("serializes");
        assert_eq!(
            v["purl"], asked,
            "answered about a different spelling than was asked about",
        );
    }

    // The digest still names the artifact, and is what proves two
    // spellings are one thing.
    let v = serde_json::to_value(&decisions[0]).expect("serializes");
    assert_eq!(v["sha256"], "a".repeat(64));

    // A lookup by digest alone has no spelling to echo, so the stored one
    // stands rather than becoming null.
    let by_sha = V1Decision::stored(&stored, None, 25).asked_about(None);
    let v = serde_json::to_value(&by_sha).expect("serializes");
    assert_eq!(v["purl"], normalized);
}

/// Findings are evidence for the decision, not a dump of everything the
/// scanner noticed. A benign crate matched ten "Rust test marker" traits at
/// `crit: 3`; answering an `allow` with all ten invites a caller to read
/// significance into noise, and it disagreed with the same artifact looked
/// up from the corpus, where the trigger had already cut them.
#[test]
fn only_the_strongest_few_findings_reach_the_wire() {
    use crate::hopper::{Finding, Record};
    use crate::lookup::{Hit, Verdict};

    let hit = |id: &str, crit: u8| Hit {
        id: id.into(),
        crit,
        file: "lib/install.js".into(),
        pkg: String::new(),
        desc: String::new(),
        off: None,
        line: None,
    };
    let ids = |d: &V1Decision| -> Vec<String> { d.findings.iter().map(|f| f.id.clone()).collect() };

    let benign = Verdict {
        sha256: "a".repeat(64),
        lvl: Level::Clean,
        fpr_policy: None,
        assigned_class: None,
        eng: "2.8.0".into(),
        at: "2026-08-01T00:00:00Z".into(),
        purl: Some("pkg:cargo/tokio@1.40.0".into()),
        why: None,
        label: None,
        traits: None,
        traits_at: None,
        drift: None,
        hits: (0..10)
            .map(|i| hit(&format!("testing/harness::{i}"), 3))
            .collect(),
    };
    let d = V1Decision::stored(&benign, None, 25);
    assert_eq!(d.decision, crate::server::decision::Decision::Allow);
    assert!(
        ids(&d).is_empty(),
        "sub-threshold traits were reported as evidence: {:?}",
        ids(&d),
    );

    // Worst first, capped at three, and equal criticalities keep the order
    // their source listed them in.
    let noisy = Verdict {
        hits: vec![
            hit("weak", 4),
            hit("worst", 6),
            hit("dropped", 3),
            hit("strong-a", 5),
            hit("strong-b", 5),
            hit("cut", 4),
        ],
        ..benign
    };
    assert_eq!(
        ids(&V1Decision::stored(&noisy, None, 25)),
        ["worst", "strong-a", "strong-b"],
    );

    // The corpus applies the same rule in a trigger, so passing it through
    // here changes nothing — which is the point: one artifact reads the
    // same whichever side of the index answered.
    let record = Record {
        sha256: Some("a".repeat(64)),
        purl: Some("pkg:cargo/tokio@1.40.0".into()),
        fires_at: Level::Clean,
        engine_version: Some("2.8.0".into()),
        traits_version: None,
        analyzed_at: Some("2026-08-01T00:00:00Z".into()),
        reason: None,
        findings: (0..10)
            .map(|i| Finding {
                id: format!("testing/harness::{i}"),
                crit: 3,
                ..Default::default()
            })
            .collect(),
        ..Record::default()
    };
    assert!(
        ids(&V1Decision::corpus(&record, None, None, 25)).is_empty(),
        "a corpus record reported findings a stored verdict would have cut",
    );
}

/// `unavailable` is a statement about us, not about the artifact, so nothing
/// about the artifact may ride along on one. A caller that could read a
/// severity or a budget out of a failed lookup would eventually branch on
/// it, and would then be treating our outage as evidence.
#[test]
fn an_unavailable_decision_carries_nothing_about_the_package() {
    let d = V1Decision::unavailable(Some("a"), Some("pkg:npm/x@1.0.0"));
    let v = serde_json::to_value(&d).expect("serializes");
    assert_eq!(v["decision"], "unavailable");
    assert_eq!(v["purl"], "pkg:npm/x@1.0.0");
    for empty in [
        "severity",
        "fires_at",
        "reason",
        "engine_version",
        "analyzed_at",
    ] {
        assert!(
            v[empty].is_null(),
            "{empty} leaked into an unavailable decision"
        );
    }
    assert_eq!(v["findings"].as_array().map(Vec::len), Some(0));
}

/// The line this draws is the one [`ApiError::from_analysis`] already
/// draws for unstreamed callers: an artifact nobody can download is the
/// package's failure, and everything else is ours. A streaming caller only
/// ever reads the stream, so without it a dead package — a deleted Go repo,
/// say — would reach it as an outage and count against our error rate.
#[test]
fn only_the_artifacts_own_failures_are_named() {
    assert_eq!(
        unretrievable_reason(StatusCode::UNPROCESSABLE_ENTITY),
        Some("unretrievable"),
    );
    assert_eq!(
        unretrievable_reason(StatusCode::PAYLOAD_TOO_LARGE),
        Some("too_large"),
    );

    // Ours. These stay an unqualified outage, because retrying them against
    // a healthier server is exactly the right thing for a caller to do.
    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::GATEWAY_TIMEOUT,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::NOT_FOUND,
    ] {
        assert_eq!(unretrievable_reason(status), None, "status {status}");
    }
}

/// `because` qualifies an unavailable without promoting it: the decision is
/// still that we did not answer, so nothing may read an assessment from it.
#[test]
fn a_reason_qualifies_but_does_not_become_a_verdict() {
    let bare = V1Decision::unavailable(None, Some("pkg:golang/example.com/x@v1.0.0"));
    assert_eq!(bare.reason, None);

    let named = V1Decision::unavailable(None, Some("pkg:golang/example.com/x@v1.0.0"))
        .because(unretrievable_reason(StatusCode::UNPROCESSABLE_ENTITY));
    assert_eq!(named.reason.as_deref(), Some("unretrievable"));
    assert_eq!(
        named.decision,
        crate::server::decision::Decision::Unavailable
    );
    assert_eq!(named.severity, None);
    assert_eq!(named.fires_at, Level::Manual);
    assert!(named.findings.is_empty());

    // No reason leaves the decision byte-for-byte what it was.
    let untouched = V1Decision::unavailable(None, None).because(None);
    assert_eq!(untouched.reason, None);
}

/// A streamed upload's progress names the phase of the run it rides. The
/// upload's in-flight entry is named by its filename while its subject
/// is the digest, so a search by name would report `phase: null` for
/// every streamed upload.
#[test]
fn a_streamed_uploads_progress_carries_its_phase() {
    let flights = Arc::new(super::super::flight::Flights::default());
    let sha = "c".repeat(64);
    let leader = flights.join(FlightKey::new(Artifact::Sha(sha.clone()), 0, 0));
    let follower = flights.join(FlightKey::new(Artifact::Sha(sha.clone()), 0, 0));
    let phase = crate::analysis::RequestPhase::with_label("req#3 upload-3");
    leader.flight().set_phase(phase.clone());
    phase.set("cleave:analyze");

    let named = Named::Upload {
        sha256: sha.clone(),
    };
    let frame = progress_frame(&follower, &named, Instant::now());
    assert_eq!(frame["state"], "analyzing");
    assert_eq!(frame["phase"], "cleave:analyze");
    assert_eq!(frame["sha256"], sha, "an upload is named by its digest");
}

/// A URL's lookup answers from the bytes it last served, through the same
/// `decide` the analyze preflight uses: a registry tarball (an immutable PURL)
/// and an ordinary URL alike, while fresh. Unseen URLs stay `unanalyzed`.
#[tokio::test]
async fn a_url_lookup_answers_from_the_bytes_it_last_served() -> anyhow::Result<()> {
    use crate::lookup::Verdict;

    let (_router, state) = super::super::assemble(super::super::ServerConfig::default())?;
    let index = crate::lookup::global().expect("verdict index enabled");
    let sha = "e7".repeat(32);
    index.put(&Verdict {
        sha256: sha.clone(),
        lvl: Level::At(0),
        fpr_policy: None,
        assigned_class: None,
        eng: "local".into(),
        at: "2026-10-29T00:00:00Z".into(),
        purl: None,
        why: None,
        label: None,
        traits: None,
        traits_at: None,
        hits: Vec::new(),
        drift: None,
    });
    for url in [
        "https://registry.npmjs.org/url-alias-test/-/url-alias-test-1.0.0.tgz",
        "https://example.com/url-alias-test.tgz",
    ] {
        index.alias_url(url, &sha);
        let key = Key::parse(None, None, Some(url)).expect("valid url");
        let (decided, source) = decide(
            state.corpus.as_deref(),
            &key,
            FprSelection::Exact(25),
            false,
        )
        .await;
        assert!(decided.is_answerable(), "{url}: answered from the index");
        assert_eq!(decided.sha256.as_deref(), Some(sha.as_str()), "{url}");
        assert_eq!(source, Source::Index, "{url}");
    }
    let unseen =
        Key::parse(None, None, Some("https://example.com/never-analyzed.tgz")).expect("valid url");
    let (decided, _) = decide(
        state.corpus.as_deref(),
        &unseen,
        FprSelection::Exact(25),
        false,
    )
    .await;
    assert!(
        !decided.is_answerable(),
        "an unseen URL is analyzed, not guessed"
    );
    Ok(())
}

/// A body declared larger than the limit is refused before it is read; one
/// inside it comes back whole, with the digest of exactly those bytes.
#[tokio::test]
async fn a_body_is_bounded_and_hashed_as_it_arrives() {
    let uploads = Arc::new(Semaphore::new(100));
    let refused = read_body(axum::body::Body::from(vec![0u8; 16]), 15, &uploads)
        .await
        .expect_err("over the limit");
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);

    let (bytes, sha, _held) = read_body(axum::body::Body::from("hello"), 5, &uploads)
        .await
        .expect("inside the limit");
    assert_eq!(&bytes[..], b"hello");
    assert_eq!(
        sha,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

/// Uploads share one memory bound: past it another is refused as "try later",
/// and a finished one gives its bytes back.
#[tokio::test]
async fn uploads_in_memory_are_bounded_together() {
    let uploads = Arc::new(Semaphore::new(8));
    let read = || read_body(axum::body::Body::from("hello"), 5, &uploads);

    let first = read().await.expect("room for one");
    let refused = read().await.expect_err("no room for two");
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.retry_after_secs, Some(TRANSFER_RETRY_AFTER_SECS));
    assert_eq!(uploads.available_permits(), 3, "a refusal holds nothing");

    drop(first);
    assert_eq!(uploads.available_permits(), 8);
    drop(read().await.expect("room again"));
}

/// What raised an artifact's level reaches the wire as findings a person can
/// read, ahead of its own so the limit never cuts the reason for `fires_at`.
#[test]
fn what_raised_the_level_is_a_finding() {
    let record: crate::hopper::Record = serde_json::from_value(serde_json::json!({
        "sha256": "a".repeat(64),
        "fires_at": 0,
        "own_fires_at": 2000,
        "engine_version": "3.0.0",
        "findings": [
            {"id": "objectives/a::x", "crit": 5},
            {"id": "objectives/b::y", "crit": 5},
            {"id": "objectives/c::z", "crit": 5},
        ],
        "raised_by": [
            {"kind": "dependency", "name": "pkg:npm/evil", "version": "1.0.0", "why": "detected", "fires_at": 0},
            {"kind": "member", "sha256": "b".repeat(64), "why": "corroborated", "fires_at": 0},
        ],
    }))
    .expect("parses");
    let wire =
        serde_json::to_value(V1Decision::corpus(&record, None, None, 25)).expect("serializes");
    assert_eq!(wire["fires_at"], 0);
    assert!(wire.get("own_fires_at").is_none(), "{wire}");
    assert_eq!(
        wire["findings"],
        serde_json::json!([
            {"id": "intel/ref/dep", "crit": 5,
             "pkg": "pkg:npm/evil@1.0.0", "fires_at": 0,
             "desc": "Depends on hostile pkg:npm/evil@1.0.0"},
            {"id": "intel/ref/member", "crit": 5,
             "sha256": "b".repeat(64), "fires_at": 0,
             "desc": format!("Contains threat-cited {}", "b".repeat(64))},
            {"id": "objectives/a::x", "crit": 5},
        ])
    );
}

/// A review passes through as its label, beside the analysis's own reason. A
/// dual-use ruling is its own severity and never a block, whatever level the
/// artifact's capabilities fire at; with no review the field is null.
#[test]
fn a_review_passes_through_as_its_label() {
    // Hopper's lookup carries the review as an object naming its source;
    // the decision carries the label alone, whichever spelling arrived.
    let reviewed = |label: &str| -> crate::hopper::Record {
        serde_json::from_value(serde_json::json!({
            "sha256": "ab".repeat(32),
            "fires_at": 0,
            "reason": "Proxy with traffic obfuscation",
            "reviewed": {"label": label, "source": "triage/batch-1"},
        }))
        .expect("parses")
    };
    let wire = |record: &crate::hopper::Record| {
        serde_json::to_value(V1Decision::corpus(record, None, None, 25)).expect("serializes")
    };

    let dual = wire(&reviewed("dual-use"));
    assert_eq!(dual["label"], "dual-use");
    assert_eq!(dual["severity"], "dual-use");
    assert_eq!(dual["decision"], "allow");
    assert_eq!(dual["reason"], "Proxy with traffic obfuscation");

    let bad = wire(&reviewed("bad"));
    assert_eq!(bad["label"], "bad");
    assert_eq!(bad["severity"], "hostile");
    assert_eq!(bad["decision"], "block");

    let unknown = wire(&reviewed("novel"));
    assert!(
        unknown["label"].is_null(),
        "an unknown label settles nothing"
    );
    assert_eq!(unknown["decision"], "block");

    let none = wire(&crate::hopper::Record {
        fires_at: crate::model::Level::At(0),
        ..Default::default()
    });
    assert!(none["label"].is_null());

    // A decision relayed from another server spells it as this one does.
    let relayed: crate::hopper::Record = serde_json::from_value(serde_json::json!({
        "sha256": "ab".repeat(32),
        "fires_at": 0,
        "label": "dual-use",
    }))
    .expect("parses");
    assert_eq!(wire(&relayed)["label"], "dual-use");
}

/// A clearing two hostile rules contest is held at suspicious on the server
/// as in the CLI: the corpus stores the cleared level, the rules still stand.
#[test]
fn a_contested_clearing_is_suspicious() {
    let cleared = |rules: &[&str]| -> crate::hopper::Record {
        crate::hopper::Record {
            fires_at: crate::model::Level::Clean,
            findings: rules
                .iter()
                .map(|id| crate::hopper::Finding {
                    id: (*id).into(),
                    crit: 5,
                    ..Default::default()
                })
                .collect(),
            label: Some(crate::hopper::ReviewLabel::Good),
            ..Default::default()
        }
    };
    let wire = |record: &crate::hopper::Record| {
        serde_json::to_value(V1Decision::corpus(record, None, None, 25)).expect("serializes")
    };

    let one = wire(&cleared(&["objectives/a::x"]));
    assert_eq!(one["severity"], "benign", "one rule does not contest");
    let repeated = wire(&cleared(&["objectives/a::x", "objectives/a::x"]));
    assert_eq!(
        repeated["severity"], "benign",
        "one rule named twice is one"
    );
    let cited = wire(&cleared(&["objectives/a::x", "intel/ref/member"]));
    assert_eq!(cited["severity"], "benign", "a citation is not a rule");

    let two = wire(&cleared(&["objectives/a::x", "objectives/b::y"]));
    assert_eq!(two["severity"], "suspicious");
    assert_eq!(two["decision"], "allow");
    assert_eq!(two["label"], "good");
}

#[tokio::test]
async fn two_budgets_render_the_same_analysis_differently() -> anyhow::Result<()> {
    use crate::model::{Classification, Level};
    let report: cleave::types::CompactReport = serde_json::from_value(serde_json::json!({
        "rev": "r1",
        "files": [{"id": 0, "path": "x.tgz", "type": "npm", "sha": "a".repeat(64), "size": 1, "traits": []}]
    }))?;
    let mut result = crate::engine::fixture_result(&"a".repeat(64), &report);
    result.fpr_policy = Some(crate::engine::FprPolicy { default_fpr: 3000 });
    result.classification = Classification::Hostile;
    result.model.class = Classification::Hostile;
    result.level = Level::At(100);
    result.model.level = Level::At(100);
    let outcome = Outcome::Report(Box::new(result));
    let named = Named::Upload {
        sha256: "a".repeat(64),
    };
    let mut full_body = None;
    for (budget, severity) in [
        (FprSelection::Exact(1), "suspicious"),
        (FprSelection::Preset(5), "hostile"),
        // A legacy budget of 1 is 1/25th of the recommendation: 120 here.
        (FprSelection::Legacy(1), "hostile"),
    ] {
        let mut framing = V1Framing {
            request_id: 1,
            budget,
            started: Instant::now(),
            follow: None,
            full: false,
        };
        let compact = outcome_response(&outcome, &named, &framing, true);
        let bytes = axum::body::to_bytes(compact.into_body(), 1024 * 1024).await?;
        let decision: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(decision["cutoff"], 3000);
        assert_eq!(decision["likelihood"], 0.99);
        assert_eq!(decision["severity"], severity);
        assert_eq!(decision["fires_at"], 100);

        framing.full = true;
        let full = outcome_response(&outcome, &named, &framing, true);
        let bytes = axum::body::to_bytes(full.into_body(), 1024 * 1024).await?;
        assert!(bytes.starts_with(b"{\"v\":8,"));
        if let Some(ref previous) = full_body {
            assert_eq!(previous, &bytes);
        } else {
            full_body = Some(bytes);
        }
    }
    Ok(())
}

/// A decision says when its bytes were first received, so a reader can keep
/// an answer about long-known bytes longer than one about new bytes: hopper's
/// time for a corpus answer, and for one this server holds alone, when it
/// first filed a verdict — the index keeps the first one filed.
#[test]
fn a_decision_says_when_its_bytes_were_first_received() {
    use crate::hopper::Record;
    use crate::lookup::Verdict;

    let wire = |d: &V1Decision| serde_json::to_value(d).expect("serializes")["ingested_at"].clone();
    let from_corpus = Record {
        sha256: Some("a".repeat(64)),
        fires_at: Level::Clean,
        analyzed_at: Some("2026-12-10T00:00:00Z".into()),
        ingested_at: Some("2026-09-01T08:00:00Z".into()),
        ..Record::default()
    };
    assert_eq!(
        wire(&V1Decision::corpus(&from_corpus, None, None, 25)),
        "2026-09-01T08:00:00Z"
    );
    let older_hopper = Record {
        ingested_at: None,
        ..from_corpus
    };
    assert!(wire(&V1Decision::corpus(&older_hopper, None, None, 25)).is_null());

    let stored = Verdict {
        sha256: "a".repeat(64),
        lvl: Level::Clean,
        fpr_policy: None,
        assigned_class: None,
        eng: "3.0.0".into(),
        at: "2026-11-02T10:00:00Z".into(),
        purl: None,
        why: None,
        label: None,
        traits: None,
        traits_at: None,
        hits: Vec::new(),
        drift: None,
    };
    assert_eq!(
        wire(&V1Decision::stored(&stored, None, 25)),
        "2026-11-02T10:00:00Z"
    );
    assert!(wire(&V1Decision::unanalyzed(Some(&"a".repeat(64)), None)).is_null());
}

/// A hopper that holds `sha`'s verdict, and its full result when `full` is
/// given; `asked` logs each path and query it is sent.
fn hopper_holding(
    sha: &str,
    full: Option<String>,
    asked: Arc<std::sync::Mutex<Vec<String>>>,
) -> anyhow::Result<String> {
    let verdict = serde_json::json!({
        "sha256": sha, "fires_at": 0, "engine_version": "corpus",
        "analyzed_at": "2026-12-24T00:00:00Z", "findings": []
    });
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        asked.lock().expect("log").push(uri.to_string());
        let answer = match (uri.path().ends_with("/result"), &full) {
            (true, Some(body)) => body.clone().into_response(),
            (true, None) => StatusCode::NOT_FOUND.into_response(),
            _ => Json(verdict.clone()).into_response(),
        };
        async move { answer }
    });
    // On a runtime of its own: the server's uploader is dropped after the
    // test's runtime stops, and waits for hopper to answer what it last sent.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let base = format!("http://{}", listener.local_addr()?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    std::thread::spawn(move || {
        runtime.block_on(async move {
            axum::serve(tokio::net::TcpListener::from_std(listener)?, app).await
        })
    });
    Ok(base)
}

/// A request as the router answers it: status, content type and body.
async fn answer_to(
    router: &axum::Router,
    method: &str,
    uri: &str,
    body: &'static str,
) -> anyhow::Result<(StatusCode, String, String)> {
    use tower::ServiceExt as _;
    // The accept loop's part: the ACL refuses a request without its peer.
    let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 40_000));
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .extension(axum::extract::ConnectInfo(peer))
        .body(axum::body::Body::from(body))?;
    let resp = router.clone().oneshot(request).await?;
    let status = resp.status();
    let kind = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await?;
    Ok((status, kind, String::from_utf8(bytes.to_vec())?))
}

/// `full=1` says how to answer, not to analyze: a held verdict is answered
/// with the full result hopper holds, on either route.
#[tokio::test]
async fn a_held_full_result_is_served_without_an_analysis() -> anyhow::Result<()> {
    use super::super::ServerConfig;

    let sample = "a held full result";
    let sha = crate::digest::hex(&<sha2::Sha256 as sha2::Digest>::digest(sample));
    let full = format!(
        "{{\"v\":8,\"scan\":{{\"engine\":\"3.3.0\",\"ruleset\":\"r1\",\"at\":\"2026-12-24T00:00:00Z\"}},\"files\":1}}\n\
         {{\"sha256\":\"{sha}\",\"size\":18,\"type\":\"text\"}}\n"
    );
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hopper = hopper_holding(&sha, Some(full.clone()), Arc::clone(&asked))?;
    let (router, _state) = super::super::assemble(ServerConfig {
        hopper: Some(hopper),
        ..ServerConfig::default()
    })?;

    for (method, uri, body) in [
        ("GET", format!("/v1/lookup?sha256={sha}&full=1"), ""),
        ("POST", "/v1/analyze?full=1".to_owned(), sample),
    ] {
        let (status, kind, served) = answer_to(&router, method, &uri, body).await?;
        assert_eq!(status, StatusCode::OK, "{uri}: {served}");
        assert_eq!(kind, "application/x-ndjson", "{uri}");
        assert_eq!(served, full, "{uri}");
    }

    // A caller who asks for current truth gets the primary's.
    let (status, _, served) = answer_to(
        &router,
        "GET",
        &format!("/v1/lookup?sha256={sha}&full=1&fresh=1"),
        "",
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{served}");
    assert_eq!(served, full);
    // Background intake from the analyze request can arrive at any point.
    let asked = asked.lock().expect("log").clone();
    assert!(
        asked.contains(&format!("/v1/files/{sha}/result?fresh=1")),
        "{asked:?}"
    );

    let (status, _, body) = answer_to(
        &router,
        "GET",
        &format!("/v1/lookup?sha256={sha}&sha256={}&full=1", "ab".repeat(32)),
        "",
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("full_takes_one_artifact"), "{body}");
    Ok(())
}

/// A lookup never analyzes, so without a full result it answers with the
/// decision — and never with a result that is about other bytes.
#[tokio::test]
async fn a_full_lookup_falls_back_to_the_decision() -> anyhow::Result<()> {
    use super::super::ServerConfig;

    let sha = "e8".repeat(32);
    let other = format!(
        "{{\"v\":8,\"files\":1}}\n{{\"sha256\":\"{}\"}}\n",
        "e9".repeat(32)
    );
    for full in [None, Some(other)] {
        let hopper = hopper_holding(&sha, full, Arc::default())?;
        let (router, _state) = super::super::assemble(ServerConfig {
            hopper: Some(hopper),
            ..ServerConfig::default()
        })?;
        let uri = format!("/v1/lookup?sha256={sha}&full=1");
        let (status, kind, body) = answer_to(&router, "GET", &uri, "").await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(kind, "application/json");
        let decided: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(decided["sha256"], sha.as_str());
        assert_eq!(decided["fires_at"], 0);
    }
    Ok(())
}
