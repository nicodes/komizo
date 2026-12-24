use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair as RsaKeyPair, KeySize},
    signature::{KeyPair, RSA_PKCS1_SHA256, RsaPublicKeyComponents},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use komizo::deployment::{
    authority::{self, PublicKey},
    *,
};
use serde_json::{Value, json};
use std::sync::OnceLock;

fn key() -> &'static RsaKeyPair {
    static KEY: OnceLock<RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
}
fn public(_: &str) -> anyhow::Result<PublicKey> {
    let parts: RsaPublicKeyComponents<Vec<u8>> = key().public_key().into();
    Ok(PublicKey {
        modulus: parts.n,
        exponent: parts.e,
    })
}
fn sign(claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"fixture"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
    );
    let mut signature = vec![0; key().public_modulus_len()];
    key()
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            input.as_bytes(),
            &mut signature,
        )
        .unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}
fn policy() -> Policy {
    serde_json::from_value(json!({
    "kind":"komizo.policy","version":1,"application":"mailroom",
    "authority":{
        "kind":"github","repository":"example/mailroom","repository_id":"123",
        "workflows":{
            "deploy":["example/mailroom/.github/workflows/deploy.yml@refs/heads/main"],
            "preview-deploy":["example/mailroom/.github/workflows/preview.yml@refs/heads/main"],
            "backup":["example/mailroom/.github/workflows/backup.yml@refs/heads/main","example/mailroom/.github/workflows/deploy.yml@refs/heads/main"]
        },
        "reference":"refs/heads/main","environment":"production"
    },
    "artifact_prefixes":["ghcr.io/example/mailroom"],"hostnames":["mail.example","api.mail.example"],
    "limits":{"memory_bytes":268435456,"memory_swap_bytes":268435456,"milli_cpus":500,"pids":256},
    "secrets":{"runtime":{"path":"/etc/komizo/secrets/runtime.env","services":["api"],"environment_file":true,"generation":"11111111111111111111111111111111"}},
    "readiness":[{"url":"https://mail.example/","status":200}]
})).unwrap()
}
fn request() -> Value {
    let release: Value =
        serde_json::from_str(include_str!("fixtures/deployment/release.json")).unwrap();
    let digest = read_release(&serde_json::to_vec(&release).unwrap())
        .unwrap()
        .digest;
    let mut request = json!({"kind":"komizo.request","version":1,"authority":"github","application":"mailroom","instance":"production","action":"deploy","release_digest":digest,"nonce":"1".repeat(32),"issued_at":1000,"expires_at":1120,"release":release});
    let mut proof = json!({"kind":"komizo.release-proof","version":1,"release_digest":request["release_digest"],"source_revision":"a".repeat(40),"run_id":"12345","run_attempt":"1","workflow_ref":"example/mailroom/.github/workflows/deploy.yml@refs/heads/main","workflow_sha":"a".repeat(40)});
    let mut publisher = claims(&request);
    publisher["aud"] = json!(format!(
        "komizo-release:{}",
        document_digest(&authority::body_without_proof(&proof).unwrap())
    ));
    publisher["job_workflow_ref"] = json!(format!(
        "example/publisher/.github/workflows/deliver.yml@{}",
        "d".repeat(40)
    ));
    publisher["run_id"] = json!("12345");
    publisher["run_attempt"] = json!("1");
    proof["proof"] = json!(sign(&publisher));
    request["release_proof"] = proof;
    request
}
fn claims(request: &Value) -> Value {
    json!({"iss":authority::ISSUER,"aud":format!("komizo-request:{}",document_digest(&authority::body_without_proof(request).unwrap())),"iat":1000,"nbf":995,"exp":1300,"jti":"unique-token","repository":"example/mailroom","repository_id":"123","workflow_ref":"example/mailroom/.github/workflows/deploy.yml@refs/heads/main","workflow_sha":"a".repeat(40),"sha":"a".repeat(40),"ref":"refs/heads/main","sub":"repo:example/mailroom:environment:production","runner_environment":"github-hosted","event_name":"push"})
}
fn admit(request: &Value, policy: &Policy, uid: u32) -> anyhow::Result<authority::AdmittedRequest> {
    authority::admit(
        &serde_json::to_vec(request)?,
        policy,
        uid,
        1050,
        &mut public,
    )
}

fn publisher_claims(request: &Value) -> Value {
    authority::verify_token(
        request["release_proof"]["proof"].as_str().unwrap(),
        &format!(
            "komizo-release:{}",
            document_digest(&authority::body_without_proof(&request["release_proof"]).unwrap())
        ),
        1050,
        &mut public,
    )
    .unwrap()
}

fn environment_identity(value: &mut Value, environment: &str, immutable: bool) {
    value["repository_owner"] = json!("example");
    value["repository_owner_id"] = json!("456");
    let repository = if immutable {
        "example@456/mailroom@123"
    } else {
        "example/mailroom"
    };
    value["sub"] = json!(format!(
        "repo:{repository}:environment:{}",
        environment.replace(':', "%3A")
    ));
}

fn environment_case(
    environment: &str,
    preview: bool,
    immutable_request: bool,
    immutable_publisher: bool,
) -> (Policy, Value) {
    let mut p = serde_json::to_value(if preview { preview_policy() } else { policy() }).unwrap();
    if preview {
        p["previews"]["environment"] = json!(environment);
    } else {
        p["authority"]["environment"] = json!(environment);
    }
    let p = serde_json::from_value(p).unwrap();
    let mut r = if preview {
        preview_request()
    } else {
        request()
    };
    let mut publisher = publisher_claims(&r);
    environment_identity(&mut publisher, environment, immutable_publisher);
    r["release_proof"]["proof"] = json!(sign(&publisher));
    let mut caller = if preview {
        preview_claims(&r)
    } else {
        claims(&r)
    };
    environment_identity(&mut caller, environment, immutable_request);
    r["proof"] = json!(sign(&caller));
    (p, r)
}

#[test]
fn signed_environment_subject_formats_bind_request_and_independent_publisher() {
    for (environment, preview) in [
        ("production", false),
        ("Production", false),
        ("Preview", true),
        ("Production:V1", false),
    ] {
        for request in [false, true] {
            for publisher in [false, true] {
                let (p, r) = environment_case(environment, preview, request, publisher);
                assert!(
                    admit(&r, &p, 1000).is_ok(),
                    "refused {environment} immutable request={request} publisher={publisher}"
                );
            }
        }
    }
}

#[test]
fn immutable_subjects_refuse_foreign_ids_names_types_and_environment_context() {
    let environment = "Production:V1";
    let (p, original) = environment_case(environment, false, true, true);
    let subject =
        |owner: &str| format!("repo:example@{owner}/mailroom@123:environment:Production%3AV1");
    let mut mutations = vec![
        ("repository_owner", json!("foreign")),
        ("repository_owner", json!("Example")),
        ("repository_owner", json!(456)),
        ("repository_owner", Value::Null),
        ("repository_owner_id", json!("457")),
        ("repository_owner_id", json!(456)),
        ("repository_owner_id", json!(true)),
        ("repository_owner_id", json!(["456"])),
        ("repository_owner_id", Value::Null),
        ("repository_id", json!("124")),
        ("repository_id", json!(123)),
        (
            "sub",
            json!("repo:example@456/mailroom@124:environment:Production%3AV1"),
        ),
        (
            "sub",
            json!("repo:Example@456/mailroom@123:environment:Production%3AV1"),
        ),
        (
            "sub",
            json!("repo:example@456/mailroom@123:environment:production%3AV1"),
        ),
        (
            "sub",
            json!("repo:example@456/mailroom@123:environment:Production:V1"),
        ),
        (
            "sub",
            json!("repo:example@456/mailroom@123:environment:Production%3aV1"),
        ),
        (
            "sub",
            json!("repo:example@456/mailroom@123:environment:Production%253AV1"),
        ),
        (
            "sub",
            json!(format!("{}:ref:refs/heads/main", subject("456"))),
        ),
        (
            "sub",
            json!("repo:example@456/mailroom@123:ref:refs/heads/main"),
        ),
        ("sub", json!([subject("456")])),
        ("workflow_sha", json!("b".repeat(40))),
        ("sha", json!("b".repeat(40))),
        ("ref", json!("refs/heads/feature")),
        ("aud", json!("other")),
        ("exp", json!(1049)),
    ];
    for owner in [
        "",
        "0",
        "0456",
        "+456",
        "-456",
        " 456",
        "456 ",
        "456.0",
        "٤٥٦",
        "456@7",
        "456/other",
        "111111111111111111111",
    ] {
        for publisher in [false, true] {
            let mut r = original.clone();
            let mut c = if publisher {
                publisher_claims(&r)
            } else {
                claims(&r)
            };
            environment_identity(&mut c, environment, true);
            c["repository_owner_id"] = json!(owner);
            c["sub"] = json!(subject(owner));
            if publisher {
                r["release_proof"]["proof"] = json!(sign(&c));
                let mut caller = claims(&r);
                environment_identity(&mut caller, environment, true);
                r["proof"] = json!(sign(&caller));
            } else {
                r["proof"] = json!(sign(&c));
            }
            assert!(
                admit(&r, &p, 1000).is_err(),
                "accepted noncanonical owner {owner:?} publisher={publisher}"
            );
        }
    }
    mutations.push(("repository", json!("example/foreign")));
    for (field, value) in mutations {
        for publisher in [false, true] {
            let mut r = original.clone();
            let mut c = if publisher {
                publisher_claims(&r)
            } else {
                claims(&r)
            };
            environment_identity(&mut c, environment, true);
            c[field] = value.clone();
            if publisher {
                r["release_proof"]["proof"] = json!(sign(&c));
                let mut caller = claims(&r);
                environment_identity(&mut caller, environment, true);
                r["proof"] = json!(sign(&caller));
            } else {
                r["proof"] = json!(sign(&c));
            }
            assert!(
                admit(&r, &p, 1000).is_err(),
                "accepted {field} mutation publisher={publisher}"
            );
        }
    }
}

#[test]
fn immutable_owner_is_the_caller_owner_not_the_reusable_publisher_owner() {
    let (p, mut r) = environment_case("production", false, true, true);
    let workflow = format!(
        "automation/publisher/.github/workflows/deliver.yml@{}",
        "d".repeat(40)
    );
    let mut publisher = publisher_claims(&r);
    publisher["job_workflow_ref"] = json!(workflow);
    r["release_proof"]["proof"] = json!(sign(&publisher));
    let mut caller = claims(&r);
    environment_identity(&mut caller, "production", true);
    r["proof"] = json!(sign(&caller));
    assert!(admit(&r, &p, 1000).is_ok());
}

#[test]
fn deploying_workflow_file_is_not_authority_when_repository_ref_and_environment_match() {
    let p = policy();
    let r = request();
    let publisher = publisher_claims(&r);
    for (caller_workflow, publisher_job_workflow) in [
        (
            "example/mailroom/.github/workflows/test.yml@refs/heads/main",
            "example/anything/.github/workflows/other.yml@refs/heads/main",
        ),
        (
            "example/mailroom/.github/workflows/deploy.yml@refs/heads/main",
            "example/publisher/.github/workflows/deliver.yml@refs/heads/feature",
        ),
    ] {
        let mut changed = r.clone();
        let mut proof = changed["release_proof"].clone();
        proof.as_object_mut().unwrap().remove("proof");
        proof["workflow_ref"] = json!(caller_workflow);
        let mut forged = publisher.clone();
        forged["workflow_ref"] = json!(caller_workflow);
        forged["job_workflow_ref"] = json!(publisher_job_workflow);
        forged["aud"] = json!(format!(
            "komizo-release:{}",
            document_digest(&authority::body_without_proof(&proof).unwrap())
        ));
        proof["proof"] = json!(sign(&forged));
        changed["release_proof"] = proof;
        let mut caller = claims(&changed);
        caller["workflow_ref"] = json!(caller_workflow);
        caller["job_workflow_ref"] = json!(publisher_job_workflow);
        changed["proof"] = json!(sign(&caller));
        assert!(
            admit(&changed, &p, 1000).is_ok(),
            "refused {caller_workflow} via {publisher_job_workflow}"
        );
    }
}

#[test]
fn signed_request_binds_app_action_workload_and_repository_authority() {
    let mut r = request();
    let c = claims(&r);
    r["proof"] = json!(sign(&c));
    let p = policy();
    assert!(admit(&r, &p, 1000).is_ok());
    for (field, value) in [
        ("repository", json!("example/elsewhere")),
        ("repository_id", json!("456")),
        ("ref", json!("refs/heads/feature")),
        ("sha", json!("b".repeat(40))),
        ("workflow_sha", json!("b".repeat(40))),
        ("sub", json!("repo:example/mailroom:pull_request")),
        ("sub", json!("repo:example/mailroom:environment:staging")),
        ("sub", Value::Null),
        ("aud", json!("other")),
        ("exp", json!(1049)),
        ("iat", json!(1100)),
        ("iss", json!("https://untrusted.example")),
        ("event_name", json!("issue_comment")),
    ] {
        let mut forged = c.clone();
        forged[field] = value;
        let mut changed = r.clone();
        changed["proof"] = json!(sign(&forged));
        assert!(
            admit(&changed, &p, 1000).is_err(),
            "accepted changed {field}"
        );
    }
    let mut changed = r.clone();
    changed["action"] = json!("stop");
    changed.as_object_mut().unwrap().remove("release");
    assert!(admit(&changed, &p, 1000).is_err());
    let mut changed = r.clone();
    changed["release"]["workload"]["services"]["api"]["command"] = json!(["/unreviewed"]);
    assert!(admit(&changed, &p, 1000).is_err());
}

fn preview_policy() -> Policy {
    let mut value = serde_json::to_value(policy()).unwrap();
    let mut runtime = value["secrets"]["runtime"].clone();
    runtime["path"] = json!("/var/lib/komizo/preview-secrets/mailroom/{instance}/runtime.env");
    value["previews"] = json!({
        "environment":"Preview","hostname_suffix":"preview.example",
        "max_instances":2,"max_ttl_seconds":3600,
        "limits":value["limits"],"secrets":{"runtime":runtime},
        "readiness":[{"url":"https://{instance}-api.preview.example/readyz","status":200,"revision_field":"revision"}]
    });
    serde_json::from_value(value).unwrap()
}

fn preview_claims(request: &Value) -> Value {
    let mut value = claims(request);
    value["workflow_ref"] = json!("example/mailroom/.github/workflows/preview.yml@refs/heads/main");
    value["sub"] = json!("repo:example/mailroom:environment:Preview");
    value["event_name"] = json!("issue_comment");
    value
}

fn preview_request() -> Value {
    let mut value = request();
    value["instance"] = json!("pr-7");
    value["ttl_seconds"] = json!(3600);
    value["release"]["source"]["revision"] = json!("b".repeat(40));
    value["release"]["workload"]["routes"][0]["host"] = json!("pr-7.preview.example");
    value["release"]["workload"]["routes"][1]["host"] = json!("pr-7-api.preview.example");
    value["release"]["workload"]["readiness"][0]["url"] =
        json!("https://pr-7-api.preview.example/readyz");
    value["release_digest"] = json!(
        read_release(&serde_json::to_vec(&value["release"]).unwrap())
            .unwrap()
            .digest
    );
    let mut proof = value["release_proof"].clone();
    proof.as_object_mut().unwrap().remove("proof");
    proof["release_digest"] = value["release_digest"].clone();
    proof["source_revision"] = json!("b".repeat(40));
    proof["workflow_ref"] = json!("example/mailroom/.github/workflows/preview.yml@refs/heads/main");
    let mut publisher = preview_claims(&value);
    publisher["aud"] = json!(format!(
        "komizo-release:{}",
        document_digest(&authority::body_without_proof(&proof).unwrap())
    ));
    publisher["job_workflow_ref"] = json!(format!(
        "example/publisher/.github/workflows/preview.yml@{}",
        "d".repeat(40)
    ));
    publisher["run_id"] = proof["run_id"].clone();
    publisher["run_attempt"] = proof["run_attempt"].clone();
    proof["proof"] = json!(sign(&publisher));
    value["release_proof"] = proof;
    value["proof"] = json!(sign(&preview_claims(&value)));
    value
}

#[test]
fn preview_comments_require_the_preview_environment_and_selected_source_proof() {
    let policy = preview_policy();
    let request = preview_request();
    assert!(admit(&request, &policy, 1000).is_ok());
    for (field, value) in [
        ("event_name", json!("pull_request")),
        ("event_name", json!("discussion_comment")),
        ("sub", json!("repo:example/mailroom:environment:production")),
        ("sub", Value::Null),
        ("repository", json!("example/elsewhere")),
        ("repository_id", json!("456")),
        ("aud", json!("other")),
        ("exp", json!(1049)),
        ("ref", json!("refs/heads/feature")),
    ] {
        let mut changed = request.clone();
        let mut caller = preview_claims(&changed);
        caller[field] = value;
        changed["proof"] = json!(sign(&caller));
        assert!(admit(&changed, &policy, 1000).is_err());
    }
    let publisher = authority::verify_token(
        request["release_proof"]["proof"].as_str().unwrap(),
        &format!(
            "komizo-release:{}",
            document_digest(&authority::body_without_proof(&request["release_proof"]).unwrap())
        ),
        1050,
        &mut public,
    )
    .unwrap();
    for (field, value) in [
        ("event_name", json!("pull_request")),
        ("sub", json!("repo:example/mailroom:environment:production")),
        ("repository", json!("example/elsewhere")),
        ("repository_id", json!("456")),
        ("ref", json!("refs/heads/feature")),
        ("aud", json!("other")),
        ("exp", json!(1049)),
        ("workflow_sha", json!("b".repeat(40))),
        ("run_attempt", json!("2")),
    ] {
        let mut changed = request.clone();
        let mut forged = publisher.clone();
        forged[field] = value;
        changed["release_proof"]["proof"] = json!(sign(&forged));
        changed["proof"] = json!(sign(&preview_claims(&changed)));
        assert!(admit(&changed, &policy, 1000).is_err());
    }
}

#[test]
fn preview_comment_can_plan_its_origin_with_read_only_inspection() {
    let mut request = preview_request();
    request["action"] = json!("inspect");
    request["release_digest"] = json!("current");
    for field in ["release", "release_proof", "ttl_seconds", "proof"] {
        request.as_object_mut().unwrap().remove(field);
    }
    request["proof"] = json!(sign(&preview_claims(&request)));
    assert!(admit(&request, &preview_policy(), 1000).is_ok());
    request["instance"] = json!("production");
    let mut caller = claims(&request);
    caller["event_name"] = json!("issue_comment");
    request["proof"] = json!(sign(&caller));
    assert!(admit(&request, &preview_policy(), 1000).is_err());
}

#[test]
fn backups_are_admitted_for_any_workflow_but_only_for_actions_the_policy_lists() {
    let p = policy();
    let mut r = request();
    for field in ["release", "release_proof"] {
        r.as_object_mut().unwrap().remove(field);
    }
    for action in ["backup", "export"] {
        r["action"] = json!(action);
        if action == "export" {
            r["operation"] = json!("c".repeat(32));
            r["export_name"] = json!("snapshot.cms");
        }
        for (workflow, event) in [("deploy.yml", "push"), ("backup.yml", "workflow_dispatch")] {
            let mut c = claims(&r);
            c["workflow_ref"] = json!(format!(
                "example/mailroom/.github/workflows/{workflow}@refs/heads/main"
            ));
            c["event_name"] = json!(event);
            r["proof"] = json!(sign(&c));
            assert!(admit(&r, &p, 1000).is_ok());
        }
        let mut c = claims(&r);
        c["workflow_ref"] = json!("example/mailroom/.github/workflows/test.yml@refs/heads/main");
        r["proof"] = json!(sign(&c));
        assert!(admit(&r, &p, 1000).is_ok());
        let mut unlisted = serde_json::to_value(&p).unwrap();
        unlisted["authority"]["workflows"]
            .as_object_mut()
            .unwrap()
            .remove("backup");
        let unlisted: Policy = serde_json::from_value(unlisted).unwrap();
        assert!(admit(&r, &unlisted, 1000).is_err());
        for (field, value) in [
            ("repository", json!("example/elsewhere")),
            ("ref", json!("refs/heads/feature")),
            ("sub", Value::Null),
            ("event_name", json!("pull_request")),
        ] {
            let mut forged = claims(&r);
            forged[field] = value;
            let mut changed = r.clone();
            changed["proof"] = json!(sign(&forged));
            assert!(admit(&changed, &p, 1000).is_err(), "accepted {field}");
        }
    }
}

#[test]
fn policies_with_or_without_the_retired_publisher_field_load_and_validate() {
    let current = serde_json::to_value(policy()).unwrap();
    assert!(current["authority"].get("publisher_workflows").is_none());
    let parsed: Policy = serde_json::from_value(current.clone()).unwrap();
    parsed.validate().unwrap();

    let mut legacy = current;
    legacy["authority"]["publisher_workflows"] = json!({
        "deploy":format!("example/publisher/.github/workflows/deliver.yml@{}","d".repeat(40)),
        "preview-deploy":"not-validated-any-more"
    });
    let parsed: Policy = serde_json::from_value(legacy).unwrap();
    parsed.validate().unwrap();
    assert!(
        serde_json::to_value(&parsed).unwrap()["authority"]
            .get("publisher_workflows")
            .is_none()
    );
    let mut r = request();
    r["proof"] = json!(sign(&claims(&r)));
    assert!(admit(&r, &parsed, 1000).is_ok());
}

#[test]
fn caller_lists_are_finite_unique_and_require_explicit_main_workflows() {
    let original = serde_json::to_value(policy()).unwrap();
    let approved = "example/mailroom/.github/workflows/backup.yml@refs/heads/main";
    for callers in [
        json!([]),
        json!([approved, approved]),
        json!(["example/foreign/.github/workflows/backup.yml@refs/heads/main"]),
        json!(["example/mailroom/.github/workflows/backup.yml@refs/heads/feature"]),
        json!(
            (0..9)
                .map(|i| format!(
                    "example/mailroom/.github/workflows/backup-{i}.yml@refs/heads/main"
                ))
                .collect::<Vec<_>>()
        ),
    ] {
        let mut changed = original.clone();
        changed["authority"]["workflows"]["backup"] = callers;
        let parsed: Policy = serde_json::from_value(changed).unwrap();
        assert!(parsed.validate().is_err());
    }
    let mut legacy = original.clone();
    legacy["authority"]["workflows"]["backup"] = json!(approved);
    assert!(serde_json::from_value::<Policy>(legacy).is_err());
    let mut oversized = original;
    for i in 0..33 {
        oversized["authority"]["workflows"][format!("extra-{i}")] = json!([approved]);
    }
    let parsed: Policy = serde_json::from_value(oversized).unwrap();
    assert!(parsed.validate().is_err());
}

#[test]
fn independent_release_proof_binds_the_same_caller_workflow_as_the_request() {
    let alternate = "example/mailroom/.github/workflows/alternate-cd.yml@refs/heads/main";
    let p = policy();
    let mut r = request();
    let mut caller = claims(&r);
    caller["workflow_ref"] = json!(alternate);
    r["proof"] = json!(sign(&caller));
    assert!(admit(&r, &p, 1000).is_err());

    let mut proof = r["release_proof"].clone();
    proof.as_object_mut().unwrap().remove("proof");
    proof["workflow_ref"] = json!(alternate);
    let mut publisher = claims(&r);
    publisher["workflow_ref"] = json!(alternate);
    publisher["aud"] = json!(format!(
        "komizo-release:{}",
        document_digest(&authority::body_without_proof(&proof).unwrap())
    ));
    publisher["job_workflow_ref"] = json!(format!(
        "example/publisher/.github/workflows/deliver.yml@{}",
        "d".repeat(40)
    ));
    publisher["run_id"] = proof["run_id"].clone();
    publisher["run_attempt"] = proof["run_attempt"].clone();
    proof["proof"] = json!(sign(&publisher));
    r["release_proof"] = proof;
    let mut caller = claims(&r);
    caller["workflow_ref"] = json!(alternate);
    r["proof"] = json!(sign(&caller));
    assert!(admit(&r, &p, 1000).is_ok());

    r["proof"] = json!(sign(&claims(&r)));
    assert!(admit(&r, &p, 1000).is_err());
}

#[test]
fn owner_is_kernel_peer_and_cannot_bypass_github_release_approval() {
    let mut r = request();
    r["authority"] = json!("owner");
    r.as_object_mut().unwrap().remove("release_proof");
    assert!(admit(&r, &policy(), 0).is_err());
    let mut p = policy();
    p.authority = Authority::Owner;
    assert!(admit(&r, &p, 1000).is_err());
    assert!(admit(&r, &p, 0).is_ok());
    r["proof"] = json!("not-owner-evidence");
    assert!(admit(&r, &p, 0).is_err());
}

#[test]
fn current_is_only_a_read_selector_and_secret_updates_are_owner_only() {
    let mut r = request();
    r.as_object_mut().unwrap().remove("release");
    r.as_object_mut().unwrap().remove("release_proof");
    r["action"] = json!("inspect");
    r["release_digest"] = json!("current");
    r["proof"] = json!(sign(&claims(&r)));
    assert!(admit(&r, &policy(), 1000).is_ok());
    r["action"] = json!("remove");
    r["proof"] = json!(sign(&claims(&r)));
    assert!(admit(&r, &policy(), 1000).is_err());
    r["action"] = json!("secret-set");
    r["release_digest"] = request()["release_digest"].clone();
    r["secret_updates"] = json!([{"reference":"runtime","expected_generation":"11111111111111111111111111111111","format":"environment-file","value":"PASSWORD=secret"}]);
    r["proof"] = json!(sign(&claims(&r)));
    assert!(admit(&r, &policy(), 1000).is_err());
}

#[test]
fn only_an_owner_recovers_an_operation() {
    let mut p = serde_json::to_value(policy()).unwrap();
    // The rule holds also for a policy that names a workflow for it.
    p["authority"]["workflows"]["recover"] = p["authority"]["workflows"]["deploy"].clone();
    let p: Policy = serde_json::from_value(p).unwrap();
    let mut r = request();
    let fields = r.as_object_mut().unwrap();
    fields.remove("release");
    fields.remove("release_proof");
    r["action"] = json!("recover");
    r["operation"] = json!("5".repeat(32));
    r["proof"] = json!(sign(&claims(&r)));
    let refused = admit(&r, &p, 1000).err().unwrap();
    assert!(
        format!("{refused:#}").contains("GitHub cannot"),
        "{refused:#}"
    );
    r["authority"] = json!("owner");
    r.as_object_mut().unwrap().remove("proof");
    assert!(admit(&r, &p, 0).is_ok());
}

#[test]
fn production_removal_requires_owner_and_explicit_volume_fingerprints() {
    let p = policy();
    let mut r = request();
    let r_fields = r.as_object_mut().unwrap();
    r_fields.remove("release");
    r_fields.remove("release_proof");
    r_fields.remove("proof");
    r["authority"] = json!("owner");
    r["action"] = json!("remove");
    assert!(admit(&r, &p, 0).is_err());
    r["remove_volumes"] = json!({"postgres-data": "wrong"});
    assert!(admit(&r, &p, 0).is_err());
    r["remove_volumes"] = json!({"postgres-data": format!("sha256:{}", "a".repeat(64))});
    assert!(admit(&r, &p, 0).is_ok());
    assert!(admit(&r, &p, 1000).is_err());
    r["authority"] = json!("github");
    r["proof"] = json!(sign(&claims(&r)));
    assert!(admit(&r, &p, 1000).is_err());
    r["authority"] = json!("owner");
    r.as_object_mut().unwrap().remove("proof");
    r["remove_volumes"] = json!({});
    assert!(admit(&r, &p, 0).is_ok());
    r["action"] = json!("stop");
    assert!(admit(&r, &p, 0).is_err());
}

#[test]
fn retained_data_preparation_and_acceptance_require_the_kernel_owner_and_exact_evidence() {
    let p = policy();
    let mut r = request();
    r.as_object_mut().unwrap().remove("release_proof");
    r["action"] = json!("data-prepare");
    r["authority"] = json!("owner");
    assert!(admit(&r, &p, 0).is_ok());
    assert!(admit(&r, &p, 1000).is_err());
    r["authority"] = json!("github");
    r["proof"] = json!(sign(&claims(&r)));
    assert!(admit(&r, &p, 1000).is_err());
    r["authority"] = json!("owner");
    r.as_object_mut().unwrap().remove("proof");
    r["action"] = json!("data-accept");
    r.as_object_mut().unwrap().remove("release");
    assert!(admit(&r, &p, 0).is_err());
    r["data_evidence"] = json!(format!("sha256:{}", "a".repeat(64)));
    assert!(admit(&r, &p, 0).is_ok());
    r["action"] = json!("stop");
    assert!(admit(&r, &p, 0).is_err());
}
