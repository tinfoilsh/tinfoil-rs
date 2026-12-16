//! Tests against Tinfoil's production router and gateway. They use the
//! network, so they are ignored unless asked for:
//!
//! ```sh
//! TINFOIL_API_KEY=... cargo test -p tinfoil --test live -- --ignored
//! ```
//!
//! The tests that call the inference API need `TINFOIL_API_KEY`; the ones
//! that only verify the router or a gateway replica do not.

use std::time::Duration;

use tinfoil::RouterHttpClient;

const TIMEOUT: Duration = Duration::from_secs(120);
/// The prompt-cache scope of the live tests.
const CACHE_SECRET: &str = "tinfoil-rs-live-test";

#[tokio::test]
#[ignore = "uses the network"]
async fn the_router_is_discovered_verified_and_reached_over_a_pinned_connection() {
    let client = RouterHttpClient::builder()
        .user_cache_secret(CACHE_SECRET)
        .timeout(TIMEOUT)
        .connect()
        .await
        .unwrap();

    let report = client.last_verification_attempt().unwrap();
    let verified = report.verified_facts().unwrap();
    assert_eq!(
        verified.config_repo(),
        "tinfoilsh/confidential-model-router"
    );
    assert!(verified.tls_public_key_fp().is_some());
    assert!(verified.freshness_expires_at().is_some());

    // Every report that the client hands out names the router that it
    // chose, in its metadata and in its JSON form.
    let host = Some(client.enclave().to_owned());
    let current = client.current_verification().unwrap();
    assert_eq!(current, report);
    let ensured = client.ensure_verified().await.unwrap();
    let reverified = client.reverify().await.unwrap();
    for report in [&report, &ensured, &reverified] {
        assert_eq!(report.metadata().host, host);
        assert!(
            report
                .to_json()
                .contains(&format!("\"host\":\"{}\"", client.enclave())),
            "{}",
            report.to_json()
        );
    }

    let models = client
        .get(client.base_url().join("v1/models").unwrap())
        .send()
        .await
        .unwrap();
    assert!(models.status().is_success(), "{}", models.status());

    // Another origin is refused before anything is sent.
    let refused = client.get("https://example.com/").send().await.unwrap_err();
    assert_eq!(refused.kind(), tinfoil::ErrorKind::Configuration);
}

/// Tinfoil's router endpoint serves the router attestation relay protocol
/// itself, so the relay helper can fetch from it directly.
#[tokio::test]
#[ignore = "uses the network"]
async fn the_router_endpoint_names_a_router_whose_document_answers_the_nonce() {
    use std::sync::{Arc, Mutex};

    use tinfoil::verifier::{ConfigTrust, Pin, Policy, Verifier, random_nonce};
    use tinfoil::{RouterAttestationFetcher, RouterAttestationRelay};

    const ROUTER: &str = "tinfoilsh/confidential-model-router";
    let relay = RouterAttestationRelay::new("https://atc.tinfoil.sh").unwrap();
    let nonce = random_nonce().unwrap();
    let (host, document) =
        tokio::time::timeout(TIMEOUT, relay.fetch_router_attestation(nonce, Vec::new()))
            .await
            .unwrap()
            .unwrap();
    assert!(!host.is_empty() && !host.contains('/'), "{host}");
    let verifier = Verifier::new(ConfigTrust::PublicRegistry, Policy::default()).unwrap();
    let report = verifier
        .verify_v3(&document, &nonce, &Pin::repo(ROUTER).with_project(ROUTER))
        .unwrap();
    assert!(report.verified_facts().is_some());

    // Discovery through the helper chooses the router that the endpoint
    // names, and keeps the verification of the document that came with it.
    let named = Arc::new(Mutex::new(Vec::new()));
    let fetcher = {
        let named = Arc::clone(&named);
        move |nonce: [u8; 32], exclude: Vec<String>| {
            let (relay, named) = (relay.clone(), Arc::clone(&named));
            async move {
                let (host, document) = relay.fetch_router_attestation(nonce, exclude).await?;
                named.lock().unwrap().push(host.clone());
                Ok::<_, tinfoil::verifier::BoxError>((host, document))
            }
        }
    };
    let client = RouterHttpClient::builder()
        .fetch_router_attestation(fetcher)
        .fetch_attestation(|_: String, _: [u8; 32]| async {
            Err::<Vec<u8>, _>("discovery must not fetch the candidate's document again".into())
        })
        .timeout(TIMEOUT)
        .connect()
        .await
        .unwrap();
    let named = named.lock().unwrap().clone();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(client.enclave(), named[0]);
    let report = client.last_verification_attempt().unwrap();
    assert_eq!(report.metadata().host.as_deref(), Some(client.enclave()));
}

/// The gateway may not select replicas itself yet, so the client is given
/// the gateway's catalog, and selects among the replicas that it lists.
#[tokio::test]
#[ignore = "uses the network"]
async fn a_replica_of_a_gateway_model_is_verified_through_the_gateway() {
    use std::sync::Arc;

    use tinfoil::{GatewayHttpClient, fetch_catalog};

    let gateway = GatewayHttpClient::builder().build().unwrap();
    let fetched = tokio::time::timeout(TIMEOUT, fetch_catalog(gateway.base_url().as_str()))
        .await
        .unwrap()
        .unwrap();
    // The model with the most replicas, and of those the first by name.
    let (model, entry) = fetched
        .iter()
        .max_by_key(|(model, entry)| (entry.hosts.len(), std::cmp::Reverse(model.as_str())))
        .expect("the gateway's catalog lists a model");
    let (model, project) = (model.clone(), entry.project.clone().unwrap());
    let hosts = entry.hosts.clone();

    let catalog = Arc::new(fetched);
    let client = GatewayHttpClient::builder()
        .catalog(move || Arc::clone(&catalog))
        .user_cache_secret(CACHE_SECRET)
        .timeout(TIMEOUT)
        .build()
        .unwrap();
    assert!(client.replicas().is_empty());
    let report = client.ensure_verified(&model).await.unwrap();
    let verified = report.verified_facts().unwrap();
    assert!(verified.hpke_public_key().is_some());
    assert!(verified.freshness_expires_at().is_some());

    let replicas = client.replicas();
    let current: Vec<_> = replicas
        .iter()
        .filter(|replica| replica.current.is_some())
        .collect();
    assert_eq!(current.len(), 1, "{replicas:?}");
    assert_eq!(current[0].current.as_ref(), Some(&report));
    assert_eq!(current[0].reference, project);
    assert_eq!(current[0].pinned_model, model);
    assert!(hosts.contains(&current[0].host), "{}", current[0].host);
    assert_eq!(report.metadata().host.as_ref(), Some(&current[0].host));

    // Another origin is refused before anything is sent.
    let refused = client.get("https://example.com/").send().await.unwrap_err();
    assert_eq!(refused.kind(), tinfoil::ErrorKind::Configuration);
}

/// The tests of the OpenAI clients.
#[cfg(feature = "openai")]
mod openai {
    use tinfoil::async_openai::config::OpenAIConfig;
    use tinfoil::chat::{
        ChatCompletionRequestUserMessageArgs, CreateChatCompletionRequest,
        CreateChatCompletionRequestArgs,
    };
    use tinfoil::{Client, OpenAIClient, OpenAIOptions, RouterHttpClient, Transport};

    use super::{CACHE_SECRET, TIMEOUT};

    const MODEL: &str = "gpt-oss-120b";

    // A helper outside a test function fails its test by panicking.
    #[allow(clippy::expect_used)]
    fn openai_config() -> OpenAIConfig {
        let key = std::env::var("TINFOIL_API_KEY")
            .ok()
            .filter(|key| !key.is_empty())
            .expect("TINFOIL_API_KEY must be set for the tests that call the inference API");
        OpenAIConfig::new().with_api_key(key)
    }

    #[allow(clippy::expect_used)]
    fn chat_request() -> CreateChatCompletionRequest {
        CreateChatCompletionRequestArgs::default()
            .model(MODEL)
            .messages([ChatCompletionRequestUserMessageArgs::default()
                .content("Reply with the single word: ok")
                .build()
                .expect("a user message")
                .into()])
            .build()
            .expect("a chat request")
    }

    #[tokio::test]
    #[ignore = "uses the network and needs TINFOIL_API_KEY"]
    async fn the_drop_in_client_completes_a_chat() {
        let client = Client::connect(openai_config()).await.unwrap();
        let response = client.chat().create(chat_request()).await.unwrap();
        assert!(!response.choices.is_empty());
    }

    #[tokio::test]
    #[ignore = "uses the network and needs TINFOIL_API_KEY"]
    async fn a_chat_with_sealed_bodies_completes() {
        let http = RouterHttpClient::builder()
            .transport(Transport::Ehbp { proxy_url: None })
            .user_cache_secret(CACHE_SECRET)
            .timeout(TIMEOUT)
            .connect()
            .await
            .unwrap();
        let client = OpenAIClient::new(http, OpenAIOptions::default(), openai_config()).unwrap();
        let report = client.http_client().last_verification_attempt().unwrap();
        assert!(report.verified_facts().unwrap().hpke_public_key().is_some());
        let response = client.chat().create(chat_request()).await.unwrap();
        assert!(!response.choices.is_empty());
    }
}
