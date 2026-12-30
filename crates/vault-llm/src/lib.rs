pub mod engine;
pub mod error;
pub mod parser;
pub mod tools;

pub use engine::{
    ChatMessage, ChatRole, HeuristicMetadataBackend, LazyLlmEngine, LlmBackend, LlmConfig,
    ModelStatus, DEFAULT_IDLE_UNLOAD_SECS,
};
pub use error::LlmError;
pub use parser::{parse_smart_paste, InputFormat, ParseResult, ParsedSecret};
pub use tools::{available_metadata_tools, execute_metadata_tool, MetadataToolCall, ToolSpec};

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Utc};
    use vault_store::{Environment, SecretEntry};

    #[test]
    fn parses_dotenv_with_exports_quotes_and_comments() {
        let input = r#"
            # Database config
            export DATABASE_URL="postgres://localhost:5432/app"
            STRIPE_SECRET_KEY=sk_live_abc1234567890 # production billing
            EMPTY_VAR=""
        "#;
        let res = parse_smart_paste(input, Environment::Development);
        assert_eq!(res.detected_format, InputFormat::DotEnv);
        assert_eq!(res.items.len(), 3);
        assert_eq!(res.items[0].key, "DATABASE_URL");
        assert_eq!(res.items[0].value, "postgres://localhost:5432/app");
        assert!(res.items[0].suggested_tags.contains(&"database".to_string()));
        assert_eq!(res.items[1].suggested_env, Environment::Production);
        assert!(res.items[1].suggested_tags.contains(&"payments".to_string()));
        assert!(!res.needs_llm_assist);
    }

    #[test]
    fn parses_and_flattens_nested_json() {
        let input = r#"{
            "database": { "url": "postgres://prod-db", "poolSize": 10 },
            "openai_api_key": "sk-proj-1234567890123456"
        }"#;
        let res = parse_smart_paste(input, Environment::Production);
        assert_eq!(res.detected_format, InputFormat::JsonObject);
        assert_eq!(res.items.len(), 3);
        assert!(res.items.iter().any(|i| i.key == "DATABASE_URL"));
        assert!(res.items.iter().any(|i| i.key == "DATABASE_POOLSIZE"));
        assert!(res.items.iter().any(|i| i.key == "OPENAI_API_KEY"));
    }

    #[test]
    fn extracts_secrets_and_project_from_messy_slack_prose() {
        let input = "Hey team, for project acme-billing the staging db url is postgres://app:pw@db:5432/app, stripe key is sk_test_51DemoKey123456, and jwt secret is super_jwt_9988!";
        let res = parse_smart_paste(input, Environment::Development);
        assert_eq!(res.detected_format, InputFormat::ProseExtracted);
        assert_eq!(res.suggested_project.as_deref(), Some("acme-billing"));
        assert!(res.items.iter().any(|i| i.key == "DATABASE_URL"));
        assert!(res.items.iter().any(|i| i.key == "STRIPE_SECRET_KEY"));
        assert!(res.items.iter().any(|i| i.key == "JWT_SECRET" && i.value == "super_jwt_9988"));
    }

    #[test]
    fn lazy_llm_loads_on_demand_and_unloads_after_idle() {
        let mut engine = LazyLlmEngine::new(
            LlmConfig {
                idle_unload_after: std::time::Duration::from_secs(300),
                ..Default::default()
            },
            Box::new(HeuristicMetadataBackend::new()),
        );

        assert_eq!(engine.status(), ModelStatus::Unloaded);

        let t0 = Utc::now();
        let entry = SecretEntry {
            id: "1".into(),
            project: "web".into(),
            environment: Environment::Production,
            key: "STRIPE_SECRET_KEY".into(),
            value: "sk_live_ULTRA_SENSITIVE_VALUE_999".into(),
            notes: String::new(),
            tags: vec!["payments".into()],
            created_at: t0,
            updated_at: t0,
            version: 1,
            deleted_at: None,
        };
        let meta = vec![entry.to_metadata()];

        let reply = engine.ask("Summarize my vault", &meta, t0).unwrap();
        assert!(matches!(engine.status(), ModelStatus::Loaded { .. }));
        assert!(!reply.content.contains("ULTRA_SENSITIVE_VALUE_999"));

        // Before idle timeout: stays loaded.
        assert!(!engine.tick_idle_unload(t0 + ChronoDuration::seconds(200)));
        assert!(matches!(engine.status(), ModelStatus::Loaded { .. }));

        // After idle timeout: automatically unloads.
        assert!(engine.tick_idle_unload(t0 + ChronoDuration::seconds(301)));
        assert_eq!(engine.status(), ModelStatus::Unloaded);
    }

    #[test]
    fn metadata_tools_detect_parity_gaps_without_exposing_values() {
        let now = Utc::now();
        let e1 = SecretEntry {
            id: "1".into(),
            project: "api".into(),
            environment: Environment::Production,
            key: "DATABASE_URL".into(),
            value: "secret-prod-db".into(),
            notes: String::new(),
            tags: vec![],
            created_at: now,
            updated_at: now,
            version: 1,
            deleted_at: None,
        };
        let e2 = SecretEntry {
            id: "2".into(),
            project: "api".into(),
            environment: Environment::Production,
            key: "STRIPE_WEBHOOK_SECRET".into(),
            value: "whsec_TOPSECRET_XYZ".into(),
            notes: String::new(),
            tags: vec![],
            created_at: now,
            updated_at: now,
            version: 1,
            deleted_at: None,
        };
        let e3 = SecretEntry {
            id: "3".into(),
            project: "api".into(),
            environment: Environment::Development,
            key: "DATABASE_URL".into(),
            value: "secret-dev-db".into(),
            notes: String::new(),
            tags: vec![],
            created_at: now,
            updated_at: now,
            version: 1,
            deleted_at: None,
        };
        let meta = vec![e1.to_metadata(), e2.to_metadata(), e3.to_metadata()];
        let out = execute_metadata_tool(&MetadataToolCall::FindParityGaps, &meta);
        let serialized = out.to_string();
        assert!(serialized.contains("STRIPE_WEBHOOK_SECRET"));
        assert!(!serialized.contains("whsec_TOPSECRET_XYZ"));
    }
}
