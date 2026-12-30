//! Secret handling and redaction primitives.
//!
//! Secret values are wrapped in [`SecretString`], whose `Debug` and `Display`
//! implementations always render `[REDACTED]`. Telegram credentials are read
//! only from environment variables and are never accepted in TOML.

use std::fmt;

/// Environment variable holding the Telegram bot token.
pub const ENV_TELEGRAM_BOT_TOKEN: &str = "SENTINEL_TELEGRAM_BOT_TOKEN";
/// Environment variable holding the Telegram chat ID.
pub const ENV_TELEGRAM_CHAT_ID: &str = "SENTINEL_TELEGRAM_CHAT_ID";

/// A string whose value is redacted in `Debug` and `Display` output.
///
/// Access the raw value only at the point of use via [`SecretString::expose_secret`].
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a secret value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the raw secret value. Callers must never log or persist it.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns `true` when the trimmed secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Telegram credentials loaded from the environment.
///
/// `Debug` output is safe to log: both fields render as `[REDACTED]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TelegramSecrets {
    /// Bot token from `SENTINEL_TELEGRAM_BOT_TOKEN`.
    pub bot_token: Option<SecretString>,
    /// Chat ID from `SENTINEL_TELEGRAM_CHAT_ID`.
    pub chat_id: Option<SecretString>,
}

impl TelegramSecrets {
    /// Load credentials from the process environment.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Load credentials from an arbitrary lookup function (used by tests).
    ///
    /// Empty or whitespace-only values are treated as absent.
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        Self {
            bot_token: normalize(lookup(ENV_TELEGRAM_BOT_TOKEN)),
            chat_id: normalize(lookup(ENV_TELEGRAM_CHAT_ID)),
        }
    }

    /// Whether a non-empty bot token is configured.
    pub fn bot_token_present(&self) -> bool {
        self.bot_token
            .as_ref()
            .is_some_and(|secret| !secret.is_empty())
    }

    /// Whether a non-empty chat ID is configured.
    pub fn chat_id_present(&self) -> bool {
        self.chat_id
            .as_ref()
            .is_some_and(|secret| !secret.is_empty())
    }

    /// Whether both Telegram credentials are present.
    pub fn is_complete(&self) -> bool {
        self.bot_token_present() && self.chat_id_present()
    }
}

fn normalize(value: Option<String>) -> Option<SecretString> {
    value
        .map(|raw| raw.trim().to_owned())
        .filter(|trimmed| !trimmed.is_empty())
        .map(SecretString::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_and_display_are_redacted() {
        let secret = SecretString::new("telegram-token-value-12345");
        assert_eq!(secret.expose_secret(), "telegram-token-value-12345");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert!(!format!("{secret:?} {secret}").contains("telegram-token-value"));
    }

    #[test]
    fn telegram_secrets_debug_does_not_leak() {
        let secrets = TelegramSecrets::from_lookup(|key| match key {
            ENV_TELEGRAM_BOT_TOKEN => Some("123456:AA-bot-token-secret".to_owned()),
            ENV_TELEGRAM_CHAT_ID => Some("-100987654321".to_owned()),
            _ => None,
        });
        assert!(secrets.is_complete());
        assert!(secrets.bot_token_present());
        assert!(secrets.chat_id_present());

        let debug = format!("{secrets:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("AA-bot-token-secret"));
        assert!(!debug.contains("987654321"));
    }

    #[test]
    fn empty_and_missing_secrets_are_absent() {
        let secrets = TelegramSecrets::from_lookup(|key| match key {
            ENV_TELEGRAM_BOT_TOKEN => Some("   \n".to_owned()),
            _ => None,
        });
        assert!(!secrets.bot_token_present());
        assert!(!secrets.chat_id_present());
        assert!(!secrets.is_complete());
        assert!(secrets.bot_token.is_none());
        assert!(secrets.chat_id.is_none());
    }
}
