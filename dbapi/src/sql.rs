//! Dialect-aware SQL helpers and identifier validation.

use neotales_dbapi::{DbType, Dialect, Parameter, Value};

/// Validates an optionally schema-qualified SQL identifier path (`table` or `schema.table`).
pub(crate) fn validate_identifier_path(path: &str) -> Result<String, laravel::Error> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(laravel::Error::msg("database table name must not be empty"));
    }

    let segments: Vec<&str> = trimmed.split('.').collect();
    if segments.len() > 2 {
        return Err(laravel::Error::msg(format!(
            "invalid database identifier path `{path}`: expected `table` or `schema.table`"
        )));
    }

    for segment in &segments {
        let mut chars = segment.chars();
        let Some(first) = chars.next() else {
            return Err(laravel::Error::msg(format!(
                "invalid database identifier path `{path}`: empty segment"
            )));
        };
        if !(first.is_ascii_alphabetic() || first == '_')
            || !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            return Err(laravel::Error::msg(format!(
                "invalid database identifier `{segment}`: only ASCII letters, digits, and `_` are allowed"
            )));
        }
    }

    Ok(trimmed.to_owned())
}

/// Returns the parameter placeholder syntax for `index` (1-based).
pub(crate) fn placeholder(dialect: Dialect, index: usize) -> String {
    match dialect {
        Dialect::Postgres => format!("${index}"),
        Dialect::Mssql => format!("@P{index}"),
        _ => "?".to_owned(),
    }
}

pub(crate) fn text_param(value: impl Into<String>) -> Result<Parameter, laravel::Error> {
    Parameter::new(DbType::Text, Value::Text(value.into()))
        .map_err(|err| laravel::Error::msg(format!("invalid text parameter: {err}")))
}

pub(crate) fn opt_text_param(value: Option<String>) -> Result<Parameter, laravel::Error> {
    match value {
        Some(v) => text_param(v),
        None => Parameter::new(DbType::Text, Value::Null(DbType::Text))
            .map_err(|err| laravel::Error::msg(format!("invalid null text parameter: {err}"))),
    }
}

pub(crate) fn i64_param(value: i64) -> Result<Parameter, laravel::Error> {
    Parameter::new(DbType::I64, Value::I64(value))
        .map_err(|err| laravel::Error::msg(format!("invalid i64 parameter: {err}")))
}

pub(crate) fn now_unix_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
