//! Modulo di logging multi-livello per il driver smart card.
//! Supporta i livelli standard (Error, Warn, Info, Debug, Trace) con formattazione a colori, timestamp e target.

use env_logger::{Builder, Env};
use log::LevelFilter;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

static LOGGER_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Inizializza il logger multi-livello.
///
/// Rispetta le variabili d'ambiente:
/// - `SMARTCARD_LOG` o `RUST_LOG`: specifica il livello (es. `trace`, `debug`, `info`, `warn`, `error`)
/// - `SMARTCARD_LOG_STYLE` o `RUST_LOG_STYLE`: controlla i colori (`auto`, `always`, `never`)
///
/// Se non sono definite variabili d'ambiente, usa `default_level` (se fornito) o `LevelFilter::Info`.
pub fn init_logger(default_level: Option<LevelFilter>) {
    if LOGGER_INITIALIZED.swap(true, Ordering::SeqCst) {
        return;
    }

    let filter_env_var = if std::env::var_os("SMARTCARD_LOG").is_some() {
        "SMARTCARD_LOG"
    } else {
        "RUST_LOG"
    };

    let style_env_var = if std::env::var_os("SMARTCARD_LOG_STYLE").is_some() {
        "SMARTCARD_LOG_STYLE"
    } else {
        "RUST_LOG_STYLE"
    };

    let env = Env::new()
        .filter(filter_env_var)
        .write_style(style_env_var);

    let mut builder = Builder::from_env(env);

    let has_env_filter = std::env::var_os("SMARTCARD_LOG").is_some() || std::env::var_os("RUST_LOG").is_some();
    if !has_env_filter {
        builder.filter_level(default_level.unwrap_or(LevelFilter::Info));
    }

    builder.format(|buf, record| {
        let style = buf.default_level_style(record.level());
        let ts = buf.timestamp_millis();
        let target = record.target();

        let level_tag = match record.level() {
            log::Level::Error => "ERROR",
            log::Level::Warn  => "WARN ",
            log::Level::Info  => "INFO ",
            log::Level::Debug => "DEBUG",
            log::Level::Trace => "TRACE",
        };

        writeln!(
            buf,
            "[{} {style}{}{style:#} {:<24}] {}",
            ts,
            level_tag,
            target,
            record.args()
        )
    });

    let _ = builder.try_init();
}

/// Inizializza rapidamente il logger con livello Info predefinito
pub fn init_default() {
    init_logger(Some(LevelFilter::Info));
}
