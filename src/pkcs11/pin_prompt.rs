//! Gestore interattivo per la richiesta del PIN di Firma Digitale (PIN Firma).
//! Supporta variabili d'ambiente, interfaccia grafica Zenity (GTK), Pinentry e fallback terminale.

use std::env;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use log::{debug, info, warn};

pub fn prompt_signature_pin() -> Result<String, String> {
    // 1. Controllo variabile d'ambiente
    if let Ok(pin) = env::var("ATE_SIGN_PIN") {
        let trimmed = pin.trim().to_string();
        if !trimmed.is_empty() {
            debug!("PIN Firma acquisito dalla variabile d'ambiente ATE_SIGN_PIN");
            return Ok(trimmed);
        }
    }
    if let Ok(pin) = env::var("SMARTCARD_SIGN_PIN") {
        let trimmed = pin.trim().to_string();
        if !trimmed.is_empty() {
            debug!("PIN Firma acquisito dalla variabile d'ambiente SMARTCARD_SIGN_PIN");
            return Ok(trimmed);
        }
    }

    // 2. Controllo ambiente grafico (X11 / Wayland)
    let has_display = env::var("DISPLAY").is_ok() || env::var("WAYLAND_DISPLAY").is_ok();

    if has_display {
        if let Ok(pin) = prompt_zenity_custom(
            "PIN Firma Digitale - Smart Card ATe",
            "Inserisci il PIN di Firma Digitale (8 cifre):",
        ) {
            return Ok(pin);
        }
    }

    // 3. Fallback con Pinentry
    if let Ok(pin) = prompt_pinentry_custom(
        "PIN Firma Digitale - Smart Card ATe",
        "Inserisci il PIN di Firma Digitale (PIN_FF) della smart card:",
        "PIN Firma:",
    ) {
        return Ok(pin);
    }

    // 4. Fallback con /dev/tty o Stdin
    prompt_tty()
}

pub fn prompt_card_pin() -> Result<String, String> {
    if let Ok(pin) = env::var("ATE_CARD_PIN") {
        let trimmed = pin.trim().to_string();
        if !trimmed.is_empty() {
            debug!("PIN Carta acquisito dalla variabile d'ambiente ATE_CARD_PIN");
            return Ok(trimmed);
        }
    }

    let has_display = env::var("DISPLAY").is_ok() || env::var("WAYLAND_DISPLAY").is_ok();

    if has_display {
        if let Ok(pin) = prompt_zenity_custom(
            "PIN Carta (CNS) - Autenticazione Smart Card",
            "Inserisci il PIN Carta (CNS) della smart card:",
        ) {
            return Ok(pin);
        }
    }

    if let Ok(pin) = prompt_pinentry_custom(
        "PIN Carta (CNS) - Autenticazione Smart Card",
        "Inserisci il PIN Carta (CNS) della smart card per l'autenticazione:",
        "PIN Carta:",
    ) {
        return Ok(pin);
    }

    prompt_tty()
}

fn prompt_zenity_custom(title: &str, _prompt: &str) -> Result<String, String> {
    debug!("Tentativo apertura prompt GUI con Zenity ({})...", title);
    let output = Command::new("zenity")
        .arg("--password")
        .arg(format!("--title={}", title))
        .output()
        .map_err(|e| format!("Errore esecuzione zenity: {}", e))?;

    if output.status.success() {
        let pin = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !pin.is_empty() {
            info!("PIN inserito correttamente tramite GUI Zenity.");
            return Ok(pin);
        }
    }
    Err("Annullato dall'utente in Zenity o input vuoto".into())
}

fn prompt_pinentry_custom(title: &str, desc: &str, prompt: &str) -> Result<String, String> {
    debug!("Tentativo richiesta PIN con pinentry...");
    let mut child = Command::new("pinentry")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Errore avvio pinentry: {}", e))?;

    let commands = format!(
        "SETTITLE {}\nSETDESC {}\nSETPROMPT {}\nGETPIN\nBYE\n",
        title, desc, prompt
    );

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(commands.as_bytes());
    }

    let mut output_str = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut output_str);
    }

    let _ = child.wait();

    for line in output_str.lines() {
        if line.starts_with("D ") {
            let pin = line[2..].trim().to_string();
            if !pin.is_empty() {
                return Ok(pin);
            }
        }
    }

    Err("Pinentry non ha restituito un PIN valido".into())
}

fn prompt_tty() -> Result<String, String> {
    debug!("Tentativo lettura PIN Firma da terminale /dev/tty...");
    if let Ok(mut tty_in) = std::fs::File::open("/dev/tty") {
        if let Ok(mut tty_out) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
            let _ = tty_out.write_all(b"\n\xF0\x9F\x94\x91 [ATe PKCS#11] Inserisci il PIN di Firma Digitale: ");
            let _ = tty_out.flush();

            let mut input = String::new();
            let mut reader = std::io::BufReader::new(&mut tty_in);
            use std::io::BufRead;
            if reader.read_line(&mut input).is_ok() {
                let pin = input.trim().to_string();
                if !pin.is_empty() {
                    return Ok(pin);
                }
            }
        }
    }

    warn!("Impossibile acquisire il PIN Firma: nessun metodo interattivo disponibile");
    Err("Nessun metodo disponibile per inserire il PIN Firma".into())
}
