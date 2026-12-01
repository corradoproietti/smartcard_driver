use smartcard_driver::{
    init_logger, set_apdu_trace, LevelFilter, PinType, SmartCardManager,
};
use std::env;
use std::io::Write;

fn print_usage(program: &str) {
    println!("Uso: {} [OPZIONI] <COMANDO> [ARGOMENTI...]\n", program);
    println!("Opzioni di Logging e Debug:");
    println!("  -q, --quiet                              Modalità silenziosa (solo avvisi ed errori)");
    println!("  -v, --verbose                            Livello INFO (informazioni generali di flusso)");
    println!("  -vv, --debug, -d                         Livello DEBUG (dettagli su chiavi, comandi e risposte)");
    println!("  -vvv, --trace                            Livello TRACE + APDU Dump completo (massimo dettaglio)");
    println!("  Variabili d'ambiente: SMARTCARD_LOG=trace, RUST_LOG=debug\n");
    println!("Comandi disponibili:");
    println!("  diagnose-sign <FILE> [PIN_C] [PIN_F]     Esegue un DUMP COMPLETO e diagnostica guidata del processo di firma per l'IA");
    println!("  info                                     Legge e visualizza tutte le informazioni e i dati personali dalla carta");
    println!("  readers                                  Elenca i lettori di smart card collegati al sistema");
    println!("  verify-pin <PIN_CARTA>                   Verifica il PIN Carta / CNS (Autenticazione)");
    println!("  verify-sign-pin [PIN_C] [PIN_F]          Verifica sequenziale PIN Carta [1/2] e PIN Firma Digitale [2/2]");
    println!("  change-pin <VECCHIO> <NUOVO>             Modifica il PIN Carta");
    println!("  change-sign-pin <VECCHIO> <NUOVO>        Modifica il PIN di Firma Digitale");
    println!("  unblock-pin <PUK> <NUOVO_PIN>            Sblocca il PIN Carta utilizzando il PUK");
    println!("  sign-file-auth <FILE> [PIN_CARTA]        Firma con chiave di Autenticazione (usando il PIN Carta)");
    println!("  sign-file-firma <FILE> [PIN_C] [PIN_F]   Firma con chiave di Firma Digitale (PIN Carta [1/2] + PIN Firma [2/2])");
    println!("  sign-file <FILE> [PIN_C] [PIN_F]         Firma il file (equivalente a sign-file-firma)");
    println!("  help                                     Mostra questo messaggio di aiuto\n");
}

fn main() {
    let mut raw_args: Vec<String> = env::args().collect();
    let program = raw_args.get(0).map(|s| s.as_str()).unwrap_or("smartcard-tool").to_string();

    // Rileva flag di log level e debug/trace
    let mut log_level = LevelFilter::Warn; // Default pulito per la CLI
    let mut debug_mode = false;

    raw_args.retain(|arg| {
        if arg == "-vvv" || arg == "--trace" {
            log_level = LevelFilter::Trace;
            debug_mode = true;
            false
        } else if arg == "-vv" || arg == "--debug" || arg == "-d" {
            log_level = LevelFilter::Debug;
            debug_mode = true;
            false
        } else if arg == "-v" || arg == "--verbose" {
            log_level = LevelFilter::Info;
            false
        } else if arg == "-q" || arg == "--quiet" {
            log_level = LevelFilter::Error;
            false
        } else {
            true
        }
    });

    let args = raw_args;
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("info");

    // Nel caso di diagnose-sign, forza TRACE e APDU trace attivo
    if cmd == "diagnose-sign" {
        log_level = LevelFilter::Trace;
        debug_mode = true;
    }

    if debug_mode {
        set_apdu_trace(true);
    }

    // Inizializza il logger multi-livello
    init_logger(Some(log_level));

    println!("============================================================");
    println!("   SMART CARD DRIVER & CNS MANAGER (Rust Edition)           ");
    println!("   ATe SmartCard / Carta Nazionale dei Servizi             ");
    if debug_mode || log_level >= LevelFilter::Debug {
        println!("   🔍 LOGGING MULTI-LIVELLO ATTIVO: [{:?}]", log_level);
    }
    println!("============================================================\n");

    if matches!(cmd, "help" | "--help" | "-h") {
        print_usage(&program);
        return;
    }

    let manager = match SmartCardManager::new() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("❌ Errore durante l'inizializzazione del gestore PC/SC: {}", e);
            eprintln!("💡 Verificare che il servizio 'pcscd' sia attivo (`sudo systemctl start pcscd`).");
            std::process::exit(1);
        }
    };

    match cmd {
        "diagnose-sign" => {
            set_apdu_trace(true);
            let file_arg = args.get(2);
            let test_file_path = match file_arg {
                Some(p) => p.clone(),
                None => "test_document.txt".to_string(),
            };

            let file_content = match std::fs::read(&test_file_path) {
                Ok(bytes) => bytes,
                Err(_) => {
                    let default_content = b"CNS Test Document for Digital Signature AI Diagnosis\nATe SmartCard / Carta Nazionale dei Servizi\n".to_vec();
                    let _ = std::fs::write(&test_file_path, &default_content);
                    default_content
                }
            };

            let pin_carta = match args.get(3) {
                Some(p) => p.clone(),
                None => {
                    eprint!("🔑 [Passo 1/2] Inserisci il PIN Carta (CNS): ");
                    let _ = std::io::stderr().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    input.trim().to_string()
                }
            };

            let pin_firma = match args.get(4) {
                Some(p) => p.clone(),
                None => {
                    eprint!("✍️ [Passo 2/2] Inserisci il PIN di Firma Digitale (PIN_FF): ");
                    let _ = std::io::stderr().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    input.trim().to_string()
                }
            };

            println!("\n╔══════════════════════════════════════════════════════════════╗");
            println!("║  🔬 DUMP DIAGNOSTICO COMPLETO FIRMA DIGITALE PER L'IA        ║");
            println!("╚══════════════════════════════════════════════════════════════╝\n");

            let card_info = manager.read_full_card_info();
            match &card_info {
                Ok(info) => {
                    println!("### 1. Card & Reader Environment");
                    println!("- **Reader**: `{}`", info.reader_name);
                    println!("- **Card ATR**: `{}`", info.atr_hex);
                    println!("- **Detected Model**: `{}`", info.model.description());
                    println!("- **PKCS#11 Model Tag**: `{}`", info.model.pkcs11_model());
                    println!("- **Card Serial (ID)**: `{}`", info.serial_number);
                }
                Err(e) => {
                    println!("### 1. Card & Reader Environment");
                    println!("- ❌ Errore lettura info carta: {}", e);
                }
            }

            let hash = smartcard_driver::crypto::sha256(&file_content);
            let hash_hex = hash.iter().map(|b| format!("{:02X}", b)).collect::<String>();
            let digest_info = smartcard_driver::crypto::encode_sha256_digest_info(&hash);
            let digest_info_hex = digest_info.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(" ");

            println!("\n### 2. Payload & Cryptographic Structure");
            println!("- **Target File**: `{}` ({} bytes)", test_file_path, file_content.len());
            println!("- **SHA-256 Digest**: `{}`", hash_hex);
            println!("- **PKCS#1 v1.5 DigestInfo ({} bytes)**: `{}`", digest_info.len(), digest_info_hex);
            println!("- **PIN Carta Length**: {} chars", pin_carta.len());
            println!("- **PIN Firma Length**: {} chars", pin_firma.len());

            println!("\n### 3. Step-by-step APDU Execution Trace");
            println!("```text");
            let sig_res = manager.sign_data_ext(
                PinType::SignaturePin,
                &pin_firma,
                Some(&pin_carta),
                &file_content,
            );
            println!("```");

            println!("\n### 4. Signature & Diagnostic Evaluation");
            match sig_res {
                Ok(sig) => {
                    let sig_hex = sig.iter().map(|b| format!("{:02X}", b)).collect::<String>();
                    let sig_path = format!("{}.sig", test_file_path);
                    let _ = std::fs::write(&sig_path, &sig);

                    println!("- **Status**: ✅ **SUCCESS - FIRMA GENERATA CON SUCCESSO**");
                    println!("- **Signature Size**: {} bytes ({} bits)", sig.len(), sig.len() * 8);
                    println!("- **Saved Signature File**: `{}`", sig_path);
                    println!("- **Signature HEX (Full 256 bytes)**:\n```\n{}\n```", sig_hex);
                }
                Err(e) => {
                    println!("- **Status**: ❌ **FAILED - ERRORE DURANTE IL PROCESSO DI FIRMA**");
                    println!("- **Error Detail**: `{}`", e);
                    println!("\n#### Diagnostic Hints for AI / Developer:");
                    if e.to_string().contains("6982") {
                        println!("- **SW 0x6982**: *Security status not satisfied*.");
                        println!("  1. Sulle carte ATe Cosmo, la chiave 0x88 richiede preventivamente la verifica del PIN Carta globale (0x90).");
                        println!("  2. Verificare che `MSE RESTORE (00 22 F3 01)` e `MSE SET (00 22 F1 B6 03 83 01 88)` vengano eseguiti PRIMA di `VERIFY PIN`.");
                    } else if e.to_string().contains("63C") {
                        println!("- **SW 0x63Cx**: *PIN Errato*.");
                        println!("  Il PIN inserito non corrisponde a quello programmato nel chip.");
                    } else if e.to_string().contains("6983") {
                        println!("- **SW 0x6983**: *PIN Bloccato* (Authentication method blocked).");
                    }
                }
            }
            println!("\n============================================================\n");
        }
        "readers" => {
            println!("🔍 Ricerca lettori smart card collegati...");
            match manager.list_readers() {
                Ok(readers) => {
                    println!("Trovati {} lettori:", readers.len());
                    for (i, r) in readers.iter().enumerate() {
                        println!("  [{}] {}", i + 1, r);
                    }
                }
                Err(e) => eprintln!("❌ Errore durante la scansione lettori: {}", e),
            }
        }
        "info" => {
            println!("🔄 Rilevamento smart card e lettura file di sistema...");
            match manager.read_full_card_info() {
                Ok(info) => {
                    println!("------------------------------------------------------------");
                    println!("  Lettore Utilizzato:   {}", info.reader_name);
                    println!("  ATR Smart Card:       {}", info.atr_hex);
                    println!("  Modello Identificato: {}", info.model.description());
                    println!("  Numero Seriale (ID):  {}", info.serial_number);
                    println!("------------------------------------------------------------\n");

                    if let Some(pdata) = info.personal_data {
                        print!("{}", pdata);
                    }

                    if let Some(extra) = info.extra_data {
                        print!("{}", extra);
                    }

                    if let Some(var) = info.var_data {
                        print!("{}", var);
                    }

                    println!("✅ Operazione completata con successo.");
                }
                Err(e) => {
                    eprintln!("❌ Errore durante la lettura della smart card: {}", e);
                }
            }
        }
        "verify-pin" => {
            let pin = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il PIN Carta da verificare.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };

            println!("🔑 Verifica PIN Carta (Autenticazione / CNS)...");
            match manager.verify_pin(PinType::CardPin, pin) {
                Ok(sw) => {
                    if sw.is_success() {
                        println!("✅ PIN Carta Corretto! (Stato: {})", sw);
                    } else if let Some(retries) = sw.pin_retries_remaining() {
                        eprintln!("❌ PIN Carta Errato! Tentativi residui: {} (Stato: {})", retries, sw);
                    } else if sw.is_pin_blocked() {
                        eprintln!("🚫 PIN Carta Bloccato! Necessario sblocco con PUK (Stato: {})", sw);
                    } else {
                        eprintln!("⚠️ Risposta carta: {}", sw);
                    }
                }
                Err(e) => eprintln!("❌ Errore di comunicazione: {}", e),
            }
        }
        "verify-sign-pin" => {
            let pin_carta = match args.get(2) {
                Some(p) => p.clone(),
                None => {
                    eprint!("🔑 [Passo 1/2] Inserisci il PIN Carta (CNS): ");
                    let _ = std::io::stderr().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    input.trim().to_string()
                }
            };
            let pin_firma = match args.get(3) {
                Some(p) => p.clone(),
                None => {
                    eprint!("✍️ [Passo 2/2] Inserisci il PIN di Firma Digitale (PIN_FF): ");
                    let _ = std::io::stderr().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    input.trim().to_string()
                }
            };

            println!("✍️ Verifica sequenziale PIN (Carta [1/2] -> Firma [2/2])...");
            let sw = manager.verify_signature_pin(&pin_firma, Some(&pin_carta));

            match sw {
                Ok(sw) => {
                    if sw.is_success() {
                        println!("✅ PIN Firma Corretto! (Stato: {})", sw);
                    } else if let Some(retries) = sw.pin_retries_remaining() {
                        eprintln!("❌ PIN Firma Errato! Tentativi residui: {} (Stato: {})", retries, sw);
                    } else if sw.is_pin_blocked() {
                        eprintln!("🚫 PIN Firma Bloccato! (Stato: {})", sw);
                    } else {
                        eprintln!("⚠️ Risposta carta: {}", sw);
                    }
                }
                Err(e) => eprintln!("❌ Errore di comunicazione: {}", e),
            }
        }
        "change-pin" => {
            let old_pin = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il vecchio PIN e il nuovo PIN Carta.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };
            let new_pin = match args.get(3) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il nuovo PIN.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };

            println!("🔄 Modifica PIN Carta...");
            match manager.change_pin(PinType::CardPin, old_pin, new_pin) {
                Ok(sw) => {
                    if sw.is_success() {
                        println!("✅ PIN Carta Modificato con successo! (Stato: {})", sw);
                    } else {
                        eprintln!("❌ Errore durante la modifica del PIN: {}", sw);
                    }
                }
                Err(e) => eprintln!("❌ Errore di comunicazione: {}", e),
            }
        }
        "change-sign-pin" => {
            let old_pin = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il vecchio PIN e il nuovo PIN Firma.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };
            let new_pin = match args.get(3) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il nuovo PIN.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };

            println!("🔄 Modifica PIN Firma Digitale...");
            match manager.change_pin(PinType::SignaturePin, old_pin, new_pin) {
                Ok(sw) => {
                    if sw.is_success() {
                        println!("✅ PIN Firma Modificato con successo! (Stato: {})", sw);
                    } else {
                        eprintln!("❌ Errore durante la modifica del PIN Firma: {}", sw);
                    }
                }
                Err(e) => eprintln!("❌ Errore di comunicazione: {}", e),
            }
        }
        "unblock-pin" => {
            let puk = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il PUK e il nuovo PIN.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };
            let new_pin = match args.get(3) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il nuovo PIN.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };

            println!("🔓 Sblocco PIN tramite PUK...");
            match manager.unblock_pin(PinType::CardPin, puk, new_pin) {
                Ok(sw) => {
                    if sw.is_success() {
                        println!("✅ PIN Sbloccato e reimpostato con successo! (Stato: {})", sw);
                    } else {
                        eprintln!("❌ Errore durante lo sblocco del PIN: {}", sw);
                    }
                }
                Err(e) => eprintln!("❌ Errore di comunicazione: {}", e),
            }
        }
        "sign-file-auth" => {
            let file_path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il percorso del file da firmare.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };
            let pin_carta = match args.get(3) {
                Some(p) => p.clone(),
                None => {
                    eprint!("🔑 Inserisci il PIN Carta (CNS): ");
                    let _ = std::io::stderr().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    input.trim().to_string()
                }
            };

            let file_content = match std::fs::read(file_path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("❌ Impossibile leggere il file '{}': {}", file_path, e);
                    std::process::exit(1);
                }
            };

            let hash = smartcard_driver::crypto::sha256(&file_content);
            let hash_hex = hash.iter().map(|b| format!("{:02x}", b)).collect::<String>();
            println!("📄 File da firmare:     {}", file_path);
            println!("📊 Dimensione file:     {} byte", file_content.len());
            println!("🔒 SHA-256 Digest:      {}", hash_hex);
            println!("✍️ Elaborazione firma con chiave di Autenticazione (CNS)...");

            let sig_result = manager.sign_data_ext(PinType::CardPin, &pin_carta, None, &file_content);

            match sig_result {
                Ok(signature) => {
                    let sig_path = format!("{}.sig", file_path);
                    let _ = std::fs::write(&sig_path, &signature);
                    let sig_hex = signature.iter().map(|b| format!("{:02X}", b)).collect::<String>();

                    println!("\n✅ Firma Autenticazione generata con successo!");
                    println!("📁 File firma salvato:   {}", sig_path);
                    println!("📏 Lunghezza firma RSA:  {} bit ({} byte)", signature.len() * 8, signature.len());
                    if sig_hex.len() >= 64 {
                        println!("🔏 Impronta Firma (HEX): {}", &sig_hex[..64]);
                        println!("                        ... [{}]", &sig_hex[sig_hex.len() - 32..]);
                    } else {
                        println!("🔏 Impronta Firma (HEX): {}", sig_hex);
                    }
                }
                Err(e) => {
                    eprintln!("❌ Errore durante la generazione della firma: {}", e);
                }
            }
        }
        "sign-file" | "sign-file-firma" => {
            let file_path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("❌ Specificare il percorso del file da firmare.");
                    print_usage(&program);
                    std::process::exit(1);
                }
            };
            let pin_carta = match args.get(3) {
                Some(p) => p.clone(),
                None => {
                    eprint!("🔑 [Passo 1/2] Inserisci il PIN Carta (CNS): ");
                    let _ = std::io::stderr().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    input.trim().to_string()
                }
            };
            let pin_firma = match args.get(4) {
                Some(p) => p.clone(),
                None => {
                    eprint!("✍️ [Passo 2/2] Inserisci il PIN di Firma Digitale: ");
                    let _ = std::io::stderr().flush();
                    let mut input = String::new();
                    let _ = std::io::stdin().read_line(&mut input);
                    input.trim().to_string()
                }
            };

            let file_content = match std::fs::read(file_path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("❌ Impossibile leggere il file '{}': {}", file_path, e);
                    std::process::exit(1);
                }
            };

            let hash = smartcard_driver::crypto::sha256(&file_content);
            let hash_hex = hash.iter().map(|b| format!("{:02x}", b)).collect::<String>();
            println!("📄 File da firmare:     {}", file_path);
            println!("📊 Dimensione file:     {} byte", file_content.len());
            println!("🔒 SHA-256 Digest:      {}", hash_hex);
            println!("✍️ Elaborazione firma digitale con la smart card (Firma Qualificata)...");

            let sig_result = manager.sign_data_ext(PinType::SignaturePin, &pin_firma, Some(&pin_carta), &file_content);

            match sig_result {
                Ok(signature) => {
                    let sig_path = format!("{}.sig", file_path);
                    let _ = std::fs::write(&sig_path, &signature);
                    let sig_hex = signature.iter().map(|b| format!("{:02X}", b)).collect::<String>();

                    println!("\n✅ Firma Digitale generata con successo!");
                    println!("📁 File firma salvato:   {}", sig_path);
                    println!("📏 Lunghezza firma RSA:  {} bit ({} byte)", signature.len() * 8, signature.len());
                    if sig_hex.len() >= 64 {
                        println!("🔏 Impronta Firma (HEX): {}", &sig_hex[..64]);
                        println!("                        ... [{}]", &sig_hex[sig_hex.len() - 32..]);
                    } else {
                        println!("🔏 Impronta Firma (HEX): {}", sig_hex);
                    }
                }
                Err(e) => {
                    eprintln!("❌ Errore durante la generazione della firma: {}", e);
                }
            }
        }
        other => {
            eprintln!("❌ Comando sconosciuto: '{}'", other);
            print_usage(&program);
            std::process::exit(1);
        }
    }
}
