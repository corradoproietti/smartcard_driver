//! Driver Smart Card in Rust per smart card Modello ATe e CNS (Carta Nazionale dei Servizi).
//! Supporta Modello ATe (Oberthur/IDEMIA COSMO ID/ONE v7 & v9), CMD-1, CMD-2 e CMCC.

pub mod apdu;
pub mod card;
pub mod cns;
pub mod crypto;
pub mod logging;
pub mod manager;
pub mod pcsc;
pub mod pkcs11;

pub use apdu::{CommandApdu, ResponseApdu, StatusWord};
pub use card::{CardDriver, CardModel, PinType};
pub use cns::{PersonalData, PersonalDataExtra, PersonalDataVar};
pub use logging::{init_default, init_logger};
pub use manager::{CardInfo, SmartCardManager};
pub use pcsc::{is_apdu_trace_enabled, set_apdu_trace, CardConnection, PcscContext, PcscError};
pub use log::LevelFilter;

