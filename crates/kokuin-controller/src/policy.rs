use kokuin_crypto::{AgreementAlgorithm, Algorithm};

pub const CONTROLLER_SIGNING_ALGORITHMS: &[Algorithm] = &[Algorithm::Composite];
pub const CONTROLLER_AGREEMENT_ALGORITHMS: &[AgreementAlgorithm] = &[AgreementAlgorithm::X_WING];
pub use kokuin_token::MEMBER_PIN_ALGORITHMS;
