use kokuin_crypto::{AgreementAlgorithm, Algorithm};

pub const CONTROLLER_SIGNING_ALGORITHMS: &[Algorithm] = &[Algorithm::Ed25519];
pub const CONTROLLER_AGREEMENT_ALGORITHMS: &[AgreementAlgorithm] = &[AgreementAlgorithm::X25519];
pub const MEMBER_PIN_ALGORITHMS: &[Algorithm] = &[Algorithm::Ed25519];
