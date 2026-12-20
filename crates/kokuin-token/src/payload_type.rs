#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerKind {
    Write,
    Authority,
    Controller,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadType {
    Mutation,
    CustodyReceipt,
    Rpc,
    SpaceEnvelope,
    RecordOp,
    JweWrapper,
    LeafCap,
    JoinCap,
    HandoffGrant,
    AccessDefault,
    AccessGrant,
    VaultGrantor,
    VaultManifest,
    LedgerEntry,
    AgentCap,
    CapRevocation,
    Recovery,
    MemberEpoch,
    MemberGrant,
    Controller,
}

impl PayloadType {
    pub fn signer(self) -> SignerKind {
        match self {
            Self::Mutation
            | Self::CustodyReceipt
            | Self::Rpc
            | Self::SpaceEnvelope
            | Self::RecordOp
            | Self::JweWrapper => SignerKind::Write,
            Self::Controller => SignerKind::Controller,
            Self::LeafCap
            | Self::JoinCap
            | Self::HandoffGrant
            | Self::AccessDefault
            | Self::AccessGrant
            | Self::VaultGrantor
            | Self::VaultManifest
            | Self::LedgerEntry
            | Self::AgentCap
            | Self::CapRevocation
            | Self::Recovery
            | Self::MemberEpoch
            | Self::MemberGrant => SignerKind::Authority,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mutation => "mutation",
            Self::CustodyReceipt => "custody-receipt",
            Self::Rpc => "rpc",
            Self::SpaceEnvelope => "space-envelope",
            Self::RecordOp => "record-op",
            Self::JweWrapper => "jwe-wrapper",
            Self::LeafCap => "leaf-cap",
            Self::JoinCap => "join-cap",
            Self::HandoffGrant => "handoff-grant",
            Self::AccessDefault => "access-default",
            Self::AccessGrant => "access-grant",
            Self::VaultGrantor => "vault-grantor",
            Self::VaultManifest => "vault-manifest",
            Self::LedgerEntry => "ledger-entry",
            Self::AgentCap => "agent-cap",
            Self::CapRevocation => "cap-revocation",
            Self::Recovery => "recovery",
            Self::MemberEpoch => "member-epoch",
            Self::MemberGrant => "member-grant",
            Self::Controller => "controller",
        }
    }
}
impl std::str::FromStr for PayloadType {
    type Err = crate::TokenError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "mutation" => Ok(Self::Mutation),
            "custody-receipt" => Ok(Self::CustodyReceipt),
            "rpc" => Ok(Self::Rpc),
            "space-envelope" => Ok(Self::SpaceEnvelope),
            "record-op" => Ok(Self::RecordOp),
            "jwe-wrapper" => Ok(Self::JweWrapper),
            "leaf-cap" => Ok(Self::LeafCap),
            "join-cap" => Ok(Self::JoinCap),
            "handoff-grant" => Ok(Self::HandoffGrant),
            "access-default" => Ok(Self::AccessDefault),
            "access-grant" => Ok(Self::AccessGrant),
            "vault-grantor" => Ok(Self::VaultGrantor),
            "vault-manifest" => Ok(Self::VaultManifest),
            "ledger-entry" => Ok(Self::LedgerEntry),
            "agent-cap" => Ok(Self::AgentCap),
            "cap-revocation" => Ok(Self::CapRevocation),
            "recovery" => Ok(Self::Recovery),
            "member-epoch" => Ok(Self::MemberEpoch),
            "member-grant" => Ok(Self::MemberGrant),
            "controller" => Ok(Self::Controller),
            _ => Err(crate::TokenError::Invalid("Invalid payload type".into())),
        }
    }
}
