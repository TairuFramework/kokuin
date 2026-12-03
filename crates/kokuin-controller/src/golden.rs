//! The controller golden vectors `packages/controller/test/golden.test.ts` writes from the TS fold,
//! for a consumer that gates its own controller resolution against them.

/// The golden vector file, as JSON text.
pub const CONTROLLER_VECTORS: &str =
    include_str!("../../../packages/controller/test/golden/controller.json");
