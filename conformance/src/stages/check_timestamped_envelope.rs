//! `v3-check-timestamped-envelope`: `v3-check-envelope` for a document that
//! binds a time in place of a nonce.

use tinfoil_verifier::conformance::document;

use super::{accepted, rejected, trusted_root};
use crate::{
    AcceptOutputs, CODE_ENVELOPE_REJECTED, Input, Output, STAGE_CHECK_TIMESTAMPED_ENVELOPE,
    decode_base64, malformed,
};

/// Runs the stage. The output carries the time that the document binds; how
/// old it may be is not judged.
pub(crate) fn run(input: &Input) -> (Output, i32) {
    let stage = STAGE_CHECK_TIMESTAMPED_ENVELOPE;
    let Some(doc) = decode_base64(&input.document_b64) else {
        return malformed(stage);
    };
    // Every document stage is set up with the trusted root of its input,
    // so a root that is not one is malformed input here too.
    if trusted_root(input).is_none() {
        return malformed(stage);
    }
    let issued_at = document::parse_timestamped(&doc)
        .ok()
        .and_then(|document| document.issued_at());
    match issued_at {
        Some(issued_at) => accepted(
            stage,
            Some(AcceptOutputs {
                timestamp: issued_at.to_rfc3339_seconds(),
                ..AcceptOutputs::default()
            }),
        ),
        None => rejected(stage, CODE_ENVELOPE_REJECTED),
    }
}
