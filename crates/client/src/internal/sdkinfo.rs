//! The SDK's name and version, as sent with attestation fetches and with
//! every request to a gateway.

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

/// The value of the [`SDK_NAME_HEADER`] header.
pub(crate) const NAME: &str = "tinfoil-rs";

/// The version of this crate.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The request header that names the SDK.
pub(crate) const SDK_NAME_HEADER: HeaderName = HeaderName::from_static("tinfoil-sdk");

/// The request header that carries the SDK's version.
pub(crate) const SDK_VERSION_HEADER: HeaderName = HeaderName::from_static("tinfoil-sdk-version");

/// Names the SDK and its version in `headers`, in place of the values
/// that a caller set.
pub(crate) fn name_in(headers: &mut HeaderMap) {
    headers.insert(SDK_NAME_HEADER, HeaderValue::from_static(NAME));
    headers.insert(SDK_VERSION_HEADER, HeaderValue::from_static(VERSION));
}
