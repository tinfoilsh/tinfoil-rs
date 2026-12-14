//! Routes requests through a gateway, sealing each to a verified replica
//! of the model that it names.
//!
//! A gateway authenticates the API key, selects a replica and copies
//! bytes. It is not attested and holds no key: a body is sealed to one
//! replica, so the gateway reads neither the model nor the prompt, and the
//! client names both in headers ([`shape`]).
//!
//! | module | what it does |
//! |---|---|
//! | [`shape`] | the routing headers and the cache salt of a request |
//! | [`prefix`] | the input of a request's cache prefix |

mod prefix;
mod shape;
