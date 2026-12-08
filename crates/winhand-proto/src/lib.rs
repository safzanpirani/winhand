//! Shared platform-neutral protocol, framing, geometry math, tree diffing,
//! bad-UIA window classification, and authentication primitives for `winhand`.

pub mod auth;
pub mod bad_uia;
pub mod geometry;
pub mod protocol;
pub mod select;
pub mod tree;
pub mod wire;
