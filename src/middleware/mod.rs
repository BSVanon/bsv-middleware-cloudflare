//! Middleware implementations for authentication and payment.

pub mod auth;
pub mod multipart;
pub mod payment;
pub mod session_lane;
#[cfg(test)]
mod session_lane_tests;

pub use auth::{
    add_lane_cors_headers, process_auth, process_auth_do, process_auth_do_with_body_bounds,
    process_auth_lane, process_auth_lane_with_body_bounds, process_auth_lane_with_storage,
    process_auth_lane_with_storage_with_body_bounds, process_auth_with_body_bounds,
    process_auth_with_storage_with_body_bounds, request_presents_lane, seal_lane_response,
    sign_json_response, sign_response, AuthMiddlewareOptions, AuthResult, AuthSession, LaneAuth,
    LaneAuthResult, SessionLaneOptions,
};
#[allow(deprecated)]
pub use payment::{
    payment_headers, process_payment_with_storage, process_payment_with_storage_and_body,
    process_payment_with_storage_signed, process_payment_with_storage_signed_and_body,
    PaymentMiddlewareOptions, PaymentRequestBody, PaymentResult, PAYMENT_NONCE_SCOPE,
};
