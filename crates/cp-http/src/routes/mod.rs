//! Pre-mounted `/api/v1` route modules for Stage B/C/D workers and router assembly.

use crate::common::AppState;
use axum::{middleware, routing::get, Json, Router};
use serde_json::json;

#[path = "C01.rs"]
pub mod c01;

#[path = "C02.rs"]
pub mod c02;

#[path = "C03.rs"]
pub mod c03;

#[path = "C04.rs"]
pub mod c04;

#[path = "C05.rs"]
pub mod c05;

#[path = "C06.rs"]
pub mod c06;

#[path = "C07.rs"]
pub mod c07;

#[path = "C08.rs"]
pub mod c08;

#[path = "C09.rs"]
pub mod c09;

#[path = "C10.rs"]
pub mod c10;

#[path = "C11.rs"]
pub mod c11;

#[path = "C12.rs"]
pub mod c12;

#[path = "C13.rs"]
pub mod c13;

#[path = "D01.rs"]
pub mod d01;

#[path = "D02.rs"]
pub mod d02;

#[path = "D03.rs"]
pub mod d03;

#[path = "D04.rs"]
pub mod d04;

#[path = "D05.rs"]
pub mod d05;

#[path = "D06.rs"]
pub mod d06;

#[path = "D07.rs"]
pub mod d07;

#[path = "D08.rs"]
pub mod d08;

#[path = "D09.rs"]
pub mod d09;

#[path = "D10.rs"]
pub mod d10;

#[path = "D11.rs"]
pub mod d11;

#[path = "D12.rs"]
pub mod d12;

#[path = "D13.rs"]
pub mod d13;

#[path = "D14.rs"]
pub mod d14;

#[path = "D15.rs"]
pub mod d15;

#[path = "D16.rs"]
pub mod d16;

#[path = "D17.rs"]
pub mod d17;

#[path = "D18.rs"]
pub mod d18;

#[path = "D19.rs"]
pub mod d19;

#[path = "D20.rs"]
pub mod d20;

#[path = "D21.rs"]
pub mod d21;

#[path = "D22.rs"]
pub mod d22;

#[path = "D23.rs"]
pub mod d23;

#[path = "D24.rs"]
pub mod d24;

#[path = "D25.rs"]
pub mod d25;

#[path = "D26.rs"]
pub mod d26;

#[path = "D27.rs"]
pub mod d27;

#[path = "D28.rs"]
pub mod d28;

#[path = "D29.rs"]
pub mod d29;

#[path = "D30.rs"]
pub mod d30;

#[path = "D31.rs"]
pub mod d31;

#[path = "D32.rs"]
pub mod d32;

#[path = "D33.rs"]
pub mod d33;

#[path = "D34.rs"]
pub mod d34;

/// Assemble the full `/api/v1` router from all pre-mounted Stage C and Stage D modules.
pub fn build_router(state: AppState) -> Router {
    let api_v1 = Router::new()
        .route(
            "/system/health/live",
            get(|| async { Json(json!({"status": "ok"})) }),
        )
        .route(
            "/system/health/ready",
            get(|| async { Json(json!({"status": "ok"})) }),
        )
        .merge(c01::router())
        .merge(c02::router())
        .merge(c03::router())
        .merge(c04::router())
        .merge(c05::router())
        .merge(c06::router())
        .merge(c07::router())
        .merge(c08::router())
        .merge(c09::router())
        .merge(c10::router())
        .merge(c11::router())
        .merge(c12::router())
        .merge(c13::router())
        .merge(d01::router())
        .merge(d02::router())
        .merge(d03::router())
        .merge(d04::router())
        .merge(d05::router())
        .merge(d06::router())
        .merge(d07::router())
        .merge(d08::router())
        .merge(d09::router())
        .merge(d10::router())
        .merge(d11::router())
        .merge(d12::router())
        .merge(d13::router())
        .merge(d14::router())
        .merge(d15::router())
        .merge(d16::router())
        .merge(d17::router())
        .merge(d18::router())
        .merge(d19::router())
        .merge(d20::router())
        .merge(d21::router())
        .merge(d22::router())
        .merge(d23::router())
        .merge(d24::router())
        .merge(d25::router())
        .merge(d26::router())
        .merge(d27::router())
        .merge(d28::router())
        .merge(d29::router())
        .merge(d30::router())
        .merge(d31::router())
        .merge(d32::router())
        .merge(d33::router())
        .merge(d34::router())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            c01::mfa_enforcement_middleware,
        ))
        .layer(middleware::from_fn(c11::api_token_rate_limit_middleware));

    Router::new().nest("/api/v1", api_v1).with_state(state)
}
