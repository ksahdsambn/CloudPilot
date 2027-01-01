//! Task D25: Stage D task D25 HTTP route module.
//!
//! Pre-mounted route stub created at Stage GA contract freeze.

use crate::common::AppState;
use axum::Router;

pub fn router() -> Router<AppState> {
    Router::new()
}
