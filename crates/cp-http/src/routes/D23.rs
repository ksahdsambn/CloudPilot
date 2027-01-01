//! Task D23: Stage D task D23 HTTP route module.
//!
//! Pre-mounted route stub created at Stage GA contract freeze.

use crate::common::AppState;
use axum::Router;

pub fn router() -> Router<AppState> {
    Router::new()
}
