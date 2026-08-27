// SPDX-FileCopyrightText: 2026 Teremoq contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use moq_transport::session::{PendingSession, Session};

#[test]
fn pending_accept_api_is_public_owned_and_send() {
    fn assert_send<T: Send>() {}

    assert_send::<PendingSession>();
    let _ = Session::accept_pending;
    let _ = Session::accept_pending_with_config;
    let _ = PendingSession::connection_path;
    let _ = PendingSession::finish;
}
