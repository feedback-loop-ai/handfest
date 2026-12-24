//! Proofs of HF-210: what leaves is the one draft that its sender approved, at most once, or
//! nothing. Every draft, address and key is synthetic. Nothing sends mail or opens a socket.
//!
//! The modules of the example are included by path under the names that it gives them.
#![cfg(unix)]

#[path = "../../examples/draft_send/approval.rs"]
mod approval;
#[path = "../../examples/draft_send/codec.rs"]
mod codec;
#[path = "../../examples/draft_send/draft.rs"]
mod draft;
#[path = "../../examples/draft_send/flow.rs"]
mod flow;
#[path = "../../examples/draft_send/host.rs"]
mod host;
#[path = "../../examples/draft_send/outbox.rs"]
mod outbox;
#[path = "../../examples/draft_send/outcome.rs"]
mod outcome;
#[path = "../../examples/draft_send/proposal.rs"]
mod proposal;
#[path = "../../examples/draft_send/provider.rs"]
mod provider;
#[path = "../../examples/draft_send/review.rs"]
mod review;

mod approval_cases;
mod change_cases;
mod dispatch_cases;
mod draft_cases;
mod example_cases;
mod fake_provider;
mod leak_cases;
mod provider_cases;
mod retry_cases;
mod review_cases;
mod revoke_cases;
mod world;
