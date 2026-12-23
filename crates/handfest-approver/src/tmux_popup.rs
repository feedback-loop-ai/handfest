//! Public library entry of the internal popup prompt.

use std::path::Path;
use std::time::Duration;

use super::tmux_deadline::PopupPaths;
use super::tmux_stream_owner::run_ordinary;
use super::tmux_terminal::HostPolicy;
use crate::prompt::{InternalPopupOutcome, PromptError};

/// Executes the pure-Rust internal popup approval prompt on the standard streams of this process.
///
/// Security invariants:
/// - Reads `display_file` strictly as a bounded regular UTF-8 file before prompting and never
///   prompts without rendering the canonical mandate view.
/// - Requires a dedicated input and output, takes both exclusively and gives them back only after
///   every changed setting was read back equal to its original.
/// - Accepts exact `"yes\n"` / `"yes\r\n"` only after a complete, positively observed quiet window
///   that ends strictly before the deadline. Buffered, trailing or late input never confirms.
/// - Installs `"approved\n"` (`0600`, no replacement) in `result_file` only for that reply.
///
/// Paths reserved for managed attempts are refused before any stream is touched.
pub fn run_internal_popup_prompt(
    display_file: &Path,
    result_file: &Path,
    timeout: Duration,
) -> Result<InternalPopupOutcome, PromptError> {
    match PopupPaths::classify(display_file, result_file)? {
        PopupPaths::Ordinary => {
            let policy = HostPolicy {
                is_dedicated: false,
            };
            run_ordinary(display_file, result_file, timeout, policy)
        }
        PopupPaths::Managed(..) => Err(PromptError::Io(
            "managed popup role is private to the handfest-approver executable".to_string(),
        )),
    }
}
