# Data model · Review the exact terms in a terminal or desktop prompt

## State and constraints

- The view stores canonical words, MandateId, signer KeyId, anchor label and both integer and UTC validity representations.
- ApprovalOutcome carries approval or denial with a reason. Prompt failures have a separate error type. Terminal replies are bounded to 1024 bytes.

## Type definitions

[`WysiwysPromptView`](../../crates/handfest-approver/src/prompt.rs#L31) · [`ApprovalOutcome`](../../crates/handfest-approver/src/prompt.rs#L200)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
